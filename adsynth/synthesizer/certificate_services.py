"""
Active Directory Certificate Services (AD CS): certificate authorities (CA), certificate templates,
the rights on them, and misconfigurations that allow an account to gain control of the domain.

The part is off by default (setting ADCS.enabled). It runs after all other parts of a graph and has its
own random numbers, which depend only on the seed. With this part switched on, all other objects and
relationships therefore stay the same. Only the domain controllers get additional properties, and the
relationship DCFor to the domain. The misconfigurations have a second sequence of random numbers. They add
objects and relationships, and the classes ESC6, ESC9, ESC10 and ESC16 also change settings of a CA or of a
domain controller. Two graphs with and without misconfigurations differ in nothing else.

We follow the design with two levels: a root CA that is offline and issues certificates to CAs only, and
enterprise CAs that issue certificates to accounts.
"""
import random
import time
import uuid

from adsynth.DATABASE import (
    EDGES, ENABLED_USERS, NODES, SECURITY_GROUPS, WS_TIERS, edge_operation, get_node_index, next_free_sid, node_operation)
from adsynth.adsynth_templates.certificate_templates import (
    ANY_PURPOSE, AUTHENTICATION_EKUS, CERTIFICATE_REQUEST_AGENT, CLIENT_AUTHENTICATION, COMPATIBILITY_MODE,
    CUSTOM_TEMPLATES, DEFAULT_MAPPING_METHODS, DEFAULT_TEMPLATES, FULL_ENFORCEMENT, ISSUANCE_POLICIES,
    MAPPING_METHODS, MISCONFIGURED_TEMPLATES, UPN_MAPPING)
from adsynth.entities.acls import cn
from adsynth.helpers.distinguished_names import get_dn_leaf_objects
from adsynth.helpers.getters import get_num_tiers, get_single_int_param_value
from adsynth.helpers.metagraph_extractor import extract_rights_on_ous
from adsynth.synthesizer.certificate_escalations import SID_EXTENSION, add_computed_edges
from adsynth.utils.computers import generate_client_service_pricipal_names
from adsynth.utils.domains import get_domain_dn
from adsynth.utils.parameters import get_dict_param_value, get_int_param_value, get_perc_param_value

ADMIN_GROUPS = ("DOMAIN ADMINS", "ENTERPRISE ADMINS")
ESCALATION_CLASSES = ("ESC1", "ESC3", "ESC4", "ESC13", "ESC6", "ESC9", "ESC10", "ESC14", "ESC16")

# An account cannot take over an object through these relationships, so an attack path must not follow them
NOT_TRAVERSABLE = (["traversable"], [False])
RIGHT = (["isacl"], [True])


def certificate_services_enabled(parameters):
    return get_perc_param_value("ADCS", "enabled", parameters) > 0


def create_certificate_services(domain_name, domain_sid, parameters):
    """Add AD CS to a finished graph, and return the misconfigurations as a list of (class, object, group)."""
    seed = get_single_int_param_value("seed", parameters)
    number = seed if seed > 0 else random.SystemRandom().getrandbits(64)      # the seed 0 means: no seed
    services = CertificateServices(domain_name, domain_sid, parameters, random.Random(f"ADCS {number}"))
    services.create_authorities(get_int_param_value("ADCS", "nCAs", parameters))
    services.create_templates(get_int_param_value("ADCS", "nTemplates", parameters))
    services.configure_domain_controllers()
    misconfigurations = services.add_misconfigurations(random.Random(f"ADCS misconfigurations {number}"))
    services.complete_directed_graph()
    add_computed_edges()
    return misconfigurations


class CertificateServices:

    def __init__(self, domain_name, domain_sid, parameters, rng):
        self.domain_name, self.domain_sid, self.parameters, self.rng = domain_name, domain_sid, parameters, rng
        self.services_dn = f"CN=Public Key Services,CN=Services,CN=Configuration,{get_domain_dn(domain_name)}"
        self.domain = get_node_index(domain_sid, "objectid")
        self.hosts, self.authorities, self.domain_controllers = [], [], []
        self.policies, self.publishers = {}, {}     # name -> policy, template -> CAs that publish it

        # Objects of AD CS are in containers of the configuration partition
        self.containers = {}
        self.add_container("Public Key Services", self.services_dn, self.domain)
        for name in ("Certification Authorities", "AIA", "Enrollment Services", "Certificate Templates", "OID"):
            self.add_container(name, f"CN={name},{self.services_dn}", self.containers["Public Key Services"])

        # The organization has one number in all its object identifiers (OID)
        self.oid = "1.3.6.1.4.1.311.21.8." + ".".join(str(rng.randrange(10**6, 10**7)) for _ in range(5))

    # ------------------------------------------------------------------ helpers

    def group(self, name):
        return get_node_index(cn(name, self.domain_name) + "_Group", "name")

    def direct_members(self, name, kind):
        """Direct members of a group that have a type, in the order of the graph."""
        group = NODES[self.group(name)]["id"]
        members = {edge["start"]["id"] for edge in EDGES if edge["label"] == "MemberOf" and edge["end"]["id"] == group}
        return [i for i, node in enumerate(NODES) if node["id"] in members and kind in node["labels"]]

    def add_object(self, kind, name, dn, rng, **properties):
        """Add an object that has a random GUID as its identifier."""
        guid = str(uuid.UUID(int=rng.getrandbits(128), version=4)).upper()
        values = {"domain": self.domain_name, "name": cn(name, self.domain_name), "labels": kind, "objectid": guid,
                  "distinguishedname": dn, "highvalue": kind not in ("CertTemplate", "IssuancePolicy")}
        values.update(properties)
        return node_operation(kind, list(values), list(values.values()), guid)

    def add_container(self, name, dn, parent):
        self.containers[name] = self.add_object("Container", name, dn, self.rng)
        edge_operation(parent, self.containers[name], "Contains")

    def add_pki_object(self, kind, name, container, rng, **properties):
        """Add an object of AD CS. Domain administrators and enterprise administrators control it."""
        parent_dn = NODES[self.containers[container]]["properties"]["distinguishedname"]
        index = self.add_object(kind, name, f"CN={name},{parent_dn}", rng, **properties)
        edge_operation(self.containers[container], index, "Contains")
        for group in ADMIN_GROUPS:
            edge_operation(self.group(group), index, "GenericAll", *RIGHT)
        return index

    def add_enrollment_right(self, group, index):
        edge_operation(group, index, "Enroll", ["isacl", "traversable"], [True, False])

    def department_group(self, rng):
        """A random security group of a department with at least one user, or DOMAIN USERS if there is none."""
        with_users = {edge["end"]["id"] for edge in EDGES
                      if edge["label"] == "MemberOf" and "User" in edge["start"]["labels"]}
        groups = [get_node_index(name + "_Group", "name") for tier in SECURITY_GROUPS for name in tier]
        groups = [index for index in groups if NODES[index]["id"] in with_users]
        return rng.choice(groups) if groups else self.group("DOMAIN USERS")

    # ------------------------------------------------------------------ certificate authorities

    def create_authorities(self, number):
        short_name = self.domain_name.split(".")[0]
        add, rng = self.add_pki_object, self.rng

        root_name = f"{short_name} Root CA"
        root_print = self.thumbprint()
        root = {"certthumbprint": root_print, "certchain": [root_print], "certname": root_print}
        edge_operation(add("RootCA", root_name, "Certification Authorities", rng, **root),
                       self.domain, "RootCAFor", *NOT_TRAVERSABLE)
        add("AIACA", root_name, "AIA", rng, **root)

        prints = []
        for i in range(number):
            name = f"{short_name} Issuing CA {i + 1}"
            host = self.add_host(f"CA-{i:05}")
            prints.append(self.thumbprint())
            certificate = {"certthumbprint": prints[i], "certchain": [prints[i], root_print], "certname": prints[i]}
            add("AIACA", name, "AIA", rng, **certificate)
            index = add("EnterpriseCA", name, "Enrollment Services", rng, caname=name,
                        dnshostname=f"CA-{i:05}.{self.domain_name}", casecuritycollected=True,
                        hasenrollmentagentrestrictions=False, enrollmentagentrestrictionscollected=True,
                        isuserspecifiessanenabled=False, isuserspecifiessanenabledcollected=True,
                        roleseparationenabled=False, roleseparationenabledcollected=True,
                        disabledextensions=[], disabledextensionscollected=True, **certificate)
            edge_operation(host, index, "HostsCAService", *NOT_TRAVERSABLE)

            # Every account may send requests to the CA. The rights on a template decide on the certificate.
            self.add_enrollment_right(self.group("AUTHENTICATED USERS"), index)
            for group in ADMIN_GROUPS:
                edge_operation(self.group(group), index, "ManageCA", *RIGHT)
                edge_operation(self.group(group), index, "ManageCertificates", *RIGHT)
            self.authorities.append(index)

        # Domain controllers accept the certificates of the CAs in this object for a login
        store = add("NTAuthStore", "NTAuthCertificates", "Public Key Services", rng, certthumbprints=prints)
        edge_operation(store, self.domain, "NTAuthStoreFor", *NOT_TRAVERSABLE)

        for name, end in ISSUANCE_POLICIES.items():
            self.policies[name] = add("IssuancePolicy", name, "OID", rng, certtemplateoid=f"{self.oid}.{end}")

    def thumbprint(self):
        return f"{self.rng.getrandbits(160):040X}"

    def add_host(self, name):
        """Add the server of a CA. It is an asset of Tier 0, because its administrator controls the domain."""
        name, rng = cn(name, self.domain_name), self.rng
        ous = ["Admin", "T0 Admin", "T0 Admin Devices"]
        sid, now = next_free_sid(self.domain_sid), int(time.time())
        values = {
            "domain": self.domain_name, "name": name, "labels": "Computer", "objectid": sid,
            "distinguishedname": get_dn_leaf_objects(name, ous, get_domain_dn(self.domain_name)),
            "operatingsystem": rng.choice(["Windows Server 2016 Standard", "Windows Server 2016 Datacenter"]),
            "enabled": True,        # the CA issues certificates
            "haslaps": rng.randrange(100) < get_perc_param_value("Computer", "haslaps", self.parameters),
            "highvalue": True,
            "lastlogontimestamp": now - rng.randrange(7 * 86400), "pwdlastset": now - rng.randrange(30 * 86400),
            "serviceprincipalnames": generate_client_service_pricipal_names(name),
            "unconstraineddelegation": False,
            "privesc": rng.randrange(100) < get_perc_param_value("Computer", "privesc", self.parameters),
            "creddump": rng.randrange(100) < get_perc_param_value("Computer", "creddump", self.parameters),
            "exploitable": False,   # as for other computers with a supported operating system
            "plane": "AD", "runId": "",
        }
        index = node_operation("Computer", list(values), list(values.values()), sid)
        edge_operation(get_node_index(cn(ous[-1], self.domain_name) + "_OU", "name"), index, "Contains")
        # The setup of AD CS adds the server to CERT PUBLISHERS
        # https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups#cert-publishers
        for group in ("DOMAIN COMPUTERS", "CERT PUBLISHERS"):
            edge_operation(index, self.group(group), "MemberOf", ["isacl"], [False])
        self.hosts.append(index)
        return index

    def configure_domain_controllers(self):
        """Give every domain controller the secure settings for a login with a certificate."""
        self.domain_controllers = self.direct_members("DOMAIN CONTROLLERS", "Computer")
        for index in self.domain_controllers:
            self.set_binding(index, FULL_ENFORCEMENT)
            self.set_mapping_methods(index, DEFAULT_MAPPING_METHODS)
            edge_operation(index, self.domain, "DCFor", ["isacl"], [False])

    @staticmethod
    def set_binding(index, value):
        NODES[index]["properties"].update(
            strongcertificatebindingenforcementraw=value[0], strongcertificatebindingenforcement=value[1])

    @staticmethod
    def set_mapping_methods(index, value):
        NODES[index]["properties"].update(
            certificatemappingmethodsraw=value,
            certificatemappingmethods=[text for flag, text in MAPPING_METHODS.items() if value & flag])

    def complete_directed_graph(self):
        """In a directed graph, give the rights on the OUs of the new servers also on the servers themselves."""
        if get_single_int_param_value("convert_to_directed_graphs", self.parameters):
            extract_rights_on_ous(only=self.hosts)

    # ------------------------------------------------------------------ templates

    def create_templates(self, number):
        for template in DEFAULT_TEMPLATES:
            self.add_template(template, template["name"], self.rng, self.authorities)
        for i in range(number):
            template, copy = CUSTOM_TEMPLATES[i % len(CUSTOM_TEMPLATES)], i // len(CUSTOM_TEMPLATES)
            name = template["name"] + (f" {copy + 1}" if copy else "")
            published = self.rng.sample(self.authorities, self.rng.randint(1, len(self.authorities)))
            self.add_template(template, name, self.rng, published)

    def add_template(self, template, name, rng, authorities):
        ekus, signatures, dns = template["ekus"], template.get("signatures", 0), template.get("dns", False)
        policy, subject = template.get("policy"), template.get("subject", False)
        index = self.add_pki_object(
            "CertTemplate", name, "Certificate Templates", rng, displayname=name,
            oid=f"{self.oid}.{rng.randrange(10**6, 10**7)}.{rng.randrange(10**6, 10**7)}",
            schemaversion=template.get("version", 2),
            ekus=ekus, effectiveekus=ekus,
            authenticationenabled=not ekus or any(eku in AUTHENTICATION_EKUS for eku in ekus),
            schannelauthenticationenabled=not ekus or CLIENT_AUTHENTICATION in ekus or ANY_PURPOSE in ekus,
            enrolleesuppliessubject=subject,
            requiresmanagerapproval=template.get("approval", False),
            authorizedsignatures=signatures,
            applicationpolicies=[CERTIFICATE_REQUEST_AGENT] if signatures else [],
            certificatepolicy=[NODES[self.policies[policy]]["properties"]["certtemplateoid"]] if policy else [],
            subjectaltrequiredns=dns, subjectaltrequiredomaindns=False,
            subjectaltrequireupn=not dns and not subject, subjectaltrequirespn=False,
            nosecurityextension=template.get("no_sid", False))
        for group in template["enroll"]:
            if group == "DEPARTMENT":
                self.add_enrollment_right(self.department_group(rng), index)
            elif group != "SERVER ADMINS":
                self.add_enrollment_right(self.group(group), index)
            elif get_num_tiers(self.parameters) > 1:
                self.add_enrollment_right(self.group(f"T{get_num_tiers(self.parameters) - 1} Server Management"), index)
        for authority in authorities:
            edge_operation(index, authority, "PublishedTo", *NOT_TRAVERSABLE)
        self.publishers[index] = authorities
        return index

    # ------------------------------------------------------------------ misconfigurations

    def add_misconfigurations(self, rng):
        if rng.random() * 100 >= get_perc_param_value("ADCS", "misconfigured", self.parameters):
            return []
        shares = get_dict_param_value("ADCS", "classProbability", self.parameters)
        unknown = set(shares) - set(ESCALATION_CLASSES)
        if unknown or sum(shares.values()) <= 0 or min(shares.values()) < 0:
            raise ValueError(f"ADCS.classProbability needs positive weights for {', '.join(ESCALATION_CLASSES)}"
                             + (f", not for {', '.join(sorted(unknown))}" if unknown else ""))

        added = []
        for _ in range(get_int_param_value("ADCS", "nMisconfigurations", self.parameters)):
            escalation = rng.choices(list(shares), weights=list(shares.values()))[0]
            copy = sum(known == escalation for known, _, _ in added)
            suffix = f" {copy + 1}" if copy else ""
            add = {"ESC6": self.add_esc6, "ESC9": self.add_esc9_or_esc10, "ESC10": self.add_esc9_or_esc10,
                   "ESC14": self.add_esc14, "ESC16": self.add_esc16}.get(escalation, self.add_misconfigured_template)
            result = add(escalation, suffix, rng)
            if result:
                index, group = result
                added.append((escalation, NODES[index]["properties"]["name"], NODES[group]["properties"]["name"]))
        return added

    def large_group(self, rng):
        """A group that has many members without privileges."""
        group = rng.choice(["DOMAIN USERS", "DOMAIN COMPUTERS", "DEPARTMENT"])
        return self.department_group(rng) if group == "DEPARTMENT" else self.group(group)

    def add_misconfigured_template(self, escalation, suffix, rng):
        """ESC1, ESC3, ESC4 and ESC13, and the template for ESC6a."""
        template = MISCONFIGURED_TEMPLATES[escalation]
        if escalation == "ESC13":
            self.add_linked_policy(template["policy"], suffix, rng)
            template = dict(template, policy=template["policy"] + suffix)
        index = self.add_template(template, template["name"] + suffix, rng, [rng.choice(self.authorities)])

        group = self.large_group(rng)
        right = rng.choice(["GenericAll", "WriteDacl", "GenericWrite"]) if escalation == "ESC4" else "Enroll"
        if right != "Enroll":
            edge_operation(group, index, right, *RIGHT)
        if right in ("Enroll", "GenericWrite"):     # a group with GenericWrite needs the right to enroll too
            self.add_enrollment_right(group, index)
        return index, group

    def add_esc6(self, escalation, suffix, rng):
        """
        A CA accepts any name that a requester adds to a request.
        ESC6a: a template whose certificates do not have the SID of the requester is published on the CA.
        ESC6b: a domain controller accepts the UPN only, so that all templates for a login are sufficient.
        """
        if rng.random() < 0.5:
            index, group = self.add_misconfigured_template("ESC6a", suffix, rng)
            authority = self.publishers[index][0]
        else:
            index = authority = rng.choice(self.authorities)
            group = self.group("DOMAIN USERS")      # through the default template User
            self.accept_upn(rng)
        NODES[authority]["properties"]["isuserspecifiessanenabled"] = True
        return index, group

    def add_esc16(self, escalation, suffix, rng):
        """As ESC6, but the CA leaves the SID out of all certificates."""
        authority = rng.choice(self.authorities)
        NODES[authority]["properties"].update(isuserspecifiessanenabled=True, disabledextensions=[SID_EXTENSION])
        return authority, self.group("DOMAIN USERS")

    def add_esc9_or_esc10(self, escalation, suffix, rng):
        """
        A group controls another account, gives it the name of an administrator, and requests a certificate
        as this account. In the variants a and b, the account is a user or a computer.
        ESC9: the certificates of a template have no SID, and a domain controller accepts them.
        ESC10: a domain controller accepts the UPN only, so that all templates for a login are sufficient.
        """
        users = [name + "_User" for tier in ENABLED_USERS for name in tier]
        computers = [name + "_Computer" for tier in WS_TIERS for name in tier]
        variant = rng.choice("ab")
        if not (users if variant == "a" else computers):
            variant = "b" if variant == "a" else "a"
        accounts = users if variant == "a" else computers
        if not accounts:
            return None
        victim = get_node_index(rng.choice(accounts), "name")
        group = self.large_group(rng)
        edge_operation(group, victim, rng.choice(["GenericAll", "WriteDacl", "GenericWrite"]), *RIGHT)
        if escalation == "ESC10":
            self.accept_upn(rng)
            return victim, group
        template = MISCONFIGURED_TEMPLATES["ESC9" + variant]
        index = self.add_template(template, template["name"] + suffix, rng, [rng.choice(self.authorities)])
        self.set_binding(rng.choice(self.domain_controllers), COMPATIBILITY_MODE)
        return index, group

    def add_esc14(self, escalation, suffix, rng):
        """A group can link a certificate of its own to the account of a domain administrator."""
        admins = [i for i in self.direct_members("DOMAIN ADMINS", "User") if NODES[i]["properties"].get("enabled")]
        if not admins:
            return None
        admin, group = rng.choice(admins), self.large_group(rng)
        edge_operation(group, admin, "WriteAltSecurityIdentities", *RIGHT)
        return admin, group

    def accept_upn(self, rng):
        self.set_mapping_methods(rng.choice(self.domain_controllers), DEFAULT_MAPPING_METHODS | UPN_MAPPING)

    def add_linked_policy(self, name, suffix, rng):
        """
        Add an issuance policy with a linked group: an account that logs in with a certificate with this
        policy counts as a member of the group. The group is universal and has no direct members.
        """
        self.policies[name + suffix] = policy = self.add_pki_object(
            "IssuancePolicy", name + suffix, "OID", rng,
            certtemplateoid=f"{self.oid}.{rng.randrange(10**6, 10**7)}.{rng.randrange(10**6, 10**7)}")
        group_name, sid = cn("T0 Smart Card Access" + suffix, self.domain_name), next_free_sid(self.domain_sid)
        ous = ["Admin", "T0 Admin", "T0 Admin Groups"]
        values = {"domain": self.domain_name, "name": group_name, "labels": "Group", "objectid": sid,
                  "distinguishedname": get_dn_leaf_objects(group_name, ous, get_domain_dn(self.domain_name)),
                  "description": "This is a security group", "highvalue": True, "admincount": True,
                  "groupscope": "Universal"}
        group = node_operation("Group", list(values), list(values.values()), sid)
        edge_operation(get_node_index(cn(ous[-1], self.domain_name) + "_OU", "name"), group, "Contains")
        edge_operation(group, self.group("ADMINISTRATORS"), "MemberOf", ["isacl"], [False])
        edge_operation(policy, group, "OIDGroupLink", *NOT_TRAVERSABLE)
