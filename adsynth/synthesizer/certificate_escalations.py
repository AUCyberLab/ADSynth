"""
Relationships of AD CS that follow from other data: the chain of certificates, and the escalations
GoldenCert, ADCSESC1, ADCSESC3, ADCSESC4, ADCSESC6a, ADCSESC6b, ADCSESC9a, ADCSESC9b, ADCSESC10a,
ADCSESC10b, ADCSESC13 and ADCSESC16.

BloodHound computes the same relationships after an upload, so bloodhound_exporter.py leaves them out. We
follow the conditions of BloodHound CE 9.11.2 (packages/go/analysis/ad: adcs.go, adcscache.go, esc1.go,
esc3.go, esc4.go, esc6.go, esc9.go, esc10.go, esc13.go, esc16.go and CalculateCrossProductNodeSets in ad.go),
and we read them from the graph only.

An escalation starts at the first group that has all the necessary rights, not at each of its members. All
members of such a group, also through other groups, can therefore use the escalation. ESC9 and ESC10 start at
each group or account that has a right on a suitable user or computer.
"""
from collections import defaultdict

from adsynth.DATABASE import EDGES, NODES, NODE_GROUPS, edge_operation
from adsynth.adsynth_templates.certificate_templates import ANY_PURPOSE, CERTIFICATE_REQUEST_AGENT, UPN_MAPPING

# Every account is a member of these groups (AUTHENTICATED USERS and EVERYONE)
GROUPS_OF_ALL_ACCOUNTS = ("S-1-5-11", "S-1-1-0")

CHAIN_TYPES = ("TrustedForNTAuth", "IssuedSignedBy", "EnterpriseCAFor", "ExtendedByPolicy", "EnrollOnBehalfOf")
ESCALATION_TYPES = ("GoldenCert", "ADCSESC1", "ADCSESC3", "ADCSESC4", "ADCSESC6a", "ADCSESC6b", "ADCSESC9a",
                    "ADCSESC9b", "ADCSESC10a", "ADCSESC10b", "ADCSESC13", "ADCSESC16")
COMPUTED_TYPES = CHAIN_TYPES + ESCALATION_TYPES

SID_EXTENSION = "1.3.6.1.4.1.311.25.2"      # the part of a certificate with the SID of the account
CONTROL_RIGHTS = ("GenericAll", "GenericWrite", "Owns", "WriteOwner", "WriteDacl")


def add_computed_edges():
    """Compute the relationships from the whole graph, and add them to it."""
    for start, edge_type, end in CertificateGraph().compute():
        if edge_type in ESCALATION_TYPES:
            edge_operation(start, end, edge_type)
        else:
            edge_operation(start, end, edge_type, ["traversable"], [False])


class CertificateGraph:

    def __init__(self):
        index = {node["id"]: i for i, node in enumerate(NODES)}
        self.sources = defaultdict(list)        # (type, end) -> starts
        self.targets = defaultdict(list)        # (type, start) -> ends
        for edge in EDGES:
            start, end = index[edge["start"]["id"]], index[edge["end"]["id"]]
            self.sources[edge["label"], end].append(start)
            self.targets[edge["label"], start].append(end)
        self.groups_of_all = {i for i in NODE_GROUPS["Group"]
                              if self.get(i, "objectid").endswith(GROUPS_OF_ALL_ACCOUNTS)}
        self.members_cache = {}

    # ------------------------------------------------------------------ helpers

    @staticmethod
    def get(index, key):
        return NODES[index]["properties"][key]

    @staticmethod
    def is_type(index, label):
        return label in NODES[index]["labels"]

    def members(self, group):
        """All direct and indirect members of a group."""
        if group not in self.members_cache:
            found, stack = set(), [group]
            while stack:
                for member in self.sources["MemberOf", stack.pop()]:
                    if member not in found:
                        found.add(member)
                        stack.append(member)
            self.members_cache[group] = found
        return self.members_cache[group]

    def with_right(self, index, *rights):
        return {start for right in rights for start in self.sources[right, index]}

    def principals_with_all(self, *sets):
        """
        The first groups, users and computers that are in every set, directly or as members.

        A set that contains all accounts excludes nobody, so we skip it. If one set remains, it is the
        result. Otherwise, we go from the small groups in the first set to the large ones, and take a group
        instead of its members if the group itself is in all the other sets.
        """
        direct, complete = [], []
        for principals in sets:
            reach = set(principals).union(*(self.members(p) for p in principals))
            if not reach & self.groups_of_all:
                direct.append(set(principals))
                complete.append(reach)
        if not direct:
            return set().union(*sets)
        if len(direct) == 1:
            return direct[0]

        in_others = set.intersection(*complete[1:])
        result = {p for p in direct[0] if p in in_others}
        rest = set().union(*(self.members(p) for p in direct[0] - result))
        for group in sorted((p for p in rest if self.members(p)), key=lambda p: (len(self.members(p)), p)):
            if group in rest:
                rest.discard(group)
                if group in in_others:
                    result.add(group)
                    rest -= self.members(group)
        return result | (rest & in_others)

    # ------------------------------------------------------------------ chain of certificates

    def chain(self):
        """Yield the relationships that follow from the certificates and the identifiers of the policies."""
        authorities = {kind: NODE_GROUPS[kind] for kind in ("EnterpriseCA", "RootCA", "AIACA")}
        by_print = defaultdict(list)
        for kind, indices in authorities.items():
            for i in indices:
                by_print[self.get(i, "certthumbprint")].append((kind, i))

        for store in NODE_GROUPS["NTAuthStore"]:
            for thumbprint in self.get(store, "certthumbprints"):
                for kind, i in by_print[thumbprint]:
                    if kind == "EnterpriseCA":
                        yield i, "TrustedForNTAuth", store
        for indices in authorities.values():
            for i in indices:
                for _, parent in by_print[self.get(i, "certchain")[1]] if len(self.get(i, "certchain")) > 1 else ():
                    yield i, "IssuedSignedBy", parent
        for i in authorities["EnterpriseCA"]:
            for kind, same in by_print[self.get(i, "certthumbprint")]:
                if kind != "EnterpriseCA":
                    yield i, "EnterpriseCAFor", same
        for template in NODE_GROUPS["CertTemplate"]:
            for policy in NODE_GROUPS["IssuancePolicy"]:
                if (self.get(policy, "certtemplateoid") in self.get(template, "certificatepolicy")
                        and self.get(policy, "domain") == self.get(template, "domain")):
                    yield template, "ExtendedByPolicy", policy

    def enabled_hosts(self, authority):
        return [i for i in self.sources["HostsCAService", authority]
                if self.is_type(i, "Computer") and self.get(i, "enabled") is True]

    def domains_of(self, authority):
        """Domains whose controllers accept a login with a certificate of this CA."""
        if not self.enabled_hosts(authority):
            return set()
        chain, stack = {authority}, [authority]
        while stack:
            i = stack.pop()
            for parent in self.targets["IssuedSignedBy", i] + self.targets["EnterpriseCAFor", i]:
                if parent not in chain:
                    chain.add(parent)
                    stack.append(parent)
        trusted = {domain for i in chain for domain in self.targets["RootCAFor", i]}
        return trusted & {domain for store in self.targets["TrustedForNTAuth", authority]
                          for domain in self.targets["NTAuthStoreFor", store]}

    # ------------------------------------------------------------------ escalations

    def compute(self):
        """Return all relationships as a list of (start, type, end)."""
        found = []

        def add(edges):
            for start, edge_type, end in edges:
                if end not in self.targets[edge_type, start]:
                    self.sources[edge_type, end].append(start)
                    self.targets[edge_type, start].append(end)
                    found.append((start, edge_type, end))

        add(list(self.chain()))
        self.domains = {i: self.domains_of(i) for i in NODE_GROUPS["EnterpriseCA"]}
        self.published = {i: sorted(self.sources["PublishedTo", i]) for i in NODE_GROUPS["EnterpriseCA"]}
        self.controllers = defaultdict(set)     # user or computer -> accounts and groups that control it
        for (right, end), starts in self.sources.items():
            if right in CONTROL_RIGHTS and (self.is_type(end, "User") or self.is_type(end, "Computer")):
                self.controllers[end].update(starts)
        add(self.enrollment_agents())
        for authority, domains in self.domains.items():
            if domains:
                for escalation in (self.golden_cert, self.esc1, self.esc3, self.esc4, self.esc6, self.esc9,
                                   self.esc10, self.esc13, self.esc16):
                    add(sorted(escalation(authority, domains)))
        return found

    def enrollment_agents(self):
        """Templates for an agent, and the templates for which the agent can request a certificate for others."""
        edges = []
        for first, domains in self.domains.items():
            for second, other_domains in self.domains.items():
                if not domains & other_domains:
                    continue
                for agent in self.published[first]:
                    ekus = self.get(agent, "effectiveekus")
                    for target in self.published[second]:
                        if self.get(target, "schemaversion") == 1:
                            allowed = not ekus or CERTIFICATE_REQUEST_AGENT in ekus or ANY_PURPOSE in ekus
                        else:
                            allowed = (agent != target and CERTIFICATE_REQUEST_AGENT in ekus and ANY_PURPOSE not in ekus
                                       and self.get(target, "authorizedsignatures") == 1
                                       and CERTIFICATE_REQUEST_AGENT in self.get(target, "applicationpolicies"))
                        if allowed:
                            edges.append((agent, "EnrollOnBehalfOf", target))
        return edges

    def needs_no_signature(self, template):
        return self.get(template, "schemaversion") == 1 or self.get(template, "authorizedsignatures") == 0

    def issues_login_certificates(self, template):
        """A requester gets a certificate for a login, without the help of another person."""
        return (self.get(template, "authenticationenabled") and not self.get(template, "requiresmanagerapproval")
                and self.needs_no_signature(template))

    def enrollers(self, index):
        """Accounts and groups that may request a certificate from a template."""
        return self.with_right(index, "Enroll", "GenericAll", "AllExtendedRights")

    def with_dns_name(self, principals, template):
        """Without the users, if the certificate needs a DNS name, which a user does not have."""
        if self.get(template, "subjectaltrequiredns") or self.get(template, "subjectaltrequiredomaindns"):
            return {p for p in principals if not self.is_type(p, "User")}
        return principals

    def golden_cert(self, authority, domains):
        """The server of a CA has the private key of the CA."""
        return {(host, "GoldenCert", domain) for host in self.enabled_hosts(authority) for domain in domains}

    def esc1(self, authority, domains):
        """The requester chooses the subject of a login certificate."""
        found = set()
        for template in self.published[authority]:
            if self.issues_login_certificates(template) and self.get(template, "enrolleesuppliessubject"):
                found |= self.principals_with_all(self.enrollers(template), self.with_right(authority, "Enroll"))
        return {(p, "ADCSESC1", domain) for p in found for domain in domains}

    def esc3(self, authority, domains):
        """The requester becomes an enrollment agent, and then requests a login certificate for another account."""
        found = set()
        for target in self.published[authority]:
            if not self.get(target, "authenticationenabled") or self.get(target, "requiresmanagerapproval"):
                continue
            for agent in self.sources["EnrollOnBehalfOf", target]:
                if self.get(agent, "requiresmanagerapproval") or not self.needs_no_signature(agent):
                    continue
                for first in self.targets["PublishedTo", agent]:
                    principals = self.principals_with_all(
                        self.enrollers(agent), self.enrollers(target),
                        self.with_right(first, "Enroll"), self.with_right(authority, "Enroll"))
                    found |= {(p, "ADCSESC3", domain) for p in self.with_dns_name(principals, agent)
                              for domain in domains & self.domains[first]}
        return found

    def esc4(self, authority, domains):
        """The requester can change a template so that it allows ESC1."""
        found, on_authority = set(), self.with_right(authority, "Enroll")
        for template in self.published[authority]:
            found |= self.principals_with_all(
                on_authority, self.with_right(template, "Owns", "GenericAll", "WriteDacl", "WriteOwner"))
            found |= self.principals_with_all(on_authority, self.with_right(template, "GenericWrite"),
                                              self.with_right(template, "Enroll", "AllExtendedRights"))
        return {(p, "ADCSESC4", domain) for p in found for domain in domains}

    def esc6(self, authority, domains):
        """
        The CA accepts any name that a requester adds to a request, and a domain controller accepts the
        certificate, because (a) the template leaves out the SID or (b) the domain controller reads the UPN only.
        """
        if not self.get(authority, "isuserspecifiessanenabled"):
            return set()
        found = set()
        for template in self.published[authority]:
            if self.get(template, "requiresmanagerapproval") or not self.needs_no_signature(template):
                continue
            types = []
            if self.get(template, "nosecurityextension") and self.get(template, "authenticationenabled"):
                types += [("ADCSESC6a", domain) for domain in domains]
            if self.get(template, "schannelauthenticationenabled"):
                types += [("ADCSESC6b", domain) for domain in domains if self.accepts_upn(domain)]
            if types:
                principals = self.principals_with_all(self.enrollers(template), self.with_right(authority, "Enroll"))
                found |= {(p, *end) for p in self.with_dns_name(principals, template) for end in types}
        return found

    def esc16(self, authority, domains):
        """As ESC6, but the CA leaves the SID out of all certificates."""
        if (not self.get(authority, "isuserspecifiessanenabled")
                or SID_EXTENSION not in self.get(authority, "disabledextensions")):
            return set()
        found = set()
        for template in self.published[authority]:
            if self.issues_login_certificates(template):
                principals = self.principals_with_all(self.enrollers(template), self.with_right(authority, "Enroll"))
                found |= self.with_dns_name(principals, template)
        return {(p, "ADCSESC16", domain) for p in found for domain in domains}

    def esc9(self, authority, domains):
        """A template leaves out the SID, and a domain controller accepts such certificates."""
        domains = {domain for domain in domains if self.accepts_missing_sid(domain)}
        templates = [t for t in self.published[authority] if domains and self.issues_login_certificates(t)
                     and self.get(t, "nosecurityextension") and not self.get(t, "enrolleesuppliessubject")]
        return self.renamed_accounts("ADCSESC9", templates, authority, domains)

    def esc10(self, authority, domains):
        """A domain controller reads the UPN only, so the template does not need to leave out the SID."""
        domains = {domain for domain in domains if self.accepts_upn(domain)}
        templates = [t for t in self.published[authority] if domains and self.get(t, "schannelauthenticationenabled")
                     and not self.get(t, "requiresmanagerapproval") and self.needs_no_signature(t)
                     and not self.get(t, "enrolleesuppliessubject")]
        return self.renamed_accounts("ADCSESC10", templates, authority, domains)

    def renamed_accounts(self, name, templates, authority, domains):
        """
        The attacker controls a user or computer that can enroll, and gives it the name of another account:
        (a) the UPN, or (b) the DNS name of a computer.
        """
        found = set()
        for template in templates:
            victims = self.accounts_that_enroll(template, authority) & self.controllers.keys()
            if self.get(template, "subjectaltrequireupn") or self.get(template, "subjectaltrequirespn"):
                found |= {(p, name + "a") for v in self.with_dns_name(victims, template) for p in self.controllers[v]}
            if self.get(template, "subjectaltrequiredns"):
                found |= {(p, name + "b") for v in victims if self.is_type(v, "Computer") for p in self.controllers[v]}
        return {(*start, domain) for start in found for domain in domains}

    def accounts_that_enroll(self, template, authority):
        """Single accounts that may enroll on the template and on the CA."""
        accounts, for_all = [], []
        for principals in (self.enrollers(template), self.with_right(authority, "Enroll")):
            reach = set(principals).union(*(self.members(p) for p in principals))
            accounts.append({p for p in reach if not self.is_type(p, "Group")})
            for_all.append(bool(reach & self.groups_of_all))
        if not any(for_all):
            return accounts[0] & accounts[1]
        # If all accounts have one of the two rights, the other right decides
        return (accounts[1] if for_all[0] else set()) | (accounts[0] if for_all[1] else set())

    def accepts_missing_sid(self, domain):
        """A domain controller does not enforce the SID in a certificate."""
        return any(NODES[i]["properties"].get("strongcertificatebindingenforcementraw") in (-1, 0, 1)
                   for i in self.sources["DCFor", domain])

    def accepts_upn(self, domain):
        """A domain controller accepts the UPN only for a login over TLS. The number -1 means: no value."""
        values = [NODES[i]["properties"].get("certificatemappingmethodsraw", -1) for i in self.sources["DCFor", domain]]
        return any(value != -1 and value & UPN_MAPPING for value in values)

    def esc13(self, authority, domains):
        """A login with the certificate gives the rights of the group that is linked to its issuance policy."""
        found = set()
        for template in self.published[authority]:
            if not self.issues_login_certificates(template):
                continue
            for policy in self.targets["ExtendedByPolicy", template]:
                for group in self.targets["OIDGroupLink", policy]:
                    if self.is_in_a_domain(group, domains):
                        principals = self.principals_with_all(self.with_right(authority, "Enroll"),
                                                              self.enrollers(template))
                        found |= {(p, "ADCSESC13", group) for p in self.with_dns_name(principals, template)}
        return found

    def is_in_a_domain(self, group, domains):
        seen, stack = {group}, [group]
        while stack:
            for parent in self.sources["Contains", stack.pop()]:
                if parent in domains:
                    return True
                if parent not in seen:
                    seen.add(parent)
                    stack.append(parent)
        return False
