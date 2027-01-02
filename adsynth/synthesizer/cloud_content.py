"""
Content of the Entra ID tenants of generate_hybrid_v2: directory roles and administrators, groups,
subscriptions, resource groups, virtual machines, key vaults, applications, and the rights on them.

The part is off by default (setting CloudContent.enabled). It runs after all other parts of a graph and has
its own random numbers, which depend only on the seed. With this part switched on, all other objects and
relationships therefore stay the same. The misconfigurations have a second sequence of random numbers, and
they only add relationships.

The numbers and the distribution of the rights are our assumption. The posture of a tenant changes only the
chance of a misconfiguration.
"""
import random
import uuid

from adsynth.DATABASE import (
    EDGES, NODE_GROUPS, NODES, RUN_ID, TENANT_METADATA, edge_operation, get_node_index, node_operation)
from adsynth.adsynth_templates.cloud_roles import (
    ADMINISTRATOR_ROLES, CONTROL_PERMISSIONS, DIRECTORY_ROLES, GLOBAL_ADMINISTRATOR, GROUP_PERMISSIONS,
    HELPDESK_ADMINISTRATOR, MICROSOFT_GRAPH, MICROSOFT_GRAPH_APP_ID, TENANT_CONTROL_ROLES,
    TENANT_PERMISSIONS)
from adsynth.helpers.getters import get_single_int_param_value
from adsynth.utils.parameters import get_dict_param_value, get_int_param_value, get_perc_param_value

DEPARTMENTS = ("Engineering", "Finance", "HR", "IT", "Legal", "Marketing", "Operations", "Sales")
CLOUD_DEPARTMENTS = ("Engineering", "IT", "Operations")     # only their teams get rights on Azure resources
ENVIRONMENTS = ("Production", "Development", "Shared Services", "Test", "Analytics")

AD_ADMINISTRATOR_GROUPS = ("ADMINISTRATORS", "DOMAIN ADMINS", "ENTERPRISE ADMINS", "SCHEMA ADMINS")

# An account cannot take over an object through these relationships, so an attack path must not follow them
NOT_TRAVERSABLE = {"traversable": False}


def cloud_content_enabled(parameters):
    return get_perc_param_value("CloudContent", "enabled", parameters) > 0


def get_seed_number(parameters):
    """The seed, or a new random number for the seed 0, which means: no seed."""
    seed = get_single_int_param_value("seed", parameters)
    return seed if seed > 0 else random.SystemRandom().getrandbits(64)


def chance_of_posture(section, tenant_id, parameters):
    """Chance of a misconfiguration, in percent, for the posture of a tenant."""
    chances = get_dict_param_value(section, "misconfigured", parameters)
    posture = TENANT_METADATA[tenant_id]["posture"]
    value = chances.get(posture, 0)
    if type(value) not in (int, float) or not 0 <= value <= 100:
        raise ValueError(f"{section}.misconfigured needs a percentage from 0 to 100 for {posture}, not {value}")
    return value


def create_cloud_content(tenants, parameters):
    """Add the content to each tenant, and return it with a list of misconfigurations for each tenant."""
    number = get_seed_number(parameters)
    contents, administrators = [], find_ad_administrators()
    for i, tenant in enumerate(tenants):
        content = CloudContent(tenant, parameters, random.Random(f"Cloud content {number} {i}"))
        content.ordinary_users = [user for user in content.users if user not in administrators]
        content.create()
        content.add_misconfigurations(random.Random(f"Cloud misconfigurations {number} {i}"))
        contents.append(content)
    return contents


def find_ad_administrators():
    """
    Cloud accounts of the administrators and the built-in accounts of AD.

    Such an account gets no misconfiguration, because it controls a domain or belongs to no person.
    """
    index = {node["id"]: i for i, node in enumerate(NODES)}
    members, cloud_accounts = {}, {}
    for edge in EDGES:
        if edge["label"] in ("MemberOf", "SYNCED_TO"):
            start, end = index[edge["start"]["id"]], index[edge["end"]["id"]]
            if edge["label"] == "MemberOf":
                members.setdefault(end, []).append(start)
            else:
                cloud_accounts.setdefault(start, []).append(end)

    def account(i):
        return NODES[i]["properties"].get("name", "").split("@")[0].upper()

    found = {i for i in NODE_GROUPS["Group"] if account(i) in AD_ADMINISTRATOR_GROUPS}
    stack = list(found)
    while stack:
        for member in members.get(stack.pop(), []):
            if member not in found:
                found.add(member)
                stack.append(member)
    found.update(i for i in NODE_GROUPS["User"]
                 if account(i) in ("ADMINISTRATOR", "GUEST", "KRBTGT") or account(i).endswith("DEFAULT ADMIN USER"))
    return {cloud for i in found for cloud in cloud_accounts.get(i, [])}


class CloudContent:

    def __init__(self, tenant, parameters, rng):
        self.id, self.name, self.parameters, self.rng = tenant["id"], tenant["name"], parameters, rng
        self.index = get_node_index(self.id, "objectid")
        self.misconfigurations = []

        def of_tenant(label):
            return [i for i in NODE_GROUPS[label]
                    if self.id in (NODES[i]["properties"].get("tenantid"), NODES[i]["properties"].get("tenantId"))]

        self.users = of_tenant("AZUser")            # regular users, which come from AD
        self.service_principals = of_tenant("AZServicePrincipal")
        self.managed_identities = of_tenant("ManagedIdentity")

    # --- Helpers ---------------------------------------------------------------------------------------

    def new_id(self, rng=None):
        return str(uuid.UUID(int=(rng or self.rng).getrandbits(128), version=4)).upper()

    def add_node(self, label, display_name, container=None, object_id=None, contained=True, **properties):
        """Create an object of the tenant. Without a container, the tenant itself contains it."""
        values = {"labels": label, "name": f"{display_name}@{self.name}", "displayName": display_name,
                  "tenantid": self.id, "plane": "Entra", "runId": RUN_ID, **properties}
        values["objectid"] = object_id or self.new_id()
        index = node_operation(label, list(values), list(values.values()), values["objectid"])
        if contained:
            self.add_edge(self.index if container is None else container, "AZContains", index)
        return index

    @staticmethod
    def add_edge(start, edge_type, end, properties=None):
        properties = properties or {}
        edge_operation(start, end, edge_type, list(properties), list(properties.values()))

    def percent(self, chance, rng=None):
        return (rng or self.rng).random() * 100 < chance

    def number_for_users(self, setting):
        """One object for a number of users, and at least one."""
        return max(1, len(self.users) // get_int_param_value("CloudContent", setting, self.parameters))

    # --- Objects and rights ----------------------------------------------------------------------------

    def create(self):
        # BloodHound finds the users of a tenant through this relationship
        for user in self.users:
            self.add_edge(self.index, "AZContains", user)
        self.roles = {}
        self.add_roles(DIRECTORY_ROLES)
        self.graph = self.add_node("AZServicePrincipal", MICROSOFT_GRAPH, appId=MICROSOFT_GRAPH_APP_ID,
                                   isAIAgent=False)
        self.create_administrators()
        self.create_groups()
        self.create_azure_resources()
        self.create_applications()
        self.assign_rights_to_workloads()

    def add_roles(self, roles):
        for name, template_id in roles.items():
            self.roles[name] = self.add_node(
                "AZRole", name, object_id=f"{template_id}@{self.id}".upper(), roleTemplateId=template_id)

    def add_administrator(self, role, suffix=""):
        """A cloud-only account for one directory role, as Microsoft recommends for administrators."""
        account = f"admin.{role.lower().replace(' ', '.')}{suffix}"
        index = self.add_node("AZUser", account, userPrincipalName=f"{account}@{self.name}".lower(),
                              enabled=True, syncedFromOnPremises=False)
        NODES[index]["properties"]["name"] = f"{account}@{self.name}".lower()
        self.add_edge(index, "AZHasRole", self.roles[role])
        return index

    def create_administrators(self):
        number = get_int_param_value("CloudContent", "nGlobalAdmins", self.parameters)
        self.administrators = [self.add_administrator(GLOBAL_ADMINISTRATOR, i + 1) for i in range(number)]
        self.administrators += [self.add_administrator(role) for role in ADMINISTRATOR_ROLES]

    def add_group(self, name, group_type="Security", membership="Assigned", role_assignable=False):
        return self.add_node("AZGroup", name, groupType=group_type, membershipType=membership,
                             securityEnabled=group_type == "Security", isAssignableToRole=role_assignable)

    def create_groups(self):
        rng = self.rng

        # A group can get a directory role only if it is role-assignable
        self.helpdesk = self.add_group("Helpdesk", role_assignable=True)
        self.add_edge(self.helpdesk, "AZHasRole", self.roles[HELPDESK_ADMINISTRATOR])
        for user in rng.sample(self.users, min(len(self.users), 2 + len(self.users) // 250)):
            self.add_edge(user, "AZMemberOf", self.helpdesk)
        self.platform_admins = self.add_group("Azure Platform Administrators", role_assignable=True)
        for account in self.administrators[:2]:
            self.add_edge(account, "AZMemberOf", self.platform_admins)

        kinds = (("Security", "Assigned"), ("Security", "Dynamic"), ("Microsoft 365", "Assigned"),
                 ("Microsoft 365", "Dynamic"))
        self.groups, self.cloud_teams = [], []
        for i in range(self.number_for_users("usersPerGroup")):
            # The first group is a security group of Engineering, so that the rights on resources always have an owner
            kind = kinds[0] if i == 0 else rng.choices(kinds, weights=(50, 15, 30, 5))[0]
            department = DEPARTMENTS[i % len(DEPARTMENTS)]
            self.groups.append(self.add_group(f"{department} Team {i // len(DEPARTMENTS) + 1}", *kind))
            if department in CLOUD_DEPARTMENTS and kind[0] == "Security":
                self.cloud_teams.append(self.groups[-1])
        self.security_groups = [g for g in self.groups if NODES[g]["properties"]["groupType"] == "Security"]
        for user in self.users:
            for group in rng.sample(self.groups, min(len(self.groups), rng.choices((1, 2, 3), (60, 30, 10))[0])):
                self.add_edge(user, "AZMemberOf", group)

    def create_azure_resources(self):
        rng = self.rng
        root = self.add_node("AZManagementGroup", "Tenant Root Group")
        self.add_edge(self.platform_admins, "AZOwner", root)

        self.subscriptions, self.resource_groups = [], []
        for i in range(get_int_param_value("CloudContent", "nSubscriptions", self.parameters)):
            name = ENVIRONMENTS[i % len(ENVIRONMENTS)] + (f" {i // len(ENVIRONMENTS) + 1}" if i >= len(ENVIRONMENTS) else "")
            subscription = self.add_node("AZSubscription", name, container=root)
            self.subscriptions.append(subscription)
            for j in range(rng.randint(2, 4)):
                resource_group = self.add_node("AZResourceGroup", f"rg-{name.lower().replace(' ', '-')}-{j + 1}",
                                               container=subscription)
                self.resource_groups.append(resource_group)
                self.add_edge(rng.choice(self.cloud_teams), "AZContributor", resource_group)

        # Each managed identity of the type SystemAssigned belongs to exactly one machine
        by_type = {"SystemAssigned": [], "UserAssigned": []}
        for identity in self.managed_identities:
            by_type[NODES[identity]["properties"]["miType"]].append(identity)
        number = max(self.number_for_users("usersPerVM"), len(by_type["SystemAssigned"]))
        self.machines = [self.add_node("AZVM", f"vm-{i + 1}", container=rng.choice(self.resource_groups),
                                       operatingSystem=rng.choices(("Windows", "Linux"), (60, 40))[0])
                         for i in range(number)]
        for machine, identity in zip(rng.sample(self.machines, number), by_type["SystemAssigned"]):
            self.add_edge(machine, "AZManagedIdentity", identity)
        for identity in by_type["UserAssigned"]:
            for machine in rng.sample(self.machines, min(number, rng.randint(1, 2))):
                self.add_edge(machine, "AZManagedIdentity", identity)
        for machine in self.machines:
            self.add_edge(rng.choice(self.cloud_teams), "AZVMAdminLogin", machine)
            if self.percent(30):
                self.add_edge(rng.choice(self.cloud_teams), "AZVMContributor", machine)

        self.key_vaults = [self.add_node("AZKeyVault", f"kv-{i + 1}", container=rng.choice(self.resource_groups))
                           for i in range(self.number_for_users("usersPerKeyVault"))]
        for vault in self.key_vaults:
            group = rng.choice(self.cloud_teams)
            for right in ("AZGetSecrets", "AZGetKeys", "AZGetCertificates"):
                self.add_edge(group, right, vault)
            if self.percent(30):
                self.add_edge(rng.choice(self.cloud_teams), "AZKeyVaultContributor", vault)

    def create_applications(self):
        """One application for each service principal. Its owner can add a secret to it."""
        self.applications = {}
        for principal in self.service_principals:
            properties = NODES[principal]["properties"]
            application = self.add_node("AZApp", f"App {properties['name']}", appId=properties["appId"])
            self.applications[principal] = application
            self.add_edge(application, "AZRunsAs", principal)
            if properties["privilegeTier"] in ("tier0", "tier1"):
                self.add_edge(self.rng.choice(self.administrators), "AZOwns", application)
            elif self.users and self.percent(50):
                self.add_edge(self.rng.choice(self.users), "AZOwns", application)

    def assign_rights_to_workloads(self):
        """Rights of the service principals and managed identities, which follow their property privilegeTier."""
        rng = self.rng
        for principal in self.service_principals:
            tier = NODES[principal]["properties"]["privilegeTier"]
            if tier == "tier0":
                self.add_edge(principal, rng.choice(CONTROL_PERMISSIONS), self.graph, NOT_TRAVERSABLE)
            elif tier == "tier1":
                if self.percent(50):
                    self.add_edge(principal, "AZContributor", rng.choice(self.subscriptions))
                else:
                    self.add_edge(principal, rng.choice(GROUP_PERMISSIONS), self.graph, NOT_TRAVERSABLE)
            elif self.percent(40):
                self.add_edge(principal, "AZGetSecrets", rng.choice(self.key_vaults))
        for identity in self.managed_identities:
            tier = NODES[identity]["properties"]["privilegeTier"]
            if tier == "tier0":
                self.add_edge(identity, "AZUserAccessAdministrator", rng.choice(self.subscriptions))
            elif tier == "tier1":
                self.add_edge(identity, "AZContributor", rng.choice(self.resource_groups))
            elif self.percent(40):
                self.add_edge(identity, "AZGetSecrets", rng.choice(self.key_vaults))

    # --- Misconfigurations -----------------------------------------------------------------------------

    def add_misconfigurations(self, rng):
        """
        synced administrator    An ordinary user has a role that controls the tenant. The account comes from AD,
                                so a password of AD opens the tenant.
        owned application       An ordinary user owns an application with a permission that controls the tenant.
        subscription owner      An ordinary group is owner of a subscription.
        """
        if not self.ordinary_users or not self.percent(chance_of_posture("CloudContent", self.id, self.parameters), rng):
            return
        kinds = ["synced administrator", "subscription owner"] + ["owned application"] * bool(self.service_principals)
        for _ in range(get_int_param_value("CloudContent", "nMisconfigurations", self.parameters)):
            kind, user = rng.choice(kinds), rng.choice(self.ordinary_users)
            if kind == "synced administrator":
                start, target = user, self.roles[rng.choice(TENANT_CONTROL_ROLES)]
                self.add_edge(start, "AZHasRole", target)
            elif kind == "owned application":
                principal = rng.choice(self.service_principals)
                start, target = user, self.applications[principal]
                self.add_edge(start, "AZOwns", target)
                self.add_edge(principal, rng.choice(TENANT_PERMISSIONS), self.graph, NOT_TRAVERSABLE)
            else:
                start, target = rng.choice(self.security_groups), rng.choice(self.subscriptions)
                self.add_edge(start, "AZOwner", target)
            self.misconfigurations.append((kind, start, target))
