"""
Relationships of a tenant that BloodHound CE computes from directory roles and permissions of Microsoft Graph.

We follow the conditions of BloodHound CE v9.11.2 (packages/go/analysis/azure/post.go and role.go), so that a
graph file has the same relationships as BloodHound after an upload. The exporter therefore leaves out every
relationship with the property "computed".

A group passes on a role only if it is role-assignable, and only to its direct members. Objects count for a
tenant only if the tenant contains them directly. The service principal of an agent has no such relationship,
because an agent identity has no credentials of its own. Otherwise, an application administrator would
seem to be able to add a secret to it.
"""
from collections import defaultdict

from adsynth.DATABASE import EDGES, NODES, edge_operation
from adsynth.adsynth_templates.cloud_roles import (
    DIRECTORY_ROLES, GLOBAL_ADMINISTRATOR, HELPDESK_ADMINISTRATOR, PRIVILEGED_AUTHENTICATION_ADMINISTRATOR,
    PRIVILEGED_ROLE_ADMINISTRATOR)

PRINCIPALS = ("AZServicePrincipal", "ManagedIdentity")      # both are service principals in BloodHound
ROLE_NAMES = {template_id: name for name, template_id in DIRECTORY_ROLES.items()}

TENANT_RELATIONSHIPS = {
    GLOBAL_ADMINISTRATOR: "AZGlobalAdmin",
    PRIVILEGED_ROLE_ADMINISTRATOR: "AZPrivilegedRoleAdmin",
    PRIVILEGED_AUTHENTICATION_ADMINISTRATOR: "AZPrivilegedAuthAdmin",
}
RESET_ALL_PASSWORDS = (GLOBAL_ADMINISTRATOR, PRIVILEGED_AUTHENTICATION_ADMINISTRATOR)

# Role -> roles of the users whose password it can reset, in addition to users without a role
RESET_SOME_PASSWORDS = {
    "User Administrator": {"User Administrator", "Reports Reader", "Message Center Reader", HELPDESK_ADMINISTRATOR,
                           "Directory Readers", "Groups Administrator"},
    HELPDESK_ADMINISTRATOR: {"Reports Reader", "Message Center Reader", HELPDESK_ADMINISTRATOR, "Directory Readers"},
}
ADD_MEMBERS_TO_ALL_GROUPS = (GLOBAL_ADMINISTRATOR, PRIVILEGED_ROLE_ADMINISTRATOR)
ADD_MEMBERS_TO_OTHER_GROUPS = ("Groups Administrator", "User Administrator")      # not to role-assignable groups
ADD_SECRET = ("Application Administrator", "Cloud Application Administrator")
ADD_OWNER = ("Hybrid Identity Administrator",)

PERMISSIONS_ON_GROUPS = {
    "AZMGDirectory_ReadWrite_All": ("AZMGAddMember", "AZMGAddOwner"),
    "AZMGGroup_ReadWrite_All": ("AZMGAddMember", "AZMGAddOwner"),
    "AZMGGroupMember_ReadWrite_All": ("AZMGAddMember",),
}


def add_computed_cloud_edges():
    """Compute the relationships of all tenants from the whole graph, and add them to it."""
    for start, edge_type, end in sorted(compute_cloud_edges()):
        edge_operation(start, end, edge_type, ["computed"], [True])


def compute_cloud_edges():
    index = {node["id"]: i for i, node in enumerate(NODES)}
    targets = defaultdict(list)         # (type, start) -> ends
    sources = defaultdict(list)         # (type, end) -> starts
    for edge in EDGES:
        if edge["label"].startswith("AZ"):
            start, end = index[edge["start"]["id"]], index[edge["end"]["id"]]
            targets[edge["label"], start].append(end)
            sources[edge["label"], end].append(start)

    result = set()
    for tenant, node in enumerate(NODES):
        if node["labels"][-1] == "AZTenant":
            result |= TenantView(tenant, targets, sources).compute()
    return result


class TenantView:

    def __init__(self, tenant, targets, sources):
        self.tenant, self.sources = tenant, sources
        objects = defaultdict(list)
        for i in targets["AZContains", tenant]:
            objects[NODES[i]["labels"][-1]].append(i)
        self.users, self.groups = set(objects["AZUser"]), objects["AZGroup"]
        self.principals = {i for label in PRINCIPALS for i in objects[label]}
        self.applications = self.principals | set(objects["AZApp"])
        self.roles = {ROLE_NAMES.get(NODES[i]["properties"]["roleTemplateId"], NODES[i]["properties"]["name"]): i
                      for i in objects["AZRole"]}
        self.protected_groups = {g for g in self.groups if NODES[g]["properties"].get("isAssignableToRole") is True}
        self.holders = {name: self.find_holders(role) for name, role in self.roles.items()}

    def find_holders(self, role):
        """Accounts and groups with a role, directly or through a role-assignable group."""
        holders = set()
        for holder in self.sources["AZHasRole", role]:
            if NODES[holder]["labels"][-1] != "AZGroup":
                holders.add(holder)
            elif holder in self.protected_groups:
                holders.add(holder)
                holders.update(member for member in self.sources["AZMemberOf", holder]
                               if NODES[member]["labels"][-1] != "AZGroup")
        return holders

    def with_role(self, names):
        return set().union(*(self.holders.get(name, set()) for name in names))

    def with_permission(self, permission):
        return {start for resource in self.principals for start in self.sources[permission, resource]}

    def compute(self):
        found = set()

        def add(starts, edge_type, ends):
            found.update((start, edge_type, end) for start in starts for end in ends)

        def roles(names):
            return [self.roles[name] for name in names if name in self.roles]

        for name, edge_type in TENANT_RELATIONSHIPS.items():
            add(self.holders.get(name, ()), edge_type, [self.tenant])

        # Passwords
        add(roles(RESET_ALL_PASSWORDS), "AZResetPassword", self.users)
        in_protected_group = {user for group in self.protected_groups for user in self.sources["AZMemberOf", group]}
        for name, allowed in RESET_SOME_PASSWORDS.items():
            other_roles = self.with_role(set(self.roles) - allowed)
            add(roles([name]), "AZResetPassword", self.users - other_roles - in_protected_group)

        # Groups
        accounts = self.users | self.principals
        other_groups = [group for group in self.groups if group not in self.protected_groups]
        add(self.with_role(ADD_MEMBERS_TO_ALL_GROUPS) & accounts, "AZAddMembers", self.groups)
        add(self.with_role(ADD_MEMBERS_TO_OTHER_GROUPS) & accounts, "AZAddMembers", other_groups)
        for permission, edge_types in PERMISSIONS_ON_GROUPS.items():
            for edge_type in edge_types:
                add(self.with_permission(permission), edge_type, other_groups)

        # Applications, service principals and roles
        add(roles(ADD_SECRET), "AZAddSecret", self.applications)
        add(roles(ADD_OWNER), "AZAddOwner", self.applications)
        for edge_type in ("AZMGAddSecret", "AZMGAddOwner"):
            add(self.with_permission("AZMGApplication_ReadWrite_All"), edge_type, self.applications)
        add(self.with_permission("AZMGAppRoleAssignment_ReadWrite_All"), "AZMGGrantAppRoles", [self.tenant])
        add(self.with_permission("AZMGRoleManagement_ReadWrite_Directory"), "AZMGGrantRole", self.roles.values())
        return found
