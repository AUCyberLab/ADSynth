"""
Directory roles of Microsoft Entra ID, and permissions of Microsoft Graph, for generate_hybrid_v2.

Sources:
  Roles and their fixed identifiers:
    https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference
  Roles and permissions that an agent can get, and blocked ones:
    https://learn.microsoft.com/en-us/entra/agent-id/authorization-agent-id
    https://learn.microsoft.com/en-us/graph/api/resources/agentid-platform-overview
  Relationships that BloodHound CE computes from a role:
    packages/go/analysis/azure/post.go of BloodHound v9.11.2
"""

GLOBAL_ADMINISTRATOR = "Global Administrator"
PRIVILEGED_ROLE_ADMINISTRATOR = "Privileged Role Administrator"
PRIVILEGED_AUTHENTICATION_ADMINISTRATOR = "Privileged Authentication Administrator"
HELPDESK_ADMINISTRATOR = "Helpdesk Administrator"
AI_ADMINISTRATOR = "AI Administrator"
AGENT_ID_ADMINISTRATOR = "Agent ID Administrator"

# Roles of every tenant with cloud content: name -> identifier of the role template
DIRECTORY_ROLES = {
    GLOBAL_ADMINISTRATOR: "62e90394-69f5-4237-9190-012177145e10",
    PRIVILEGED_ROLE_ADMINISTRATOR: "e8611ab8-c189-46e8-94e1-60213ab1f814",
    PRIVILEGED_AUTHENTICATION_ADMINISTRATOR: "7be44c8a-adaf-4e2a-84d6-ab2649e08a13",
    "Application Administrator": "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3",
    "Cloud Application Administrator": "158c047a-c907-4556-b7ef-446551a6b5f7",
    "User Administrator": "fe930be7-5e62-47db-91af-98c3a49a38b1",
    "Groups Administrator": "fdd7a751-b60b-444a-984c-02652fe8fa1c",
    "Hybrid Identity Administrator": "8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2",
    HELPDESK_ADMINISTRATOR: "729827e3-9c14-49f7-bb1b-9608f156bbb8",
    "Directory Readers": "88d8e3e3-8f55-4a1e-953a-9b9898b8876b",
    "Global Reader": "f2ef992c-3afb-46b9-b7cf-a126ee74c451",
    "Message Center Reader": "790c1fb9-7f7d-4f88-86a1-ef1f95c05c1b",
    "Reports Reader": "4a5d8f65-41da-4de4-8968-e035b65339cf",
    "Security Reader": "5d6b6bb7-de71-4623-b4af-96380a352509",
}

# Roles with one administrator account each. Global Administrator has its own setting, and the
# Helpdesk Administrator role belongs to a group.
ADMINISTRATOR_ROLES = (
    PRIVILEGED_ROLE_ADMINISTRATOR, PRIVILEGED_AUTHENTICATION_ADMINISTRATOR, "Application Administrator",
    "Cloud Application Administrator", "User Administrator", "Groups Administrator",
    "Hybrid Identity Administrator")

# Roles that control the whole tenant
TENANT_CONTROL_ROLES = (
    GLOBAL_ADMINISTRATOR, PRIVILEGED_ROLE_ADMINISTRATOR, PRIVILEGED_AUTHENTICATION_ADMINISTRATOR)

# Roles that exist only together with agent identities. Both can change the credentials of every blueprint.
AGENT_ROLES = {
    AGENT_ID_ADMINISTRATOR: "db506228-d27e-4b7d-95e5-295956d6615f",
    AI_ADMINISTRATOR: "d2562ede-74db-457e-a7b6-544e236ebb61",
}
BLUEPRINT_CREDENTIAL_ROLES = (GLOBAL_ADMINISTRATOR, AGENT_ID_ADMINISTRATOR, AI_ADMINISTRATOR)

# Roles that we give to agents. All are on Microsoft's list of allowed roles. The list also has Knowledge
# Administrator and Knowledge Manager, which can add members to groups. We leave them out.
AGENT_READER_ROLES = (
    "Directory Readers", "Global Reader", "Message Center Reader", "Reports Reader", "Security Reader")

MICROSOFT_GRAPH = "Microsoft Graph"
MICROSOFT_GRAPH_APP_ID = "00000003-0000-0000-C000-000000000000"

# Application permissions as relationship types of BloodHound. The first two control the whole tenant. The third
# controls all applications, and therefore the tenant only if one of these has another strong permission.
TENANT_PERMISSIONS = ("AZMGRoleManagement_ReadWrite_Directory", "AZMGAppRoleAssignment_ReadWrite_All")
CONTROL_PERMISSIONS = TENANT_PERMISSIONS + ("AZMGApplication_ReadWrite_All",)
GROUP_PERMISSIONS = ("AZMGGroup_ReadWrite_All", "AZMGGroupMember_ReadWrite_All")

# Permissions that we give to agents. None of them is on Microsoft's list of blocked permissions.
AGENT_APPLICATION_PERMISSIONS = (
    "User.Read.All", "Group.Read.All", "Directory.Read.All", "Mail.Read", "Mail.Send", "Reports.Read.All",
    "AuditLog.Read.All", "Application.Read.All", "Presence.Read.All")
AGENT_DELEGATED_PERMISSIONS = ("User.Read", "Mail.Read", "Files.Read", "Tasks.Read")
