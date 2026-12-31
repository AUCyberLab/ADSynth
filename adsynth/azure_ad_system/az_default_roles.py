import uuid
from adsynth.azure_ad_system.common import az_create_node
from adsynth.helpers.getters import get_list_param_value
from adsynth.utils.parameters import get_int_param_value

GLOBAL_ADMIN_ROLE = "Global Administrator"
# Microsoft's fixed ID of this role, by which BloodHound recognizes it
# https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference
GLOBAL_ADMIN_TEMPLATE_ID = "62e90394-69f5-4237-9190-012177145e10"

def az_create_roles(tenant_id, params):
    num_roles = get_int_param_value("AZRole", "nRoles", params)
    role_names = get_list_param_value("AZRole", "defaultRoles", params)
    roles = []

    for i in range(num_roles):
        name = role_names[i % len(role_names)]  # Cycle through the default roles if needed
        role_id = str(uuid.uuid4()).upper()
        template_id = GLOBAL_ADMIN_TEMPLATE_ID if name == GLOBAL_ADMIN_ROLE else str(uuid.uuid4())
        az_create_node("AZRole", role_id, tenant_id, {
            "name": name,
            "tenantid": tenant_id,
            "roleTemplateId": template_id,
            "displayName": name
        })
        roles.append(role_id)
    
    return (roles)
