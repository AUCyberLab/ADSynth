import uuid
import random
from adsynth.azure_ad_system.az_default_roles import GLOBAL_ADMIN_ROLE
from adsynth.azure_ad_system.common import az_create_edge, az_create_node, az_get_name
from adsynth.utils.parameters import get_int_param_value, get_perc_param_value

GLOBAL_ADMIN_USER = "Global Admin"

def az_create_default_users(tenant_name, tenant_id, roles, params):
    """
    Create default Azure AD users (Global Admin, Guest User) and assign
    Global Administrator role to Global Admin user.
    """
    default_users = [
        {"name": GLOBAL_ADMIN_USER, "upn": f"admin@{tenant_name.lower()}", "is_admin": True},
        {"name": "Guest User", "upn": f"guest@{tenant_name.lower()}", "is_admin": False}
    ]
    users = []

    # Find Global Administrator role ID
    global_admin_role = next((r for r in roles if az_get_name(r) == GLOBAL_ADMIN_ROLE), None)
    
    for user in default_users:
        user_id = str(uuid.uuid4()).upper()
        az_create_node("AZUser", user_id, tenant_id, {
            "name": user["name"],
            "userPrincipalName": user["upn"],
            "tenantid": tenant_id,
            "enabled": True,
            "displayName": user["name"],
            "isAdmin": user["is_admin"]
        })
        
        # Assign Global Administrator role to Global Admin user
        if user["is_admin"] and global_admin_role:
            az_create_edge(user_id, global_admin_role, "AZHasRole", ["scope"], [tenant_id])
        
        users.append(user_id)
    
    return users


def az_create_users(tenant_name, tenant_id, roles, first_names, last_names, params):
    num_users = get_int_param_value("AZUser", "nUsers", params)
    enabled_perc = get_perc_param_value("AZUser", "enabled", params)

    users = []

    # First, populate with default users
    users = az_create_default_users(tenant_name, tenant_id, roles, params)
    # Now randomly generate users
    for i in range(num_users):
        user_id = str(uuid.uuid4()).upper()
        first_name = random.choice(first_names)
        last_name = random.choice(last_names)
        upn = f"{first_name.lower()}.{last_name.lower()}@{tenant_name.lower()}"
        enabled = random.random() * 100 < enabled_perc
        az_create_node("AZUser", user_id, tenant_id, {
            "name": f"{first_name} {last_name}",
            "userPrincipalName": upn,
            "tenantid": tenant_id, 
            "enabled": enabled,
            "displayName": f"{first_name} {last_name}"
        })
        users.append(user_id)

    return (users)
