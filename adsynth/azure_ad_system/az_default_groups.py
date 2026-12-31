import uuid
from adsynth.azure_ad_system.common import az_create_node
from adsynth.utils.parameters import get_int_param_value

DEFAULT_GROUPS = [ # These are the default system groups BloodHound expects
    {"name": "All Users", "is_privileged": False},
    {"name": "Global Admins", "is_privileged": True}
]

def az_create_default_groups(tenant_id, params):
    groups = []
    for group in DEFAULT_GROUPS:
        group_id = str(uuid.uuid4()).upper()
        az_create_node("AZGroup", group_id, tenant_id, {
            "name": group["name"],
            "tenantid": tenant_id,
            "displayName": group["name"]
        })
        groups.append(group_id)

    return groups


def az_create_groups(tenant_id, params):
    num_groups = get_int_param_value("AZGroup", "nGroups", params)

    groups = []
    # First, populate with default system groups
    groups = az_create_default_groups(tenant_id, params)
    # Now generate arbitrary groups
    for i in range(num_groups):
        group_id = str(uuid.uuid4()).upper()
        az_create_node("AZGroup", group_id, tenant_id, {
            "name": f"Group_{i+1}",
            "tenantid": tenant_id,
            "displayName": f"Group_{i+1}",
        })
        groups.append(group_id)
    
    return (groups)
