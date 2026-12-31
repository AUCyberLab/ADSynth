import uuid
import random
from adsynth.azure_ad_system.common import az_create_edge, az_create_node
from adsynth.helpers.getters import get_threshold_values
from adsynth.utils.parameters import get_int_param_value

def az_create_management_groups(tenant_id, subscriptions, params):
    num_mgs = get_int_param_value("AZManagementGroup", "nManagementGroups", params)
    subs_per_group = get_threshold_values("AZManagementGroup", "subscriptionsPerGroup", params)
    # In Azure, a subscription has only one parent
    free_subs = list(subscriptions)
    
    management_groups = []
    for i in range(num_mgs):
        mg_id = str(uuid.uuid4()).upper()
        az_create_node("AZManagementGroup", mg_id, tenant_id, {
            "name": f"MG_{i+1}",
            "tenantid": tenant_id,
            "displayName": f"Management Group {i+1}"
        })
        
        # Link to subscriptions. The later groups get fewer or none if the tenant has too few
        num_subs = min(random.randint(subs_per_group[0], subs_per_group[1]), len(free_subs))
        for sub_id in random.sample(free_subs, num_subs):
            az_create_edge(mg_id, sub_id, "AZContains")
            free_subs.remove(sub_id)
        
        management_groups.append(mg_id)
    
    return management_groups
