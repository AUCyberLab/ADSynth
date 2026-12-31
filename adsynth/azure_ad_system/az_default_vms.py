import uuid
import random
from adsynth.azure_ad_system.common import az_create_node
from adsynth.utils.parameters import get_int_param_value, get_perc_param_value

def az_create_vms(tenant_id, subscriptions, params):
    num_vms = get_int_param_value("AZVM", "nVMs", params)
    enabled_perc = get_perc_param_value("AZVM", "enabled", params)
    
    vms = []
    for i in range(num_vms):
        vm_id = str(uuid.uuid4()).upper()
        subscription_id = random.choice(subscriptions) if subscriptions else tenant_id
        az_create_node("AZVM", vm_id, subscription_id, {
            "name": f"VM_{i+1}",
            "tenantid": tenant_id,
            "subscriptionId": subscription_id,
            "displayName": f"Virtual Machine {i+1}",
            "enabled": random.random() * 100 < enabled_perc,
        })
        vms.append(vm_id)
    
    return vms
