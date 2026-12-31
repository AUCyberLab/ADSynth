import uuid
import random
from adsynth.azure_ad_system.common import az_create_node
from adsynth.utils.parameters import get_int_param_value

def az_create_key_vaults(tenant_id, subscriptions, params):
    num_kvs = get_int_param_value("AZKeyVault", "nKeyVaults", params)
    
    key_vaults = []
    for i in range(num_kvs):
        kv_id = str(uuid.uuid4()).upper()
        subscription_id = random.choice(subscriptions) if subscriptions else tenant_id
        az_create_node("AZKeyVault", kv_id, subscription_id, {
            "name": f"KeyVault_{i+1}",
            "tenantid": tenant_id,
            "subscriptionId": subscription_id,
            "displayName": f"Key Vault {i+1}"
        })
        key_vaults.append(kv_id)
    
    return key_vaults
