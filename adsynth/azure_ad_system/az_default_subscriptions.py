import uuid
from adsynth.azure_ad_system.common import az_create_node
from adsynth.utils.parameters import get_int_param_value

def az_create_subscriptions(tenant_name, tenant_id, params):
    num_subscriptions = get_int_param_value("AZSubscription", "nSubscriptions", params)
    subscriptions = []
    for i in range(num_subscriptions):
        subscription_id = str(uuid.uuid4()).upper()
        az_create_node("AZSubscription", subscription_id, tenant_id, {
            "name": f"{tenant_name}_Subscription_{i+1}",
            "tenantid": tenant_id,
            "subscriptionId": str(uuid.uuid4()).upper()
        })
        subscriptions.append(subscription_id)
    
    return (subscriptions)
