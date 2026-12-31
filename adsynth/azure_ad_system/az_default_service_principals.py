import uuid
from adsynth.azure_ad_system.common import az_create_node
from adsynth.utils.parameters import get_int_param_value


def az_create_service_principals(tenant_id, params):
    num_sps = get_int_param_value("AZServicePrincipal", "nServicePrincipals", params)

    sps = []
    for i in range(num_sps):
        sp_id = str(uuid.uuid4()).upper()
        az_create_node("AZServicePrincipal", sp_id, tenant_id, {
            "name": f"SP_{i+1}",
            "tenantid": tenant_id,
            "appId": str(uuid.uuid4()).upper(),
            "displayName": f"Service Principal {i+1}"
        })
        sps.append(sp_id)

    return (sps)
