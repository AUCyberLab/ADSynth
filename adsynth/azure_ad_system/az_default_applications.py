import uuid
import random
from adsynth.azure_ad_system.common import az_create_edge, az_create_node
from adsynth.utils.parameters import get_int_param_value, get_perc_param_value


def az_create_default_applications(tenant_id, service_principals, params):
    default_apps = [
        # From what I could find, the Azure Portal is the only default system application for new tenants
        # Could potentially include other Microsoft applications
        {"name": "Azure Portal", "displayName": "Azure Portal"}
    ]
    apps = []
    for app in default_apps:
        app_id = str(uuid.uuid4()).upper()
        az_create_node("AZApp", app_id, tenant_id, {
            "name": app["name"],
            "tenantid": tenant_id,
            "appId": str(uuid.uuid4()).upper(),
            "displayName": app["displayName"]
        })
        if service_principals:
            sp_id = random.choice(service_principals)
            az_create_edge(app_id, sp_id, "AZRunsAs")
        apps.append(app_id)
    return apps


def az_create_applications(tenant_id, service_principals, params):
    num_apps = get_int_param_value("AZApp", "nApplications", params)
    sp_assign_prob = get_perc_param_value("AZApp", "spAssignmentProbability", params)

    apps = []

    # First create default applications
    apps = az_create_default_applications(tenant_id, service_principals, params)
    # Then generate arbitrary applications
    for i in range(num_apps):
        app_id = str(uuid.uuid4()).upper()
        az_create_node("AZApp", app_id, tenant_id, {
            "name": f"App_{i+1}",
            "tenantid": tenant_id,
            "appId": str(uuid.uuid4()).upper(),
            "displayName": f"Application {i+1}"
        })
        if service_principals and random.random() * 100 < sp_assign_prob:
            sp_id = random.choice(service_principals)
            az_create_edge(app_id, sp_id, "AZRunsAs")
        apps.append(app_id)

    return (apps)
