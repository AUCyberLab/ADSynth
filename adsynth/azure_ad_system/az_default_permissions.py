from adsynth.azure_ad_system.common import az_create_edge
from adsynth.utils.parameters import get_perc_param_value
import random

def az_create_permissions(users, groups, service_principals, key_vaults, vms, params):
    #print(f"Users: {len(users)}, Groups: {len(groups)}")

    # AZResetPassword
    reset_password_prob = get_perc_param_value("AZMisconfig", "reset_password", params)
    num_reset_users = int(len(users) * (reset_password_prob / 100))
    for user_id in random.sample(users, min(num_reset_users, len(users))):
        other_users = [u for u in users if u != user_id]
        if other_users:
            az_create_edge(user_id, random.choice(other_users), "AZResetPassword")

    # AZAddMember
    add_member_prob = get_perc_param_value("AZMisconfig", "add_member", params)
    num_add_members = int(len(users) * (add_member_prob / 100))
    for user_id in random.sample(users, min(num_add_members, len(users))):
        if groups:
            az_create_edge(user_id, random.choice(groups), "AZAddMembers")

    # AZAddSecret
    add_secret_prob = get_perc_param_value("AZMisconfig", "add_secret", params)
    num_add_secrets = int(len(users + service_principals) * (add_secret_prob / 100))
    principals = users + service_principals
    for principal_id in random.sample(principals, min(num_add_secrets, len(principals))):
        other_sps = [sp for sp in service_principals if sp != principal_id]
        if other_sps:
            az_create_edge(principal_id, random.choice(other_sps), "AZAddSecret")

    # AZOwns
    owns_resource_prob = get_perc_param_value("AZMisconfig", "owns_resource", params)
    num_owns = int(len(principals) * (owns_resource_prob / 100))
    resources = key_vaults + vms
    for principal_id in random.sample(principals, min(num_owns, len(principals))):
        if resources:
            az_create_edge(principal_id, random.choice(resources), "AZOwns")

    # Misconfigured group memberships
    misconfig_group_prob = get_perc_param_value("AZMisconfig", "misconfig_group_members", params)
    num_misconfig_members = int(len(users) * (misconfig_group_prob / 100))
    for user_id in random.sample(users, min(num_misconfig_members, len(users))):
        if groups:
            az_create_edge(user_id, random.choice(groups), "AZMemberOf")
