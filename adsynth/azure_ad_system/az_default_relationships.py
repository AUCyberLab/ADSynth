from adsynth.azure_ad_system.az_default_roles import GLOBAL_ADMIN_ROLE
from adsynth.azure_ad_system.az_default_users import GLOBAL_ADMIN_USER
from adsynth.azure_ad_system.common import az_create_edge, az_get_name
from adsynth.helpers.getters import get_threshold_values
from adsynth.utils.parameters import get_perc_param_value
import random

def az_assign_group_memberships(groups, users, params):

    n_members_per_group = get_threshold_values("AZGroup", "nMembersPerGroup", params)

    for group_id in groups:
        num_members = random.randint(n_members_per_group[0], n_members_per_group[1])
        for user_id in random.sample(users, min(num_members, len(users))):
            az_create_edge(user_id, group_id, "AZMemberOf")

def az_assign_roles(users, groups, service_principals, roles, tenant_id, subscriptions, params):

    assign_chance_users = get_perc_param_value("AZRole", "assignChanceUsers", params)
    assign_chance_groups = get_perc_param_value("AZRole", "assignChanceGroups", params)
    assign_chance_sps = get_perc_param_value("AZRole", "assignChanceServicePrincipals", params)
    overprivileged_users = get_perc_param_value("AZMisconfig", "overprivileged_users", params)

    global_admin_roles = [r for r in roles if az_get_name(r) == GLOBAL_ADMIN_ROLE]
    other_roles = [r for r in roles if r not in global_admin_roles]
    global_admin_user = next((u for u in users if az_get_name(u) == GLOBAL_ADMIN_USER), None)

    def assign_role(principal_id, role_id):
        # Global Administrator uses tenant scope. Contributor and Reader use the scope of one subscription.
        if role_id in global_admin_roles or not subscriptions:
            scope = tenant_id
        else:
            scope = random.choice(subscriptions)
        az_create_edge(principal_id, role_id, "AZHasRole", ["scope"], [scope])

    # Assign roles to users (excluding the default Global Admin user)
    eligible_users = [u for u in users if u != global_admin_user]
    for user_id in eligible_users:
        if other_roles and random.random() * 100 < assign_chance_users:
            assign_role(user_id, random.choice(other_roles))

    # Assign Global Administrator to the overprivileged users (excluding the default Global Admin user)
    num_overprivileged = min(int(len(users) * (overprivileged_users / 100)), len(eligible_users))
    for user_id in random.sample(eligible_users, num_overprivileged):
        if global_admin_roles:
            assign_role(user_id, global_admin_roles[0])

    # Assign roles to groups
    for group_id in groups:
        if random.random() * 100 < assign_chance_groups:
            assign_role(group_id, random.choice(roles))

    # Assign roles to service principals
    for sp_id in service_principals:
        if other_roles and random.random() * 100 < assign_chance_sps:
            assign_role(sp_id, random.choice(other_roles))
