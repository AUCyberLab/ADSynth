"""
Agent identities of Microsoft Entra Agent ID in the tenants of generate_hybrid_v2.

A blueprint is the template of one or more agents and holds their credentials. Each tenant has a principal
of the blueprint, and each agent has an agent identity with a service principal, and optionally a user
account of its own. The types with the prefix AZAgent_ follow the published queries of the extension Entra
Agents of BloodHound Enterprise, which is in beta. The names can change, so this module has each of them
once, in the table below.

Control of a blueprint means control of its agents:
  - An owner of a blueprint or an agent manages its credentials or settings.
  - The roles in BLUEPRINT_CREDENTIAL_ROLES can add credentials to every blueprint of the tenant.
  - A sponsor can only disable or delete an agent and change its sponsors, so no attack path follows it.
  - A permission on Microsoft Graph gives access to data and no control of an object, so no attack path
    follows it. An agent inherits it only if the blueprint lists Microsoft Graph as inheritable and an
    administrator granted the permission to the principal of the blueprint.
  - A delegated permission counts only for a pair of an agent and a user, so no attack path follows it.

Sources:
  https://github.com/SpecterOps/bloodhound-docs/tree/main/docs/openhound/collectors/entra-agents
  https://learn.microsoft.com/en-us/entra/agent-id/agent-owners-sponsors-managers
  https://learn.microsoft.com/en-us/entra/agent-id/concept-inheritable-permissions
  https://learn.microsoft.com/en-us/entra/agent-id/agent-service-principals

The part is off by default (setting AgentIdentity.enabled) and needs the cloud content. It has its own random
numbers, which depend only on the seed, and it runs after the cloud content. With this part switched on, all
other objects and relationships therefore stay the same. The numbers of agents, owners and rights are our
assumption, because we found no public measurement.
"""
import random

from adsynth.DATABASE import NODES
from adsynth.adsynth_templates.cloud_roles import (
    AGENT_APPLICATION_PERMISSIONS, AGENT_DELEGATED_PERMISSIONS, AGENT_READER_ROLES,
    AGENT_ROLES, AI_ADMINISTRATOR, BLUEPRINT_CREDENTIAL_ROLES)
from adsynth.synthesizer.cloud_content import (
    NOT_TRAVERSABLE, chance_of_posture, cloud_content_enabled, get_seed_number)
from adsynth.utils.parameters import get_int_param_value, get_perc_param_value

BLUEPRINT, BLUEPRINT_PRINCIPAL = "AZAgent_Blueprint", "AZAgent_BlueprintPrincipal"
IDENTITY, AGENT_USER = "AZAgent_Identity", "AZAgent_AgentUser"
DELEGATED_GRANT = "DelegatedGrant"                      # our own type
AGENT_NODE_TYPES = (BLUEPRINT, BLUEPRINT_PRINCIPAL, IDENTITY, AGENT_USER, DELEGATED_GRANT)

HAS_PRINCIPAL, HAS_AGENT = "AZAgent_HasBlueprintPrincipal", "AZAgent_BlueprintOwns"
IS_SERVICE_PRINCIPAL, HAS_AGENT_USER = "AZAgent_IdentityIsServicePrincipal", "AZAgent_HasAgentUser"
OWNS, SPONSORS, ADD_CREDENTIAL = "AZAgent_Owns", "AZAgent_Sponsors", "AZAgent_AddBlueprintCredential"
HAS_PERMISSION = "HasAppPermission"                     # our own types, from here on
GRANT_TO_AGENT, GRANT_FOR_USER, GRANT_ON_RESOURCE = "GrantToAgent", "GrantForUser", "GrantOnResource"

SERVICE_PRINCIPAL_TYPE = "ServiceIdentity"              # Microsoft's type for the service principal of an agent

PURPOSES = ("Contract Review", "Expense Check", "Helpdesk Triage", "Hiring Support", "Invoice Processing",
            "Log Analysis", "Meeting Notes", "Patch Planning", "Report Writer", "Sales Forecast")


def agent_identities_enabled(parameters):
    enabled = get_perc_param_value("AgentIdentity", "enabled", parameters) > 0
    if enabled and not cloud_content_enabled(parameters):
        raise ValueError("AgentIdentity.enabled needs CloudContent.enabled, because agents get rights on cloud resources")
    return enabled


def create_agent_identities(contents, parameters):
    """Add agents to each tenant, and return the misconfigurations as a list for each tenant."""
    number = get_seed_number(parameters)
    result = []
    for i, content in enumerate(contents):
        agents = AgentIdentities(content, parameters, random.Random(f"Agent identities {number} {i}"))
        agents.create()
        agents.add_misconfigurations(random.Random(f"Agent misconfigurations {number} {i}"))
        result.append(agents)
    return result


class AgentIdentities:

    def __init__(self, content, parameters, rng):
        self.content, self.parameters, self.rng = content, parameters, rng
        self.add_edge, self.percent = content.add_edge, content.percent
        self.blueprints, self.agents, self.misconfigurations = [], [], []       # an agent is its service principal

    def add_node(self, label, display_name, **properties):
        properties.setdefault("object_id", self.content.new_id(self.rng))
        return self.content.add_node(label, display_name, **properties)

    def setting(self, name):
        return get_perc_param_value("AgentIdentity", name, self.parameters)

    def create(self):
        content = self.content
        content.add_roles(AGENT_ROLES)
        for role in AGENT_ROLES:
            content.add_edge(self.rng.choice(content.administrators), "AZHasRole", content.roles[role])

        limits = self.parameters.get("AgentIdentity", {}).get("agentsPerBlueprint", [1, 5])
        if (type(limits) is not list or len(limits) != 2 or any(type(n) is not int for n in limits)
                or not 1 <= limits[0] <= limits[1]):
            raise ValueError(f"AgentIdentity.agentsPerBlueprint needs two whole numbers such as [1, 5], not {limits}")
        users_per_blueprint = get_int_param_value("AgentIdentity", "usersPerBlueprint", self.parameters)
        for i in range(max(1, len(content.users) // users_per_blueprint)):
            self.create_blueprint(f"{PURPOSES[i % len(PURPOSES)]} {i // len(PURPOSES) + 1}", self.rng.randint(*limits))

    def create_blueprint(self, name, number_of_agents):
        rng = self.rng
        inheritable = self.percent(self.setting("inheritablePermissions"), rng)
        blueprint = self.add_node(BLUEPRINT, f"{name} Blueprint", appId=self.content.new_id(rng),
                                  inheritableApplicationPermissions=inheritable)
        principal = self.add_node(BLUEPRINT_PRINCIPAL, f"{name} Blueprint Principal",
                                  appId=NODES[blueprint]["properties"]["appId"])
        self.blueprints.append(blueprint)
        self.add_edge(blueprint, HAS_PRINCIPAL, principal)
        for role in BLUEPRINT_CREDENTIAL_ROLES:
            self.add_edge(self.content.roles[role], ADD_CREDENTIAL, blueprint)
        self.add_owners_and_sponsors(blueprint, self.setting("ownedBlueprints"))

        permissions = []
        if self.percent(50, rng):
            permissions = rng.sample(AGENT_APPLICATION_PERMISSIONS, rng.randint(1, 3))
            self.add_edge(principal, HAS_PERMISSION, self.content.graph,
                          {"permissions": ", ".join(sorted(permissions)), "inherited": False, **NOT_TRAVERSABLE})
        for i in range(number_of_agents):
            self.create_agent(blueprint, f"{name} Agent {i + 1}", permissions if inheritable else [])

    def add_owners_and_sponsors(self, target, chance_of_owner):
        """Owners are optional, and users or service principals. At least one sponsor is mandatory."""
        rng, content = self.rng, self.content
        people = content.users or content.administrators
        if self.percent(chance_of_owner, rng):
            if content.service_principals and self.percent(10, rng):
                self.add_edge(rng.choice(content.service_principals), OWNS, target)
            else:
                for user in rng.sample(people, min(len(people), rng.choices((1, 2), (70, 30))[0])):
                    self.add_edge(user, OWNS, target)

        # A group can be a sponsor only if its membership is dynamic or if it is a Microsoft 365 group
        groups = [g for g in content.groups if "Dynamic" == NODES[g]["properties"]["membershipType"]
                  or NODES[g]["properties"]["groupType"] == "Microsoft 365"]
        if groups and self.percent(20, rng):
            self.add_edge(rng.choice(groups), SPONSORS, target, NOT_TRAVERSABLE)
        else:
            for user in rng.sample(people, min(len(people), rng.choices((1, 2), (80, 20))[0])):
                self.add_edge(user, SPONSORS, target, NOT_TRAVERSABLE)

    def create_agent(self, blueprint, name, inherited_permissions):
        rng, content = self.rng, self.content
        object_id = content.new_id(rng)
        principal = self.add_node("AZServicePrincipal", name, object_id=object_id, contained=False, isAIAgent=False,
                                  servicePrincipalType=SERVICE_PRINCIPAL_TYPE)
        # Both objects describe one identity. BloodHound needs a different identifier for each of them.
        identity = self.add_node(IDENTITY, name, object_id=f"{object_id}-AGENT")
        self.agents.append(principal)
        self.add_edge(blueprint, HAS_AGENT, identity)
        self.add_edge(identity, IS_SERVICE_PRINCIPAL, principal)
        self.add_owners_and_sponsors(identity, self.setting("ownedAgents"))

        if self.percent(self.setting("agentUsers"), rng):
            account = self.add_node(AGENT_USER, f"{name} User")
            self.add_edge(identity, HAS_AGENT_USER, account)
            for group in rng.sample(content.groups, min(len(content.groups), rng.randint(1, 2))):
                self.add_edge(account, "AZMemberOf", group)

        self.add_rights(principal)
        if inherited_permissions:
            self.add_edge(principal, HAS_PERMISSION, content.graph,
                          {"permissions": ", ".join(sorted(inherited_permissions)), "inherited": True, **NOT_TRAVERSABLE})
        elif self.percent(20, rng):
            self.add_edge(principal, HAS_PERMISSION, content.graph,
                          {"permissions": rng.choice(AGENT_APPLICATION_PERMISSIONS), "inherited": False, **NOT_TRAVERSABLE})
        if content.users and self.percent(self.setting("delegatedGrants"), rng):
            for user in rng.sample(content.users, min(len(content.users), rng.randint(1, 3))):
                self.add_delegated_grant(principal, user, name)

    def add_rights(self, principal):
        """Rights of an agent that its task needs."""
        rng, content = self.rng, self.content
        if self.percent(25, rng):
            self.add_edge(principal, "AZHasRole", content.roles[rng.choice(AGENT_READER_ROLES)])
        if self.percent(20, rng):
            # A rule for dynamic membership covers users and devices only
            assigned = [g for g in content.security_groups if NODES[g]["properties"]["membershipType"] == "Assigned"]
            self.add_edge(principal, "AZMemberOf", rng.choice(assigned))
        if self.percent(30, rng):
            self.add_edge(principal, "AZGetSecrets", rng.choice(content.key_vaults))
        if self.percent(15, rng):
            self.add_edge(principal, "AZVMContributor", rng.choice(content.machines))

    def add_delegated_grant(self, principal, user, name):
        rng = self.rng
        scope = " ".join(sorted(rng.sample(AGENT_DELEGATED_PERMISSIONS, rng.randint(1, 3))))
        grant = self.add_node(DELEGATED_GRANT, f"Grant to {name} for {NODES[user]['properties']['name'].split('@')[0]}",
                              contained=False, consentType="Principal", scope=scope)
        for edge_type, end in ((GRANT_TO_AGENT, principal), (GRANT_FOR_USER, user), (GRANT_ON_RESOURCE, self.content.graph)):
            self.add_edge(grant, edge_type, end, NOT_TRAVERSABLE)

    def add_misconfigurations(self, rng):
        """
        AI administrator        An agent has the role AI Administrator, with which it can add a credential to every
                                blueprint of the tenant. Microsoft allows this role for agents.
        broad Azure role        An agent is contributor on a whole subscription.
        An ordinary user is owner of the blueprint of this agent in both cases.
        """
        content = self.content
        if not content.ordinary_users or not self.percent(chance_of_posture("AgentIdentity", content.id, self.parameters), rng):
            return
        for _ in range(get_int_param_value("AgentIdentity", "nMisconfigurations", self.parameters)):
            agent, user = rng.choice(self.agents), rng.choice(content.ordinary_users)
            kind = rng.choice(("AI administrator", "broad Azure role"))
            if kind == "AI administrator":
                self.add_edge(agent, "AZHasRole", content.roles[AI_ADMINISTRATOR])
            else:
                self.add_edge(agent, "AZContributor", rng.choice(content.subscriptions))
            self.add_edge(user, OWNS, self.blueprint_of(agent))
            self.misconfigurations.append((kind, user, agent))

    def blueprint_of(self, agent):
        """The blueprint of an agent, which we find through the order in which we create the objects."""
        return max(blueprint for blueprint in self.blueprints if blueprint < agent)
