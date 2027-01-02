"""
Servers of AD that run as virtual machines in Azure, the connection from a tenant of generate_hybrid_v2 to AD.

An account with the right to run commands on a virtual machine, for example with the role Virtual Machine
Contributor, runs them as the system account of the machine. If the machine is a server of AD, this account
logs in to AD as the computer object of the server. The relationship IsComputer (our own type) leads from the
virtual machine to this object.

  https://learn.microsoft.com/en-us/azure/virtual-machines/windows/run-command

The part is off by default (setting CloudContent.serversInAzure, in percent). It chooses from the servers of
AD with an enabled account, and never a domain controller or the server of a CA.
The virtual machines are new objects with these rules:
  - Nobody gets the right AZVMAdminLogin. A login with an account of Entra ID needs an extension that joins the
    machine to Entra ID, and a machine with this join is not joined to a domain of AD.
    https://learn.microsoft.com/en-us/entra/identity/devices/howto-vm-sign-in-azure-ad-windows
    https://learn.microsoft.com/en-us/intune/solutions/cloud-native-endpoints/entra-join-types
  - They have no managed identity, so an administrator of the server in AD gets no right in Azure.

The part runs after all other parts and has its own random numbers, which depend only on the seed. With this
part switched on, all other objects and relationships therefore stay the same. The rights of agents on the
machines have a second sequence of random numbers, so that agents do not change the machines. The rights on the
machines are our assumption.
"""
import random

from adsynth.DATABASE import NODES, S_TIERS, SYNC_LINKS, get_node_index
from adsynth.synthesizer.cloud_content import get_seed_number

IS_COMPUTER = "IsComputer"
TEAM_IS_CONTRIBUTOR, AGENT_IS_CONTRIBUTOR = 30, 10      # chance in percent for each machine


def get_share(parameters):
    """Share of the servers of AD that run in Azure, in percent."""
    share = parameters.get("CloudContent", {}).get("serversInAzure", 0)
    if type(share) not in (int, float) or not 0 <= share <= 100:
        raise ValueError(f"CloudContent.serversInAzure needs a percentage from 0 to 100, not {share}")
    return share


def find_servers():
    """Servers of AD with an enabled account. The list S_TIERS has no domain controller and no server of a CA."""
    servers = [get_node_index(f"{name}_Computer", "name") for tier in S_TIERS for name in tier]
    return sorted(i for i in servers if NODES[i]["properties"].get("enabled") is not False)


def create_azure_servers(contents, agents, parameters):
    """Add a virtual machine for a share of the servers, and return the pairs of machine and server."""
    share = get_share(parameters)
    tenants = {}            # domain -> content of the tenants that synchronize with it
    for domain, tenant_id in SYNC_LINKS:
        tenants.setdefault(domain, []).extend(content for content in contents if content.id == tenant_id)
    servers = [i for i in find_servers() if tenants.get(NODES[i]["properties"]["domain"])]
    if not share or not servers:
        return []

    number = get_seed_number(parameters)
    rng, rng_agents = random.Random(f"Servers in Azure {number}"), random.Random(f"Agents on servers in Azure {number}")
    agents_of = {part.content.id: part.agents for part in agents}
    pairs = []
    for server in sorted(rng.sample(servers, max(1, round(len(servers) * share / 100)))):
        properties = NODES[server]["properties"]
        content = rng.choice(tenants[properties["domain"]])
        name = properties["name"].split("@")[0].lower().replace(" ", "-")
        machine = content.add_node("AZVM", name, container=rng.choice(content.resource_groups),
                                   object_id=content.new_id(rng), operatingSystem="Windows")
        content.add_edge(machine, IS_COMPUTER, server)
        if content.percent(TEAM_IS_CONTRIBUTOR, rng):
            content.add_edge(rng.choice(content.cloud_teams), "AZVMContributor", machine)
        if agents_of.get(content.id) and content.percent(AGENT_IS_CONTRIBUTOR, rng_agents):
            content.add_edge(rng_agents.choice(agents_of[content.id]), "AZVMContributor", machine)
        pairs.append((machine, server))
    return pairs
