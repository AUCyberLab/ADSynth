"""
test_azure_servers.py — Tests of the servers of AD in Azure, which connect a tenant to AD in generate_hybrid_v2
Run with:  python tests/test_azure_servers.py

Tests:
  1. Switched off or on: all other objects and relationships stay the same
  2. Rules for the virtual machines: which servers they are, in which tenant, and who has rights on them
  3. One path through all parts: owner of a blueprint, agent, virtual machine, computer, template with ESC1,
     domain. A sponsor and a user with a delegated permission must not reach the domain. We compare the
     accounts with a path in the exported file with a second search, which starts at every single account.
  4. Export and the schema of BloodHound
  5. Wrong settings
The parts run at the same time, each in its own process.
"""
import contextlib
import copy
import io
import json
import os
import re
import sys
import tempfile
from collections import Counter, defaultdict, deque
from concurrent.futures import ProcessPoolExecutor
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "tests"))

from adsynth.helpers.console import allow_all_characters
from test_cloud_and_agents import Payload, edges_of, export, records, settings as cloud_settings
from test_regressions import _results, attempt, check, format_errors, opengraph_errors, run_command, type_of

# Relationships of Entra ID in our graphs that the path search of BloodHound CE 9.11.2 follows
# (packages/go/graphschema/azure/azure.go), and those that lead from a computer to the domain in test 3
FOLLOWED = {
    "AZAddMembers", "AZAddOwner", "AZAddSecret", "AZContains", "AZContributor", "AZGetCertificates", "AZGetKeys",
    "AZGetSecrets", "AZGlobalAdmin", "AZHasRole", "AZKeyVaultContributor", "AZManagedIdentity", "AZMemberOf",
    "AZMGAddMember", "AZMGAddOwner", "AZMGAddSecret", "AZMGGrantAppRoles", "AZMGGrantRole", "AZOwner", "AZOwns",
    "AZPrivilegedAuthAdmin", "AZPrivilegedRoleAdmin", "AZResetPassword", "AZRunsAs", "AZUserAccessAdministrator",
    "AZVMAdminLogin", "AZVMContributor", "MemberOf", "ADCSESC1"}


def settings(seed=1, share=30, agents=True, **other):
    cloud = dict(other.pop("cloud", {}), serversInAzure=share)
    return cloud_settings(seed, agents=agents, cloud=cloud, **copy.deepcopy(other))


def generate(folder, **options):
    return run_command(folder, "generate_hybrid_v2", settings(**options))


def by_label(graph, label):
    return [e for e in graph[1] if e["label"] == label]


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
def test_other_parts_unchanged(folder):
    print("\n── Other parts of the graph ────────────────────────────────────────")
    for name, other in (("without AD CS", {}), ("with AD CS", {"ADCS": {"enabled": 1, "misconfigured": 100}}),
                        ("directed graph", {"convert_to_directed_graphs": 1}), ("without agents", {"agents": False}),
                        ("with misconfigurations", {"wrong": 100})):
        off, on = generate(folder, share=0, **other), generate(folder, **other)
        (nodes, edges), (new_nodes, new_edges) = records(off), records(on)
        check(f"{name}: all other objects and relationships stay unchanged",
              new_nodes[:len(nodes)] == nodes and new_edges[:len(edges)] == edges)
        added = Counter(type_of(n["labels"]) for n in on[0][len(nodes):]), Counter(e[1] for e in new_edges[len(edges):])
        check(f"{name}: the new objects are virtual machines, each with one container and one computer",
              set(added[0]) == {"AZVM"} and set(added[1]) == {"AZContains", "IsComputer", "AZVMContributor"}
              and added[0]["AZVM"] == added[1]["AZContains"] == added[1]["IsComputer"] > 0, added)
    parameters = settings()
    del parameters["CloudContent"]["serversInAzure"]
    check("The part is off by default", not by_label(run_command(folder, "generate_hybrid_v2", parameters), "IsComputer"))
    parameters = settings(agents=False)
    parameters["CloudContent"]["enabled"] = 0
    check("The part needs the cloud content", not by_label(run_command(folder, "generate_hybrid_v2", parameters), "IsComputer"))

    def connections(graph):
        name = {n["id"]: n["properties"]["name"] for n in graph[0]}
        machines = {e["start"]["id"] for e in by_label(graph, "IsComputer")}
        return {(name[e["start"]["id"]], e["label"], name[e["end"]["id"]]) for e in graph[1]
                if machines & {e["start"]["id"], e["end"]["id"]}}
    usual = connections(generate(folder))
    check("The same seed gives the same connection", connections(generate(folder)) == usual)
    few, many = connections(generate(folder, share=100, agents=False)), connections(generate(folder, share=100))
    check("Agents only add rights on the machines", few < many and {label for _, label, _ in many - few} == {"AZVMContributor"},
          sorted(few - many)[:3])
    check("Misconfigurations do not change the connection", connections(generate(folder, wrong=100)) == usual)
    with mock.patch("adsynth.synthesizer.azure_servers.get_seed_number", return_value=2):
        check("Another seed gives other servers in the same network", connections(generate(folder)) != usual)


def test_rules(folder):
    print("\n── Rules for the virtual machines ──────────────────────────────────")
    found, counts = defaultdict(list), Counter()
    cases = [dict(seed=seed, share=share) for seed in (1, 2, 3) for share in (0.1, 30, 100)]
    cases += [dict(seed=4, share=100, nTiers=2), dict(seed=5, share=100, nTiers=5), dict(seed=6, share=100, ADCS={"enabled": 1, "nCAs": 2}),
              dict(seed=7, share=100, Computer={"enabled": 50}), dict(seed=8, share=100, agents=False),
              dict(seed=9, share=100, nTiers=1)]
    for case in cases:
        graph = generate(folder, **copy.deepcopy(case))
        node = {n["id"]: n for n in graph[0]}
        name = {i: n["properties"]["name"] for i, n in node.items()}
        into, out = defaultdict(set), defaultdict(set)
        for e in graph[1]:
            into[e["label"], e["end"]["id"]].add(e["start"]["id"])
            out[e["label"], e["start"]["id"]].add(e["end"]["id"])

        # The servers, which we find through their OU. A network with one tier has all servers in T0
        suitable = {i for i, n in node.items() if "Computer" in n["labels"] and n["properties"].get("enabled") is not False
                    and re.search(r"OU=(Tier 1 Servers|T[0-9] Servers)\b", n["properties"].get("distinguishedname", ""))}
        pairs = [(e["start"]["id"], e["end"]["id"]) for e in by_label(graph, "IsComputer")]
        machines, servers = {m for m, _ in pairs}, {s for _, s in pairs}
        counts["machines"] += len(machines)
        expected = max(1, len(suitable) * case["share"] / 100)
        if not suitable or abs(len(pairs) - expected) > 0.5:
            found["number"].append((case, len(pairs), expected))
        if not len(pairs) == len(machines) == len(servers):
            found["pairs"].append(case)
        found["servers"] += [name[s] for s in servers - suitable]
        critical = [s for s in servers if any("EnterpriseCA" in node[c]["labels"] for c in out["HostsCAService", s]) or any(
            name[g].startswith("DOMAIN CONTROLLERS@") for g in out["MemberOf", s])]
        tier_0 = [s for s in servers if case.get("nTiers") != 1 and re.search(r"OU=T0 ", node[s]["properties"]["distinguishedname"])]
        found["critical"] += [name[s] for s in critical + tier_0]
        if case["share"] == 100 and servers != suitable:
            found["all"].append((case, [name[s] for s in suitable - servers][:3]))
        for machine, server in pairs:
            domain = [i for i, n in node.items() if "Domain" in n["labels"] and name[i] == node[server]["properties"]["domain"]]
            tenant = node[machine]["properties"]["tenantid"]
            if not any(node[t]["properties"]["objectid"] == tenant for d in domain for t in out["SYNC_LINK", d]):
                found["tenant"].append(name[machine])
            containers = into["AZContains", machine]
            if len(containers) != 1 or any("AZResourceGroup" not in node[c]["labels"]
                                           or node[c]["properties"]["tenantid"] != tenant for c in containers):
                found["container"].append(name[machine])
            if not any(name[g].startswith("DOMAIN COMPUTERS@") for g in out["MemberOf", server]):
                found["member"].append(name[server])
            if node[machine]["properties"]["operatingSystem"] != "Windows" or name[machine].split("@")[0] != (
                    name[server].split("@")[0].lower().replace(" ", "-")):
                found["name"].append((name[machine], name[server]))
            labels = {label for label, i in into if i == machine and into[label, i]}
            if labels - {"AZContains", "AZVMContributor"} or {label for label, i in out if i == machine and out[label, i]} != {"IsComputer"}:
                found["rights"].append((name[machine], labels))
            for start in into["AZVMContributor", machine]:
                is_team = re.match(r"(Engineering|IT|Operations) Team", name[start]) is not None
                is_agent = node[start]["properties"].get("servicePrincipalType") == "ServiceIdentity"
                counts["teams"] += is_team
                counts["agents"] += is_agent
                if not (is_team or is_agent) or node[start]["properties"]["tenantid"] != tenant:
                    found["contributor"].append((name[start], name[machine]))

    for key, text in (("number", "the number of machines follows the setting, with at least one"),
                      ("pairs", "every machine is one server, and every server is at most one machine"),
                      ("servers", "no machine is a workstation or a disabled computer"),
                      ("critical", "no machine is a domain controller, the server of a CA or another computer of tier 0"),
                      ("all", "a share of 100 percent covers every suitable server"),
                      ("tenant", "the tenant of a machine synchronizes with the domain of its server"),
                      ("container", "every machine is in one resource group of its tenant"),
                      ("member", "every server is a member of DOMAIN COMPUTERS"),
                      ("name", "a machine has the name of its server and the operating system Windows"),
                      ("rights", "nobody can log in with Entra ID, and no machine has a managed identity"),
                      ("contributor", "only teams of three departments and agents of the same tenant are contributors")):
        check(text[0].upper() + text[1:], not found[key], found[key][:3])
    share = {k: counts[k] / counts["machines"] for k in ("teams", "agents")}
    check("About 30 percent of the machines have a team and 10 percent an agent as contributor",
          counts["machines"] > 200 and 0.2 < share["teams"] < 0.4 and 0.05 < share["agents"] < 0.15, (counts, share))

    # A tenant without a synchronization, which does not occur in the present graphs
    from adsynth.synthesizer import hybrid_seam
    original = hybrid_seam.build_sync_mapping
    with mock.patch.object(hybrid_seam, "build_sync_mapping", lambda *values: original(*values)[1:]):
        graph = generate(folder, share=100)
    linked = {e["end"]["id"] for e in by_label(graph, "SYNC_LINK")}
    tenants = {n["id"]: n["properties"]["objectid"] for n in graph[0] if type_of(n["labels"]) == "AZTenant"}
    machines = {e["start"]["id"] for e in by_label(graph, "IsComputer")}
    used = {n["properties"]["tenantid"] for n in graph[0] if n["id"] in machines}
    check("A tenant without a synchronization gets no server",
          len(linked) == len(tenants) - 1 and used == {tenants[i] for i in linked}, (len(linked), len(tenants), len(used)))


class Search:
    """Path search of BloodHound over the exported file, the relationships that it computes, and the schemas."""

    def __init__(self, graph):
        self.payload = export(graph)
        self.g, self.out, self.into = Payload(self.payload), defaultdict(list), defaultdict(list)
        followed = set(FOLLOWED)
        for name in ("agent_identity.json", "permissions.json"):
            with open(os.path.join(REPO, "bloodhound_schemas", name), encoding="utf-8") as fh:
                followed |= {k["name"] for k in json.load(fh)["relationship_kinds"] if k["is_traversable"]}
        edges = {(e["start"]["value"], e["kind"], e["end"]["value"]) for e in self.payload["graph"]["edges"]}
        computed = {e["label"] for e in graph[1] if e["properties"].get("computed")} | {"ADCSESC1"}
        for start, label, end in sorted(edges | edges_of(graph, self.payload, computed)):
            if label in followed:
                self.out[start].append((label, end))
                self.into[end].append(start)
        self.domain = self.g.by_type["Domain"][0]

    def with_path(self):
        """All objects with a path to the domain, found backwards from the domain."""
        seen, stack = {self.domain}, [self.domain]
        while stack:
            for start in self.into[stack.pop()]:
                if start not in seen:
                    seen.add(start)
                    stack.append(start)
        return seen - {self.domain}

    def path(self, start):
        """Types of the relationships on a shortest path to the domain, or None."""
        before, queue = {start: None}, deque([start])
        while queue:
            current = queue.popleft()
            if current == self.domain:
                labels = []
                while before[current]:
                    current, label = before[current]
                    labels.insert(0, label)
                return labels
            for label, end in self.out[current]:
                if end not in before:
                    before[end] = (current, label)
                    queue.append(end)
        return None


def followed_in_graph(graph):
    """Objects with a path to the domain in the graph file, by the property "traversable" and forwards from each object."""
    out = defaultdict(set)
    for e in graph[1]:
        if (e["label"].startswith("AZ") or e["label"] in ("MemberOf", "ADCSESC1", "IsComputer")) \
                and e["properties"].get("traversable") is not False:
            out[e["start"]["id"]].add(e["end"]["id"])
    domain = next(n["id"] for n in graph[0] if "Domain" in n["labels"])
    result = set()
    for node in graph[0]:
        seen, stack = {node["id"]}, [node["id"]]
        while stack and domain not in seen:
            new = out[stack.pop()] - seen
            seen |= new
            stack += new
        if domain in seen and node["id"] != domain:
            result.add(node["id"])
    return result


CHAIN = ["AZAgent_Owns", "AZAgent_BlueprintOwns", "AZAgent_IdentityIsServicePrincipal", "AZVMContributor",
         "ADSynth_IsComputer", "MemberOf", "ADCSESC1"]
ESC1 = {"enabled": 1, "misconfigured": 100, "classProbability": {"ESC1": 1}}


def test_path_through_all_parts(folder):
    print("\n── One path through all parts ──────────────────────────────────────")
    tested = 0
    for seed in range(1, 30):
        graph = generate(folder, seed=seed, share=10, ADCS=ESC1, agent={"usersPerBlueprint": 20, "ownedBlueprints": 100})
        name = {n["id"]: n["properties"]["name"] for n in graph[0]}
        if not any(name[e["start"]["id"]].startswith("DOMAIN COMPUTERS@") for e in by_label(graph, "ADCSESC1")):
            continue        # the template is for another group

        # Without the connection, no object of the cloud reaches the domain
        def without(labels):
            return graph[0], [e for e in graph[1] if e["label"] not in labels]
        search = Search(without({"IsComputer"}))
        cloud = {i for i, n in search.g.nodes.items() if "AZBase" in n["kinds"]}
        check(f"Seed {seed}: no object of the cloud reaches the domain without the connection", not search.with_path() & cloud)

        # Plant the right of an agent on a machine. Before it, neither the agent nor its people have a path.
        search = Search(graph)
        g, before = search.g, search.with_path()
        machines = [m for kind, m in g.out if kind == "ADSynth_IsComputer" and g.out[kind, m]]
        candidates = []
        for agent in g.by_type["AZServicePrincipal"]:
            for identity in g.into["AZAgent_IdentityIsServicePrincipal", agent]:
                blueprint = next(iter(g.into["AZAgent_BlueprintOwns", identity]))
                owners = g.into["AZAgent_Owns", blueprint] - before
                sponsors = g.into["AZAgent_Sponsors", blueprint] | g.into["AZAgent_Sponsors", identity]
                grants = g.into["ADSynth_GrantToAgent", agent]
                users = {u for grant in grants for u in g.out["ADSynth_GrantForUser", grant]}
                helpless = (sponsors | users) - before - g.into["AZAgent_Owns", blueprint] - g.into["AZAgent_Owns", identity]
                if agent not in before and owners and helpless & sponsors and helpless & users:
                    candidates.append((agent, identity, blueprint, owners, helpless & sponsors, helpless & users))
        machine = next((m for m in sorted(machines) if candidates and g.get(m, "tenantid") == g.get(candidates[0][0], "tenantid")), None)
        if machine is None:
            continue
        agent, identity, blueprint, owners, sponsors, users = candidates[0]
        ids = {e["id"]: n["id"] for n, e in zip(graph[0], search.payload["graph"]["nodes"])}
        planted = copy.deepcopy(graph)
        edge = copy.deepcopy(by_label(graph, "AZVMContributor")[0])
        edge.update(id="r_planted", start=dict(edge["start"], id=ids[agent]), end=dict(edge["end"], id=ids[machine]))
        planted[1].append(edge)

        search = Search(planted)
        after = search.with_path()
        check(f"Seed {seed}: the agent, its identity and its blueprint reach the domain", {agent, identity, blueprint} <= after)
        check(f"Seed {seed}: every owner of the blueprint reaches the domain through all parts",
              all(search.path(owner) == CHAIN for owner in owners), [search.path(owner) for owner in owners])
        check(f"Seed {seed}: a sponsor and a user with a delegated permission do not reach the domain",
              not after & (sponsors | users) and not any(map(search.path, sponsors | users)), after & (sponsors | users))
        for text, one in (("without the new right", graph), ("with the new right", planted)):
            exported = Search(one)
            back = {e["id"]: n["id"] for n, e in zip(one[0], exported.payload["graph"]["nodes"])}
            a, b = {back[i] for i in exported.with_path() if i in back}, followed_in_graph(one)
            check(f"Seed {seed}: {text}, both files give the same list of accounts", a == b and len(a) > 50,
                  ([name[i] for i in a - b][:3], [name[i] for i in b - a][:3]))
        for label in ("IsComputer", "AZVMContributor", "ADCSESC1"):
            search = Search((planted[0], [e for e in planted[1] if e["label"] != label]))
            check(f"Seed {seed}: the owners have no path without {label}", not owners & search.with_path())
        tested += 1
        if tested == 3:
            break
    check("Three graphs have the whole path", tested == 3, tested)


def test_export_and_schema(folder):
    print("\n── Export and schema ───────────────────────────────────────────────")
    graph = generate(folder, seed=2, share=50, wrong=100, ADCS={"enabled": 1, "misconfigured": 100})
    errors = format_errors(graph)
    check("The graph has a correct format", not errors, errors)
    payload = export(graph)
    errors = opengraph_errors(payload)
    check("The export has a correct format", not errors, errors)
    g = Payload(payload)
    edges = [e for e in payload["graph"]["edges"] if e["kind"] == "ADSynth_IsComputer"]
    check("The export has every connection, from a virtual machine to a computer",
          len(edges) == len(by_label(graph, "IsComputer")) > 0
          and all((g.kind(e["start"]["value"]), g.kind(e["end"]["value"])) == ("AZVM", "Computer") for e in edges))
    with open(os.path.join(REPO, "bloodhound_schemas", "permissions.json"), encoding="utf-8") as fh:
        schema = json.load(fh)
    kinds = {k["name"]: k["is_traversable"] for k in schema["relationship_kinds"]}
    check("The path search follows the connection after the installation of the schema", kinds.get("ADSynth_IsComputer") is True, kinds)
    # BloodHound updates an installed schema by its name, so the name must stay the same in every version
    check("The schema updates the one of version 2.5.0", schema["schema"]["name"] == "ADSynthGrants"
          and schema["schema"]["namespace"] == "ADSynth" and schema["schema"]["version"] != "v1.0.0", schema["schema"])


def test_wrong_settings(folder):
    print("\n── Wrong settings ──────────────────────────────────────────────────")
    for share in (-1, 150, "often", True, None):
        try:
            generate(folder, share=share)
            message = ""
        except ValueError as error:
            message = str(error)
        check(f"The share {share!r} gives a clear message", "CloudContent.serversInAzure" in message, message)
    none = generate(folder, share=100, Computer={"nComputers": 1, "enabled": 0}, nTiers=2)
    check("A network without suitable servers gives a graph without the connection", not by_label(none, "IsComputer"))


def run_part(name):
    """Run one test function in another process, and return its output and its results."""
    allow_all_characters()
    _results.clear()
    output = io.StringIO()
    with contextlib.redirect_stdout(output), tempfile.TemporaryDirectory() as folder:
        attempt(globals()[name], folder)
    return output.getvalue(), list(_results)


def main():
    allow_all_characters()
    print("\n" + "="*60)
    print("  Tests of the servers of AD in Azure")
    print("="*60)
    parts = [name for name in globals() if name.startswith("test_")]
    results = []
    with ProcessPoolExecutor(min(len(parts), os.cpu_count() or 1)) as pool:
        for output, part in pool.map(run_part, parts):
            print(output, end="")
            results += part

    passed, total = sum(ok for _, ok in results), len(results)
    print(f"\n{'='*60}")
    print(f"  Results: {passed}/{total} tests passed", end="")
    print(f"  ({total - passed} FAILED)" if passed < total else "  ✓ ALL PASS")
    print(f"{'='*60}\n")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
