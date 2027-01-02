"""
test_cloud_and_agents.py — Tests of the cloud content and the agent identities of generate_hybrid_v2
Run with:  python tests/test_cloud_and_agents.py

The function edges_by_rules() is a second calculation of the relationships that BloodHound computes for
Entra ID. It shares no code with adsynth/synthesizer/cloud_escalations.py: it reads only the file for
BloodHound, which has none of these relationships, and decides for every single account.

Tests:
  1. Switched off or on: all other objects and relationships stay the same
  2. Comparison with the second calculation, for several seeds and settings, and a small example that we
     solved by hand
  3. Misconfigurations: who controls a tenant or a blueprint, with and without them
  4. Rules of Microsoft for agents: sponsors, owners, roles, groups and permissions
  5. Export and the two schemas of BloodHound
  6. Wrong settings
The parts run at the same time, each in its own process.
"""
import contextlib
import copy
import io
import json
import os
import sys
import tempfile
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "tests"))

from adsynth.helpers.console import allow_all_characters
from test_regressions import _results, attempt, check, format_errors, opengraph_errors, run_command, type_of

COMPUTED = {"AZGlobalAdmin", "AZPrivilegedRoleAdmin", "AZPrivilegedAuthAdmin", "AZResetPassword", "AZAddMembers",
            "AZAddSecret", "AZAddOwner", "AZMGAddMember", "AZMGAddOwner", "AZMGAddSecret", "AZMGGrantAppRoles",
            "AZMGGrantRole"}
NEW_TYPES = {"AZGroup", "AZRole", "AZApp", "AZManagementGroup", "AZSubscription", "AZResourceGroup", "AZVM", "AZKeyVault",
             "AZAgent_Blueprint", "AZAgent_BlueprintPrincipal", "AZAgent_Identity", "AZAgent_AgentUser", "DelegatedGrant"}
# Identifiers of role templates, from the list of Microsoft
GLOBAL, ROLE_ADMIN = "62e90394-69f5-4237-9190-012177145e10", "e8611ab8-c189-46e8-94e1-60213ab1f814"
AUTH_ADMIN, AI_ADMIN = "7be44c8a-adaf-4e2a-84d6-ab2649e08a13", "d2562ede-74db-457e-a7b6-544e236ebb61"
AGENT_ADMIN, HELPDESK = "db506228-d27e-4b7d-95e5-295956d6615f", "729827e3-9c14-49f7-bb1b-9608f156bbb8"
USER_ADMIN, GROUPS_ADMIN = "fe930be7-5e62-47db-91af-98c3a49a38b1", "fdd7a751-b60b-444a-984c-02652fe8fa1c"
APP_ADMIN, CLOUD_APP_ADMIN = "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3", "158c047a-c907-4556-b7ef-446551a6b5f7"
HYBRID_ADMIN = "8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2"
REPORTS, MESSAGES = "4a5d8f65-41da-4de4-8968-e035b65339cf", "790c1fb9-7f7d-4f88-86a1-ef1f95c05c1b"
DIRECTORY, GLOBAL_READER = "88d8e3e3-8f55-4a1e-953a-9b9898b8876b", "f2ef992c-3afb-46b9-b7cf-a126ee74c451"
SECURITY_READER = "5d6b6bb7-de71-4623-b4af-96380a352509"
AGENT_ROLES = {REPORTS, MESSAGES, DIRECTORY, GLOBAL_READER, SECURITY_READER, AI_ADMIN}

# Permissions that Microsoft blocks for agents (page "Microsoft Entra Agent ID APIs in Microsoft Graph")
BLOCKED_APPLICATION = set("""
AgentIdentity.Create AgentIdentity.Create.All AgentIdentity.CreateAsManager AgentIdentityBlueprint.Create
AgentIdentityBlueprint.CreateAsManager AgentIdentityBlueprint.ReadWrite.All AgentIdentityBlueprintPrincipal.Create
Application.ReadWrite.All Application.ReadWrite.OwnedBy AppRoleAssignment.ReadWrite.All BitlockerKey.Read.All
Calendars.Read ChannelMessage.Read.All ChannelMessage.Read.Group Chat.Read.All Chat.ReadWrite.All
ConsentRequest.ReadWrite.All CustomSecAttributeAssignment.ReadWrite.All CustomSecAttributeDefinition.ReadWrite.All
DelegatedPermissionGrant.ReadWrite.All Device.ReadWrite.All Device.Write.Restricted DeviceManagementConfiguration.Read.All
Directory.ReadWrite.All Directory.Write.Restricted Domain.ReadWrite.All EduRoster.ReadWrite.All
EntitlementManagement.ReadWrite.All Files.Read.All Files.ReadWrite.All Group.Create Group.ReadWrite.All
GroupMember.ReadWrite.All IdentityProvider.ReadWrite.All LifecycleManagement.ReadWrite.All Organization.ReadWrite.All
Policy.ReadWrite.AuthenticationMethod Policy.ReadWrite.CrossTenantAccess Policy.ReadWrite.PermissionGrant
Policy.ReadWrite.SecurityDefaults PrintJob.ReadWrite.All PrivilegedAccess.ReadWrite.AzureAD
PrivilegedAccess.ReadWrite.AzureResources RoleManagement.ReadWrite.Directory Sites.FullControl.All Sites.Manage.All
Sites.Read.All Sites.ReadWrite.All Tasks.ReadWrite.All User-PasswordProfile.ReadWrite.All User.DeleteRestore.All
User.EnableDisableAccount.All User.Invite.All User.ReadWrite.All UserAuthenticationMethod.ReadWrite.All""".split())
BLOCKED_DELEGATED = set("""
CustomSecAttributeAssignment.ReadWrite.All CustomSecAttributeDefinition.ReadWrite.All DelegatedPermissionGrant.ReadWrite.All
Device.Write.Restricted Directory.AccessAsUser.All Directory.ReadWrite.All Directory.Write.Restricted Domain.ReadWrite.All
Group.ReadWrite.All Group.Write.Restricted GroupMember.ReadWrite.All RoleManagement.ReadWrite.All
RoleManagement.ReadWrite.Directory User-PasswordProfile.ReadWrite.All User.DeleteRestore.All User.EnableDisableAccount.All
User.ReadWrite.All UserAuthenticationMethod.Read.All UserAuthenticationMethod.ReadWrite.All""".split())


def settings(seed=1, wrong=0, agents=True, agents_wrong=None, cloud=None, agent=None, **other):
    """Settings with both parts, and with the same chance of a misconfiguration for every posture."""
    def chance(value):
        return {"good": value, "average": value, "poor": value}
    agents_wrong = wrong if agents_wrong is None else agents_wrong
    return dict(other, seed=seed, CloudContent={"enabled": 1, "misconfigured": chance(wrong), **(cloud or {})},
                AgentIdentity={"enabled": int(agents), "misconfigured": chance(agents_wrong), **(agent or {})})


def export(graph):
    from bloodhound_exporter import convert_graph
    with contextlib.redirect_stdout(io.StringIO()):
        return convert_graph(*graph)


class Payload:
    """Nodes and edges of a file for BloodHound."""

    def __init__(self, payload):
        self.nodes = {n["id"]: n for n in payload["graph"]["nodes"]}
        self.edges = payload["graph"]["edges"]
        self.by_type = defaultdict(list)
        for i, node in self.nodes.items():
            self.by_type[node["kinds"][0]].append(i)
        self.out, self.into = defaultdict(set), defaultdict(set)
        for edge in self.edges:
            start, end = edge["start"]["value"], edge["end"]["value"]
            self.out[edge["kind"], start].add(end)
            self.into[edge["kind"], end].add(start)

    def kind(self, i):
        return self.nodes[i]["kinds"][0]

    def get(self, i, key):
        return self.nodes[i]["properties"].get(key)


def edges_by_rules(payload):
    """The relationships that BloodHound computes, decided for one account after the other."""
    g, found = Payload(payload), set()
    for tenant in g.by_type["AZTenant"]:
        inside = g.out["AZContains", tenant]
        role = {g.get(r, "templateid"): r for r in inside if g.kind(r) == "AZRole"}
        groups = [i for i in inside if g.kind(i) == "AZGroup"]
        open_groups = [i for i in groups if g.get(i, "isassignabletorole") is False]
        targets = [i for i in inside if g.kind(i) in ("AZApp", "AZServicePrincipal")]
        users = [i for i in inside if g.kind(i) == "AZUser"]

        for account in [i for kind in ("AZUser", "AZServicePrincipal", "AZGroup") for i in g.by_type[kind]]:
            strong = {m for m in g.out["AZMemberOf", account] if g.get(m, "isassignabletorole") is True}
            # A group gets a role only if it is role-assignable, and never through another group
            holders = {account} | strong if g.kind(account) != "AZGroup" else (
                {account} if g.get(account, "isassignabletorole") is True else set())
            held = {g.get(r, "templateid") for holder in holders for r in g.out["AZHasRole", holder] if r in role.values()}
            for template, label in ((GLOBAL, "AZGlobalAdmin"), (ROLE_ADMIN, "AZPrivilegedRoleAdmin"),
                                    (AUTH_ADMIN, "AZPrivilegedAuthAdmin")):
                if template in held:
                    found.add((account, label, tenant))
            if account in inside and g.kind(account) != "AZGroup":
                if held & {GLOBAL, ROLE_ADMIN}:
                    found |= {(account, "AZAddMembers", group) for group in groups}
                if held & {USER_ADMIN, GROUPS_ADMIN}:
                    found |= {(account, "AZAddMembers", group) for group in open_groups}
            if account in users:
                resets = {GLOBAL, AUTH_ADMIN}
                if not strong and held <= {REPORTS, MESSAGES, HELPDESK, DIRECTORY}:
                    resets |= {HELPDESK}
                if not strong and held <= {REPORTS, MESSAGES, HELPDESK, DIRECTORY, USER_ADMIN, GROUPS_ADMIN}:
                    resets |= {USER_ADMIN}
                found |= {(role[r], "AZResetPassword", account) for r in resets if r in role}

            # Permissions of Microsoft Graph
            def permission(name):
                return any(api in targets for api in g.out[f"AZMG{name}_ReadWrite_All", account])
            if g.kind(account) == "AZServicePrincipal":
                if permission("Application"):
                    found |= {(account, label, t) for t in targets for label in ("AZMGAddSecret", "AZMGAddOwner")}
                if permission("AppRoleAssignment"):
                    found.add((account, "AZMGGrantAppRoles", tenant))
                if permission("Group"):
                    found |= {(account, label, t) for t in open_groups for label in ("AZMGAddMember", "AZMGAddOwner")}
                if permission("GroupMember"):
                    found |= {(account, "AZMGAddMember", group) for group in open_groups}
                if any(api in targets for api in g.out["AZMGRoleManagement_ReadWrite_Directory", account]):
                    found |= {(account, "AZMGGrantRole", r) for r in role.values()}

        for template, label in ((APP_ADMIN, "AZAddSecret"), (CLOUD_APP_ADMIN, "AZAddSecret"), (HYBRID_ADMIN, "AZAddOwner")):
            if template in role:
                found |= {(role[template], label, target) for target in targets}
    return found


def object_ids(graph, payload):
    """Identifier in the graph -> identifier in the export, which has the same order of the nodes."""
    return {n["id"]: e["id"] for n, e in zip(graph[0], payload["graph"]["nodes"])}


def edges_of(graph, payload, labels=COMPUTED):
    ids = object_ids(graph, payload)
    return {(ids[e["start"]["id"]], e["label"], ids[e["end"]["id"]]) for e in graph[1] if e["label"] in labels}


def compare(name, graph, minimum=COMPUTED):
    payload = export(graph)
    rules, edges = edges_by_rules(payload), edges_of(graph, payload)
    counts = Counter(label for _, label, _ in rules)
    check(f"{name}: both calculations give the same relationships", rules == edges and minimum <= set(counts),
          (Counter(e[1] for e in rules - edges), Counter(e[1] for e in edges - rules), sorted(minimum - set(counts))))
    return payload


def records(graph):
    """Nodes and relationships without the values that differ between two runs of the program."""
    random_id = {"AZTenant", "AZRole", "AZUser", "AZServicePrincipal", "ManagedIdentity", "SyncIdentity", "OU", "GPO", "Container"}
    skip = ("runId", "appId", "tenantId", "tenantid", "linkKey", "distinguishedname", "gpcpath", "pwdlastset", "lastlogon")
    nodes = []
    for node in graph[0]:
        label = type_of(node["labels"])
        properties = {k: v for k, v in node["properties"].items() if k not in skip and "timestamp" not in k.lower()
                      and not (label in random_id and k == "objectid") and not (label == "SyncIdentity" and k == "name")}
        nodes.append(json.dumps((node["id"], node["labels"], properties), sort_keys=True))
    return nodes, [(e["start"]["id"], e["label"], e["end"]["id"], json.dumps(e["properties"], sort_keys=True))
                   for e in graph[1]]


def named(graph, labels=None):
    """(start, type, end) of all relationships, with names and without the computed ones."""
    name = {n["id"]: n["properties"]["name"] for n in graph[0]}
    for node in graph[0]:
        if type_of(node["labels"]) == "SyncIdentity":       # its name has a random part
            name[node["id"]] = "SyncIdentity"
    return {(name[e["start"]["id"]], e["label"], name[e["end"]["id"]]) for e in graph[1]
            if e["label"] not in COMPUTED and (labels is None or e["label"] in labels)}


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
def test_other_parts_unchanged(folder):
    print("\n── Other parts of the graph ────────────────────────────────────────")
    for name, other in (("without AD CS", {}), ("with AD CS", {"ADCS": {"enabled": 1, "misconfigured": 100}})):
        off = run_command(folder, "generate_hybrid_v2", dict(copy.deepcopy(other), seed=1))
        cloud = run_command(folder, "generate_hybrid_v2", settings(agents=False, **copy.deepcopy(other)))
        agents = run_command(folder, "generate_hybrid_v2", settings(**copy.deepcopy(other)))
        wrong = run_command(folder, "generate_hybrid_v2", settings(wrong=100, **copy.deepcopy(other)))
        check(f"{name}: no object of the new parts by default",
              not NEW_TYPES & {type_of(n["labels"]) for n in off[0]})
        (nodes, edges) = records(off)
        for text, graph in (("cloud content", cloud), ("agents", agents), ("misconfigurations", wrong)):
            new_nodes, new_edges = records(graph)
            check(f"{name}: {text} leave all other objects and relationships unchanged",
                  new_nodes[:len(nodes)] == nodes and new_edges[:len(edges)] == edges and len(new_nodes) > len(nodes),
                  next(((a, b) for a, b in zip(nodes + edges, new_nodes[:len(nodes)] + new_edges) if a != b), None))
        check(f"{name}: agents do not change the cloud content",
              records(agents)[0][:len(cloud[0])] == records(cloud)[0] and named(cloud) < named(agents),
              sorted(named(cloud) - named(agents))[:3])
        only_cloud = run_command(folder, "generate_hybrid_v2", settings(wrong=100, agents=False, **copy.deepcopy(other)))
        check(f"{name}: misconfigurations only add relationships",
              named(agents) < named(wrong) and named(cloud) < named(only_cloud)
              and len(agents[0]) == len(wrong[0]) and len(cloud[0]) == len(only_cloud[0]),
              sorted(named(agents) - named(wrong))[:3])
    same = [run_command(folder, "generate_hybrid_v2", settings(wrong=100)) for _ in range(2)]
    check("The same seed gives the same graph", named(same[0], NEW_EDGES) == named(same[1], NEW_EDGES))
    plain = run_command(folder, "generate", settings())
    check("The settings have no effect on generate", not NEW_TYPES & {type_of(n["labels"]) for n in plain[0]})


NEW_EDGES = {"AZHasRole", "AZMemberOf", "AZContributor", "AZOwner", "AZOwns", "AZAgent_Owns", "AZAgent_Sponsors",
             "AZGetSecrets", "AZAgent_BlueprintOwns", "GrantForUser", "HasAppPermission"}


def test_second_calculation(folder):
    print("\n── Comparison with a second calculation ────────────────────────────")
    for seed in range(1, 7):
        graph = run_command(folder, "generate_hybrid_v2", settings(seed, wrong=100, cloud={"nMisconfigurations": 4},
                                                                   agent={"nMisconfigurations": 3}))
        compare(f"Seed {seed}", graph, minimum=set())
    compare("Without agents", run_command(folder, "generate_hybrid_v2", settings(7, agents=False)), minimum=set())
    compare("One domain with few users", run_command(
        folder, "generate_hybrid_v2", settings(8, User={"nUsers": 20})), minimum=set())
    many = run_command(folder, "generate_hybrid_v2", settings(1, wrong=100, User={"nUsers": 3000}))
    compare("3,000 users", many, minimum=COMPUTED)
    compare("Many users per object", run_command(folder, "generate_hybrid_v2", settings(
        9, wrong=100, cloud={"usersPerGroup": 10**6, "usersPerVM": 10**6, "usersPerKeyVault": 10**6})), minimum=set())


def test_small_example(folder):
    """Roles through groups, which do not occur in every graph. We worked out the expected values by hand."""
    print("\n── Small example ───────────────────────────────────────────────────")
    from adsynth import DATABASE
    from adsynth.synthesizer.cloud_escalations import add_computed_cloud_edges
    DATABASE.reset_DB()
    index = {}

    def add(name, label, **properties):
        values = {"labels": label, "name": name, "objectid": f"ID-{name}".upper(), "tenantid": "ID-TENANT", **properties}
        index[name] = DATABASE.node_operation(label, list(values), list(values.values()), values["objectid"])
        if name != "tenant":
            DATABASE.edge_operation(index["tenant"], index[name], "AZContains")

    add("tenant", "AZTenant")
    for name, template in (("global", GLOBAL), ("helpdesk", HELPDESK), ("user admin", USER_ADMIN), ("groups admin", GROUPS_ADMIN),
                           ("reports", REPORTS), ("security", SECURITY_READER)):
        add(name, "AZRole", roleTemplateId=template)
    for name, assignable in (("strong group", True), ("nested group", True), ("plain group", False)):
        add(name, "AZGroup", isAssignableToRole=assignable)
    for name in ("in strong", "in nested", "in plain", "no role", "reader", "group manager", "analyst"):
        add(name, "AZUser")
    for name in ("workload", "installer", "graph"):
        add(name, "AZServicePrincipal")
    add("program", "AZApp")
    for start, label, end in (
            ("strong group", "AZHasRole", "global"), ("plain group", "AZHasRole", "global"),
            ("nested group", "AZMemberOf", "strong group"), ("in strong", "AZMemberOf", "strong group"),
            ("workload", "AZMemberOf", "strong group"), ("in nested", "AZMemberOf", "nested group"),
            ("in plain", "AZMemberOf", "plain group"), ("reader", "AZHasRole", "reports"),
            ("group manager", "AZHasRole", "groups admin"), ("analyst", "AZHasRole", "security"),
            ("installer", "AZMGApplication_ReadWrite_All", "graph")):
        DATABASE.edge_operation(index[start], index[end], label)
    try:
        add_computed_cloud_edges()
        graph = copy.deepcopy(DATABASE.NODES), copy.deepcopy(DATABASE.EDGES)
    finally:
        DATABASE.reset_DB()
    compare("Small example", graph, minimum=set())
    found = defaultdict(set)
    name = {n["id"]: n["properties"]["name"] for n in graph[0]}
    for e in graph[1]:
        if e["label"] in COMPUTED:
            found[e["label"], name[e["end"]["id"]]].add(name[e["start"]["id"]])
    both, targets = {"in strong", "workload"}, ("workload", "installer", "graph", "program")
    people = ("in strong", "in nested", "in plain", "no role", "reader", "group manager", "analyst")
    resets = {"in plain": {"helpdesk", "user admin"}, "no role": {"helpdesk", "user admin"},
              "reader": {"helpdesk", "user admin"}, "group manager": {"user admin"}}
    expected = {("AZGlobalAdmin", "tenant"): {"strong group"} | both, ("AZAddMembers", "strong group"): both,
                ("AZAddMembers", "nested group"): both, ("AZAddMembers", "plain group"): both | {"group manager"},
                **{("AZResetPassword", user): {"global"} | resets.get(user, set()) for user in people},
                **{(label, target): {"installer"} for target in targets for label in ("AZMGAddSecret", "AZMGAddOwner")}}
    check("Small example: the relationships are those that we worked out by hand", dict(found) == expected,
          {k: (found.get(k), expected.get(k)) for k in set(found) | set(expected) if found.get(k) != expected.get(k)})


def reach(payload, extra=(), custom=False):
    """Accounts that reach each object: BloodHound's path search over the export and the computed relationships."""
    with open(os.path.join(REPO, "bloodhound_schemas", "agent_identity.json"), encoding="utf-8") as fh:
        agent_edges = {k["name"] for k in json.load(fh)["relationship_kinds"] if k["is_traversable"]}
    backwards = defaultdict(set)
    for edge in payload["graph"]["edges"]:
        label = edge["kind"]
        if label in agent_edges or (label.startswith("AZ") and not label.startswith("AZAgent_")
                                    and not label.endswith(("_ReadWrite_All", "_ReadWrite_Directory"))) or (
                custom and label.startswith("ADSynth_")):
            backwards[edge["end"]["value"]].add(edge["start"]["value"])
    for start, _, end in extra:
        backwards[end].add(start)

    def to(target):
        seen, stack = {target}, [target]
        while stack:
            for start in backwards[stack.pop()] - seen:
                seen.add(start)
                stack.append(start)
        return seen
    return to


def test_misconfigurations(folder):
    print("\n── Misconfigurations ───────────────────────────────────────────────")

    def regular(g):
        return {i for i in g.by_type["AZUser"] if g.get(i, "syncedfromonpremises") is True}

    def controllers(graph):
        """Regular users who reach each tenant, and each blueprint."""
        payload = export(graph)
        g, to = Payload(payload), reach(payload, edges_of(graph, payload))
        return (g, {t: to(t) & regular(g) for t in g.by_type["AZTenant"]},
                {b: to(b) & regular(g) for b in g.by_type["AZAgent_Blueprint"]})

    planted, powerful = Counter(), []
    for seed in range(1, 5):
        safe = run_command(folder, "generate_hybrid_v2", settings(seed))
        g, tenants, _ = controllers(safe)
        check(f"Seed {seed}: no regular user controls a tenant without a misconfiguration",
              not any(tenants.values()), {g.get(t, "name"): len(u) for t, u in tenants.items()})
        tiers = {i: g.get(i, "privilegetier") for i in g.by_type["AZServicePrincipal"]}
        owned = [a for a in g.by_type["AZApp"] if g.into["AZOwns", a] & regular(g)]
        strong_owned = [g.get(a, "name") for a in owned for p in g.out["AZRunsAs", a] if tiers[p] != "standard"]
        teams = {g.get(s, "name").split(" ")[0] for k in ("AZVM", "AZKeyVault", "AZResourceGroup") for i in g.by_type[k]
                 for right in ("AZContributor", "AZVMAdminLogin", "AZVMContributor", "AZGetSecrets", "AZKeyVaultContributor")
                 for s in g.into[right, i] if g.kind(s) == "AZGroup"}
        check(f"Seed {seed}: only teams of three departments have rights on resources", teams and teams <= {"Engineering", "IT", "Operations"}, teams)
        check(f"Seed {seed}: regular users own only applications of the tier standard", owned and not strong_owned, strong_owned)
        wrong = run_command(folder, "generate_hybrid_v2", settings(seed, wrong=100))
        new = named(wrong) - named(safe)
        g, tenants, blueprints = controllers(wrong)
        tenant_of = {g.get(t, "name"): t for t in tenants}
        name_of = {g.get(i, "name"): i for i in g.nodes}
        admins = [i for i in g.by_type["Group"] if i.endswith(("-512", "-518", "-519", "-544"))]
        for start, label, _ in new:
            if label in ("AZHasRole", "AZOwns", "AZAgent_Owns") and g.kind(name_of[start]) == "AZUser":
                account, groups = g.get(name_of[start], "onpremid"), set()
                stack = [account]
                while stack:
                    more = g.out["MemberOf", stack.pop()] - groups
                    groups |= more
                    stack += more
                if not admins or groups & set(admins) or account.endswith(("-500", "-501", "-502")) or "default admin" in start:
                    powerful.append((seed, start))

        for start, label, end in sorted(new):
            tenant = tenant_of[end.split("@")[1]] if end.split("@")[-1] in tenant_of else None
            if label == "AZHasRole" and "Agent" not in start:
                planted["synced administrator"] += 1
                check(f"Seed {seed}: {start} controls the tenant through a role", name_of[start] in tenants[tenant])
            elif label == "AZOwns":
                planted["owned application"] += 1
                check(f"Seed {seed}: {start} controls the tenant through an application", name_of[start] in tenants[tenant])
            elif label == "AZOwner":
                planted["subscription owner"] += 1
                members = {i for i in g.into["AZMemberOf", name_of[start]] if i in regular(g)}
                inside = [v for r in g.out["AZContains", name_of[end]] for v in g.out["AZContains", r]]
                to = reach(export(wrong))
                check(f"Seed {seed}: members of {start} reach everything in a subscription",
                      members and inside and all(members <= to(v) for v in inside), (len(members), len(inside)))
            elif label == "AZAgent_Owns":
                planted["owner of a blueprint"] += 1
                check(f"Seed {seed}: {start} controls the blueprint", name_of[start] in blueprints[name_of[end]])
            elif label == "AZHasRole":
                planted["AI administrator"] += 1
                every = [b for b in blueprints if g.get(b, "tenantid") == g.get(tenant, "tenantid")]
                owners = [name_of[s] for s, l, e in new if l == "AZAgent_Owns" and e.endswith(end.split("@")[1])]
                check(f"Seed {seed}: the owner of the agent {start.split('@')[0]} reaches every blueprint of the tenant",
                      every and owners and all(any(o in blueprints[b] for o in owners) for b in every))
            elif label == "AZContributor":
                planted["broad Azure role"] += 1
                owners = {name_of[s] for s, l, e in new if l == "AZAgent_Owns" and e.endswith(end.split("@")[1])}
                check(f"Seed {seed}: the owner of the agent {start.split('@')[0]} reaches the subscription",
                      owners & reach(export(wrong))(name_of[end]))
    check("The seeds have every misconfiguration", len(planted) == 6, planted)
    check("No administrator of AD gets a misconfiguration", not powerful, powerful)


def test_rules_for_agents(folder):
    print("\n── Rules of Microsoft for agents ───────────────────────────────────")
    found = defaultdict(list)
    counts = Counter()
    for seed in range(1, 6):
        payload = export(run_command(folder, "generate_hybrid_v2", settings(
            seed, wrong=100, agent={"usersPerBlueprint": 20, "nMisconfigurations": 3})))
        g = Payload(payload)
        properties = {(e["start"]["value"], e["kind"], e["end"]["value"]): e["properties"] for e in g.edges}
        agents = [i for i in g.by_type["AZServicePrincipal"] if g.get(i, "serviceprincipaltype") == "ServiceIdentity"]
        counts["agents"] += len(agents)

        for i in g.by_type["AZAgent_Blueprint"] + g.by_type["AZAgent_Identity"]:
            sponsors, owners = g.into["AZAgent_Sponsors", i], g.into["AZAgent_Owns", i]
            counts["owners"] += len(owners)
            counts["sponsor groups"] += sum(g.kind(s) == "AZGroup" for s in sponsors)
            if not sponsors or any(g.kind(s) not in ("AZUser", "AZGroup") for s in sponsors):
                found["sponsor"].append(i)
            if any(g.kind(s) == "AZGroup" and (g.get(s, "isassignabletorole") or (
                    g.get(s, "grouptype") == "Security" and g.get(s, "membershiptype") == "Assigned")) for s in sponsors):
                found["sponsor group"].append(i)
            if any(g.kind(o) not in ("AZUser", "AZServicePrincipal") for o in owners):
                found["owner"].append(i)
        for i in g.by_type["AZAgent_BlueprintPrincipal"]:
            if len(g.into["AZAgent_HasBlueprintPrincipal", i]) != 1:
                found["principal"].append(i)

        for agent in agents:
            identities = list(g.into["AZAgent_IdentityIsServicePrincipal", agent])
            blueprints = [b for i in identities for b in g.into["AZAgent_BlueprintOwns", i]]
            if len(identities) != 1 or len(blueprints) != 1:
                found["blueprint"].append(agent)
                continue
            roles = {g.get(r, "templateid") for r in g.out["AZHasRole", agent]}
            counts["roles"] += len(roles)
            if not roles <= AGENT_ROLES:
                found["role"].append((agent, roles))
            for group in g.out["AZMemberOf", agent]:
                counts["groups"] += 1
                if g.get(group, "isassignabletorole") or g.get(group, "membershiptype") == "Dynamic":
                    found["group"].append((agent, group))
            if g.into["AZRunsAs", agent] or g.into["AZContains", agent] or g.into["AZOwns", agent]:
                found["credentials"].append(agent)
            if any(label.startswith("AZMG") for label, start in g.out if start == agent and g.out[label, start]):
                found["control permission"].append(agent)

            principal = next(iter(g.out["AZAgent_HasBlueprintPrincipal", blueprints[0]]))
            for resource in g.out["ADSynth_HasAppPermission", agent]:
                edge = properties[agent, "ADSynth_HasAppPermission", resource]
                counts["permissions"] += 1
                counts["inherited"] += edge["inherited"]
                if set(edge["permissions"].split(", ")) & BLOCKED_APPLICATION:
                    found["blocked permission"].append(edge)
                if edge["inherited"] and not (
                        g.get(blueprints[0], "inheritableapplicationpermissions") is True
                        and properties[principal, "ADSynth_HasAppPermission", resource]["permissions"] == edge["permissions"]):
                    found["inheritance"].append(agent)
            if g.get(blueprints[0], "inheritableapplicationpermissions") and g.out["ADSynth_HasAppPermission", principal] \
                    and not any(properties[agent, "ADSynth_HasAppPermission", r]["inherited"]
                                for r in g.out["ADSynth_HasAppPermission", agent]):
                found["missing inheritance"].append(agent)

        for user in g.by_type["AZAgent_AgentUser"]:
            counts["agent users"] += 1
            if len(g.into["AZAgent_HasAgentUser", user]) != 1 or g.out["AZHasRole", user] or any(
                    g.get(m, "isassignabletorole") for m in g.out["AZMemberOf", user]):
                found["agent user"].append(user)
        for grant in g.by_type["ADSynth_DelegatedGrant"]:
            counts["grants"] += 1
            ends = [g.out[f"ADSynth_Grant{x}", grant] for x in ("ToAgent", "ForUser", "OnResource")]
            if [len(e) for e in ends] != [1, 1, 1] or not ends[0] <= set(agents) or g.kind(*ends[1]) != "AZUser":
                found["grant"].append(grant)
            if set(g.get(grant, "scope").split()) & BLOCKED_DELEGATED or g.into["AZContains", grant]:
                found["grant scope"].append(grant)

    for name, text in (("sponsor", "every blueprint and agent has a sponsor, which is a user or a group"),
                       ("sponsor group", "a sponsor group is dynamic or a Microsoft 365 group, and not role-assignable"),
                       ("owner", "an owner is a user or a service principal"),
                       ("principal", "every principal belongs to one blueprint"),
                       ("blueprint", "every agent has one identity and one blueprint"),
                       ("role", "an agent has only roles that Microsoft allows for agents"),
                       ("group", "an agent is in no role-assignable and no dynamic group"),
                       ("credentials", "an agent has no application, no owner of AZOwns and no AZContains"),
                       ("control permission", "an agent has no permission that controls the tenant"),
                       ("blocked permission", "no application permission of an agent is blocked"),
                       ("inheritance", "an inherited permission is inheritable, and the principal has it"),
                       ("missing inheritance", "an agent inherits every inheritable permission of the principal"),
                       ("agent user", "an agent user has one agent, no role and no role-assignable group"),
                       ("grant", "a delegated permission is for one agent, one user and one resource"),
                       ("grant scope", "no delegated permission is blocked")):
        check(text[0].upper() + text[1:], not found[name], found[name][:3])
    check("The graphs have examples of every part", all(counts[k] > 0 for k in (
        "agents", "owners", "sponsor groups", "roles", "groups", "permissions", "inherited", "agent users", "grants")), counts)


def test_export_and_schemas(folder):
    print("\n── Export and schemas ──────────────────────────────────────────────")
    graph = run_command(folder, "generate_hybrid_v2", settings(
        2, wrong=100, cloud={"nMisconfigurations": 6, "serversInAzure": 20}, agent={"usersPerBlueprint": 20, "nMisconfigurations": 4}))
    errors = format_errors(graph)
    check("The graph has a correct format", not errors, errors)
    payload = export(graph)
    errors = opengraph_errors(payload)
    check("The export has a correct format", not errors, errors)
    g = Payload(payload)
    kinds = Counter(e["kind"] for e in g.edges)
    check("The export has none of the relationships that BloodHound computes",
          not set(kinds) & (COMPUTED | {"ADSynth_" + label for label in COMPUTED}), set(kinds) & COMPUTED)
    marked = {e["label"] for e in graph[1] if e["properties"].get("computed") is True}
    unmarked = {e["label"] for e in graph[1] if e["label"] in COMPUTED and "computed" not in e["properties"]}
    check("Exactly the computed relationships have the property computed", marked <= COMPUTED and not unmarked, (marked, unmarked))

    schemas = []
    for name in ("agent_identity.json", "permissions.json"):
        with open(os.path.join(REPO, "bloodhound_schemas", name), encoding="utf-8") as fh:
            schemas.append(json.load(fh))
    for schema in schemas:
        prefix, info = schema["schema"]["namespace"] + "_", schema["schema"]
        names = [k["name"] for k in schema["node_kinds"] + schema["relationship_kinds"]]
        check(f"The schema {info['name']} follows the format of BloodHound",
              set(info) == {"name", "display_name", "version", "namespace"} and info["version"].startswith("v")
              and schema["node_kinds"] and len(names) == len(set(names)) and all(n.startswith(prefix) for n in names)
              and all(type(k["is_traversable"]) is bool for k in schema["relationship_kinds"]), names)
    node_kinds = {k["name"] for s in schemas for k in s["node_kinds"]}
    edge_kinds = {k["name"]: k["is_traversable"] for s in schemas for k in s["relationship_kinds"]}
    used_nodes = {k for k in g.by_type if k.startswith("AZAgent_") or k == "ADSynth_DelegatedGrant"}
    used_edges = {k for k in kinds if k.startswith(("AZAgent_", "ADSynth_Grant", "ADSynth_HasApp", "ADSynth_IsComp"))}
    check("The schemas have exactly the new types of the export", node_kinds == used_nodes and set(edge_kinds) == used_edges,
          (node_kinds ^ used_nodes, set(edge_kinds) ^ used_edges))
    marks = defaultdict(set)
    for e in g.edges:
        marks[e["kind"]].add(e["properties"].get("traversable") is not False)
    check("The schemas and the graph agree on the relationships that no attack path follows",
          all(marks[k] == {traversable} for k, traversable in edge_kinds.items()),
          {k: (marks[k], t) for k, t in edge_kinds.items() if marks[k] != {t}})

    dangling = [e for e in g.edges if e["start"]["value"] not in g.nodes or e["end"]["value"] not in g.nodes]
    check("Every relationship of the export has two objects", not dangling, dangling[:2])
    lonely = [g.get(i, "name") for k in ("AZGroup", "AZRole", "AZApp", "AZVM", "AZKeyVault", "AZSubscription", "AZUser",
                                       "AZResourceGroup", "AZManagementGroup") for i in g.by_type[k]
              if len(g.into["AZContains", i]) != 1]
    check("Every cloud object has one container", not lonely, lonely[:5])


def test_wrong_settings(folder):
    print("\n── Wrong settings ──────────────────────────────────────────────────")
    for text, parameters, word in (
            ("Agents without cloud content", {"AgentIdentity": {"enabled": 1}}, "CloudContent.enabled"),
            ("A wrong number of agents", settings(agent={"agentsPerBlueprint": [3, 1]}), "agentsPerBlueprint"),
            ("A single number of agents", settings(agent={"agentsPerBlueprint": 3}), "agentsPerBlueprint"),
            ("A chance above 100", settings(wrong=150), "CloudContent.misconfigured"),
            ("A chance of agents above 100", settings(agents_wrong=150), "AgentIdentity.misconfigured"),
            ("A chance that is a text", settings(wrong="often", agents=False), "CloudContent.misconfigured")):
        try:
            run_command(folder, "generate_hybrid_v2", dict(parameters, seed=1))
            message = ""
        except ValueError as error:
            message = str(error)
        check(f"{text} gives a clear message", word in message, message)
    small = run_command(folder, "generate_hybrid_v2", settings(
        3, wrong=100, cloud={"nGlobalAdmins": 1, "nSubscriptions": 1}, agent={"agentsPerBlueprint": [1, 1]}))
    types = Counter(type_of(n["labels"]) for n in small[0])
    check("The settings change the numbers", types["AZSubscription"] == types["AZTenant"]
          and types["AZAgent_Blueprint"] == types["AZAgent_Identity"] > 0, types)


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
    print("  Tests of cloud content and agent identities")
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
