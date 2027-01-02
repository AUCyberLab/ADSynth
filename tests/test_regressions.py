"""
test_regressions.py — One test for every defect that we corrected after v2.0.0
Run with:  python tests/test_regressions.py

The tests start the interactive program and run.py as a user does, in an empty
folder, and read the files that they write. The packages of requirements.txt
must be installed.

Tests:
  1.  Interactive program: starts without openai and python-dotenv, creates
      the output folder, and works in any folder
  2.  On-premises graph: one node per object, direction of sessions,
      compromised users, several graphs in one session, reset, directed graph,
      domain names, unusual but valid settings, members of groups, random
      numbers of the nested groups, relationships that give no rights in
      Windows (distribution groups, ACCOUNT OPERATORS, delegation of groups)
  3.  Settings of the interactive program: the shares of permission types take
      effect, and the program reads every setting
  4.  Entra ID and hybrid graph: one edge format, direction of AZContains,
      all hybrid relationships, parameter files without cloud sections
  5.  Second hybrid version: path into the SyncIdentity, number of non-human
      identities, AI agents, two graphs in one session, settings
  6.  Invariant checks: they find an error in either graph format, and an
      error that concerns only one of several links
  7.  run.py: the same graph in every process, re-run from a seed file, every
      setting has an effect, wrong settings, independent seeds, unique SIDs
  8.  BloodHound export: format, special cases, all graph types
  9.  Import into Neo4j: graphs of the interactive program and of run.py
  10. smartparams: no part of the key on the screen
"""

import builtins
import contextlib
import copy
import glob
import io
import json
import math
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import types
import warnings
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)

from adsynth.helpers.console import allow_all_characters
from adsynth.utils.boolean import generate_boolean_value

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
PASS_S = "\033[32mPASS\033[0m"
FAIL_S = "\033[31mFAIL\033[0m"
_results = []

REFERENCE_TIME = 1_700_000_000      # 14 November 2023, the date of the run.py graphs in memory

def check(name, cond, detail=""):
    print(f"  [{PASS_S if cond else FAIL_S}] {name}")
    if not cond and detail != "":
        print(f"         → {str(detail)[:400]}")
    _results.append((name, bool(cond)))
    return cond


def run_program(folder, arguments, commands=(), hash_seed=None, encoding="utf-8"):
    """Run Python in another folder, with the interactive commands as its input."""
    paths = [REPO] + ([os.environ["PYTHONPATH"]] if os.environ.get("PYTHONPATH") else [])
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(paths), PYTHONIOENCODING=encoding)
    if hash_seed is not None:
        env["PYTHONHASHSEED"] = str(hash_seed)
    result = subprocess.run(
        [sys.executable] + arguments, cwd=folder, env=env, timeout=300,
        input="".join(f"{command}\n" for command in commands),
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding=encoding,
    )
    return result.returncode, result.stdout


def run_adsynth(folder, commands):
    """Run commands in the interactive program, as if openai and python-dotenv were not installed."""
    code = ("import sys; sys.modules['openai'] = sys.modules['dotenv'] = None; "
            "from adsynth.main import main; main()")
    return run_program(folder, ["-c", code], list(commands) + ["exit"])


def load_graphs(folder, pattern):
    """Load the graph files of a folder in the order of their creation, as (nodes, edges)."""
    graphs = []
    for path in sorted(glob.glob(os.path.join(folder, "generated_datasets", pattern))):
        with open(path, encoding="utf-8") as fh:
            records = [json.loads(line) for line in fh]
        graphs.append(([r for r in records if r.get("type") == "node"],
                       [r for r in records if r.get("type") != "node"]))
    return graphs


def type_of(labels):
    return next((l for l in labels if l not in ("Base", "Compromised")), None)


def edge_types(graph):
    """Count (type of the start, edge type, type of the end) in a graph of an interactive command."""
    types_by_id = {n["id"]: type_of(n["labels"]) for n in graph[0]}
    return Counter((types_by_id[e["start"]["id"]], e["label"], types_by_id[e["end"]["id"]])
                   for e in graph[1])


class ReadRecorder(dict):
    """Parameters that remember which settings the program reads, as (section, setting)."""

    def __init__(self, values, read, section=None):
        super().__init__({key: ReadRecorder(value, read, key)
                          if section is None and isinstance(value, dict) else value
                          for key, value in values.items()})
        self.read, self.section = read, section

    def __getitem__(self, key):
        self.read.add((self.section, key))
        return super().__getitem__(key)

    def get(self, key, default=None):
        self.read.add((self.section, key))
        return super().get(key, default)


def run_command(folder, command, parameters, level="Customized", domain="TESTLAB.LOCALE"):
    """Run one interactive command in this process, and return its nodes and edges."""
    from adsynth import DATABASE
    from adsynth.ADSynth import MainMenu
    menu, start = MainMenu(), os.getcwd()
    menu.parameters, menu.level = parameters, level
    os.chdir(folder)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            menu.do_setdomain(domain)
            getattr(menu, f"do_{command}")("")
        return copy.deepcopy(DATABASE.NODES), copy.deepcopy(DATABASE.EDGES)
    finally:
        os.chdir(start)
        DATABASE.reset_DB()


def names_and_edges(graph):
    """All nodes and edges by type and name, because some identifiers are random."""
    names = {n["id"]: (type_of(n["labels"]), n["properties"]["name"]) for n in graph[0]}
    return {(*names[e["start"]["id"]], e["label"], *names[e["end"]["id"]]) for e in graph[1]} | set(names.values())


def format_errors(graph):
    """Problems in the format of a graph of an interactive command."""
    nodes, edges = graph
    ids = {n["id"] for n in nodes}
    object_ids = Counter(n.get("properties", {}).get("objectid") for n in nodes)
    errors = []
    if any("properties" not in n or not n["labels"] for n in nodes):
        errors.append("a node without properties or label")
    if len(ids) != len(nodes):
        errors.append("an id with several nodes")
    if any(count > 1 for count in object_ids.values()):
        errors.append(f"an objectid with several nodes: {object_ids.most_common(1)}")
    if any(e.get("type") != "relationship" or not e.get("label") for e in edges):
        errors.append("an edge without type or label")
    if any("start" not in e or e["start"]["id"] not in ids or e["end"]["id"] not in ids for e in edges):
        errors.append("an edge without a start or an end")
    if any(not isinstance(n.get("properties", {}).get(name, True), bool) for n in nodes
           for name in ("enabled", "pwdneverexpires")):
        errors.append("a value of enabled or pwdneverexpires that is not true or false")
    values = [v for r in nodes + edges for value in r.get("properties", {}).values()
              for v in (value if isinstance(value, list) else [value])]
    if any(isinstance(v, (dict, list)) for v in values):
        errors.append("a nested property, which Neo4j cannot store")
    return errors


def n_cloud(u_t):
    """Service principals and managed identities of a tenant with u_t users (paper §5.5)."""
    return round(max(6, min(2500, int(0.14 * u_t))) * 0.55)


# ---------------------------------------------------------------------------
# Test 1 and 2: Interactive program and on-premises graph
# ---------------------------------------------------------------------------
def test_on_premises(folder):
    print("\n── On-premises graph ───────────────────────────────────────────────")
    with open(os.path.join(folder, "seed_only.json"), "w", encoding="utf-8") as fh:
        json.dump({"seed": 1}, fh)      # the default seed
    code, output = run_adsynth(folder, ["about", "generate", "setdomain second.example", "generate",
                                        "setdomain testlab.locale", "generate",
                                        "setparams seed_only.json", "generate"])
    check("Program starts without openai and python-dotenv", "ModuleNotFoundError" not in output, output[-300:])
    check("Program ends without an error", code == 0 and "Traceback" not in output, output[-300:])

    with open(os.path.join(REPO, "CITATION.cff"), encoding="utf-8") as fh:
        version = re.search(r"^version: *\"?([\w.]+)", fh.read(), re.M).group(1)
    check("Command about shows the version of CITATION.cff", version in output)

    graphs = load_graphs(folder, "*.json")
    check("Output folder is created, and each command writes a graph", len(graphs) == 4, len(graphs))
    nodes, edges = graphs[0]
    check("Graph has a correct format", not format_errors(graphs[0]), format_errors(graphs[0]))

    names = {n["properties"]["name"].split("@")[0]: type_of(n["labels"]) for n in nodes}
    check("DNSADMINS and DNSUPDATEPROXY are groups of their own",
          names.get("DNSADMINS") == names.get("DNSUPDATEPROXY") == "Group")
    check("No node is a user and a group", not any({"User", "Group"} <= set(n["labels"]) for n in nodes))

    counts = edge_types(graphs[0])
    sessions = {k for k in counts if k[1] == "HasSession"}
    check("HasSession goes from a computer to a user", sessions == {("Computer", "HasSession", "User")}, sessions)

    name_by_id = {n["id"]: n["properties"]["name"].split("@")[0] for n in nodes}
    members = [name_by_id[e["start"]["id"]] for e in edges
               if e["label"] == "MemberOf" and name_by_id[e["end"]["id"]] == "ENTERPRISE DOMAIN CONTROLLERS"]
    check("No admin group is a member of ENTERPRISE DOMAIN CONTROLLERS",
          not any("ADMIN" in name.upper() for name in members), members)

    loops = [name_by_id[e["start"]["id"]] for e in edges if e["start"]["id"] == e["end"]["id"]]
    check("No object has an edge to itself", not loops, loops)

    compromised = [n["properties"]["owned"] for n in nodes if "Compromised" in n["labels"]]
    check("Property owned is true for compromised users only",
          compromised and all(value is True for value in compromised)
          and sum(n["properties"]["owned"] is True for n in nodes) == len(compromised), compromised)

    check_group_members("generate", graphs[0])

    second = graphs[1][0]
    check("Second graph has only the second domain",
          {n["properties"].get("domain", "SECOND.EXAMPLE") for n in second} == {"SECOND.EXAMPLE"}
          and not any("TESTLAB" in json.dumps(n) for n in second))
    check("Second graph has a correct format", not format_errors(graphs[1]), format_errors(graphs[1]))
    difference = names_and_edges(graphs[0]) ^ names_and_edges(graphs[2])
    check("Same domain and seed later in the session give the same graph", not difference,
          (len(difference), sorted(difference)[:3]))
    check("Settings that a parameter file leaves out keep their defaults",
          names_and_edges(graphs[0]) == names_and_edges(graphs[-1]))
    return [("generate", graphs[0])]


def check_group_members(command, graph):
    """Members of DOMAIN COMPUTERS, and the groups for access to folders into which other groups are nested."""
    name = {n["id"]: n["properties"].get("name", "").split("@")[0] for n in graph[0]}
    kind = {n["id"]: type_of(n["labels"]) for n in graph[0]}
    pairs = {label: {(e["start"]["id"], e["end"]["id"]) for e in graph[1] if e["label"] == label}
             for label in ("Contains", "MemberOf")}

    computers = {i for i in kind if kind[i] == "Computer"}
    controllers = {end for start, end in pairs["Contains"] if name[start] == "DOMAIN CONTROLLERS" and end in computers}
    members = {start for start, end in pairs["MemberOf"] if name[end] == "DOMAIN COMPUTERS"}
    check(f"Graph of {command}: DOMAIN COMPUTERS has every computer except the domain controllers",
          controllers and members == computers - controllers, (len(computers), len(controllers), len(members)))

    right = {i: name[i].rsplit("_", 1)[1] for i in name if re.match(r"T\d_.*_Folder\d+_", name[i])}
    nested = {right[end] for start, end in pairs["MemberOf"] if kind[start] == "Group" and end in right}
    check(f"Graph of {command}: groups are nested into the groups of every access right",
          len(nested) == 4 and nested == set(right.values()), (nested, set(right.values())))


def test_nesting_random_numbers():
    """The nesting of groups takes the same common random numbers as in version 2.1.0, so the rest of a graph stays."""
    print("\n── Random numbers of the nested groups ─────────────────────────────")
    from adsynth import DATABASE
    from adsynth.synthesizer.object_placement import nest_groups

    def nest(seed, rights):
        """Nest the groups of a small graph. Return the next common random number and the new edges."""
        DATABASE.reset_DB()
        DATABASE.FOLDERS.append({})
        for department, numbers in rights.items():
            DATABASE.FOLDERS[0][department] = names = [
                f"T0_{department}_Folder{n}_{right}@TESTLAB.LOCALE" for right, number in numbers.items() for n in range(number)]
            for name in names:
                DATABASE.node_operation("Group", ["labels", "name", "objectid"], ["Group", name, name], name)
        random.seed(seed)
        nest_groups("TESTLAB.LOCALE", {"Group": {"nestingGroupProbability": 60}})
        names = {node["id"]: node["properties"]["name"] for node in DATABASE.NODES}
        return random.random(), [(names[e["start"]["id"]], names[e["end"]["id"]]) for e in DATABASE.EDGES]

    def next_number_of_2_1_0(seed, rights):
        """The draws of version 2.1.0, in which only the groups with full access are in the list of a department."""
        random.seed(seed)
        max_nest = round(math.log10(sum(sum(numbers.values()) for numbers in rights.values())))
        for numbers in rights.values():
            for _ in range(sum(numbers.values())):
                if generate_boolean_value(60, 40):
                    number = random.randrange(1, max_nest)
                    if number > numbers["Full"]:
                        number = random.randrange(1, max(2, numbers["Full"]))
                    random.sample(range(numbers["Full"]), number)
        return random.random()

    # About 1,300 groups, so that up to two groups are chosen and the department HR has too few with full access
    rights = {"IT": {"Read": 400, "Modify": 300, "Write": 200, "Full": 100}, "HR": {"Read": 150, "Modify": 50, "Write": 99, "Full": 1}}
    results = {seed: nest(seed, rights) for seed in range(1, 6)}
    check("The random numbers after the nesting are those of version 2.1.0",
          all(number == next_number_of_2_1_0(seed, rights) for seed, (number, _) in results.items()))
    check("The nesting is the same for the same seed and differs between seeds",
          all(nest(seed, rights) == result for seed, result in results.items())
          and len({str(edges) for _, edges in results.values()}) == 5)
    nested = Counter(end.split("@")[0].rsplit("_", 1)[1] for _, edges in results.values() for _, end in edges)
    check("The nesting uses the groups of every access right", len(nested) == 4, nested)
    number, edges = nest(1, {"IT": {"Read": 20, "Modify": 20, "Write": 20, "Full": 0}})
    check("A department without a group with full access does not stop the nesting", len(edges) > 10, len(edges))
    DATABASE.reset_DB()


def test_rights_of_windows(folder):
    """Relationships up to version 2.4.0 that give no rights in Windows: see the three functions with a source."""
    print("\n── Rights that Windows does not give ───────────────────────────────")
    with open(os.path.join(REPO, "adsynth", "experiment_params", "vul_1k.json"), encoding="utf-8") as fh:
        preset = json.load(fh)
    # More wrong rights of local admin groups, and most of them no ACLs, because a delegation is rare otherwise
    preset["Group"]["nLocalAdminsPerDepartment"] = [30, 40]
    preset["perc_misconfig_permissions_on_groups"]["Customized"] = 100
    preset["misconfig_group"] = {**preset.get("misconfig_group", {}), "acl_ratio": 20}
    for text, directed in (("normal graph", 0), ("directed graph", 1)):
        problems, counts = {name: [] for name in ("distribution", "operators", "delegation")}, Counter()
        for seed in (1, 2, 3):
            nodes, edges = run_command(folder, "generate", dict(copy.deepcopy(preset), seed=seed, convert_to_directed_graphs=directed))
            name = {n["id"]: n["properties"]["name"].split("@")[0] for n in nodes}
            kind = {n["id"]: type_of(n["labels"]) for n in nodes}
            ends = {label: {} for label in ("MemberOf", "Contains")}
            for e in edges:
                if e["label"] in ends:
                    ends[e["label"]].setdefault(e["start"]["id"], set()).add(e["end"]["id"])
            dc_ou = next(i for i in name if kind[i] == "OU" and name[i] == "DOMAIN CONTROLLERS")
            protected = {dc_ou} | ends["Contains"][dc_ou]
            counts["domain controllers"] += len(protected) - 1
            wrong_members = set()
            for e in edges:
                start, label, end = e["start"]["id"], e["label"], e["end"]["id"]
                if kind[start] == "Group" and re.match(r"T\d Distribution ", name[start]):
                    problems["distribution"].append((name[start], label, name[end]))
                if label == "MemberOf" and re.match(r"T2_.*_Folder\d+_", name[start]) and not name[end].startswith("T2_"):
                    wrong_members.add((start, end))
                if name[start] == "ACCOUNT OPERATORS":
                    counts["rights of operators"] += kind[end] in ("OU", "Computer")
                    if end in protected:
                        problems["operators"].append((label, name[end]))
                if name[start] == "DOMAIN ADMINS" and label == "GenericAll":
                    counts["rights of administrators"] += end == dc_ou
                if label == "AllowedToDelegate":
                    counts["delegations"] += 1
                    if kind[start] not in ("User", "Computer") or kind[end] != "Computer":
                        problems["delegation"].append((kind[start], kind[end]))
            groups = sum(k == "Group" and re.match(r"T2[ _]", name[i]) is not None and "Admin" not in name[i].split(" Local")[0]
                         for i, k in kind.items())
            # A few draws give the same pair of groups again
            share = len(wrong_members) / (preset["perc_misconfig_nesting_groups"]["Customized"] / 100 * groups)
            counts["right share"] += 0.8 < share < 1.2
        check(f"{text}: no distribution group is a member of a group or has a right", not problems["distribution"], problems["distribution"][:3])
        check(f"{text}: the share of security groups in admin groups follows the setting", counts["right share"] == 3, (share, groups))
        check(f"{text}: ACCOUNT OPERATORS have no right on the OU DOMAIN CONTROLLERS and the computers in it",
              not problems["operators"] and counts["domain controllers"] >= 3 and counts["rights of operators"] > 10
              and counts["rights of administrators"] == 3, (problems["operators"][:3], counts))
        check(f"{text}: a delegation starts at an account and ends at a computer",
              not problems["delegation"] and counts["delegations"] > 10, (problems["delegation"][:3], counts["delegations"]))


def test_corrected_rights_random_numbers():
    """The corrections take the same common random numbers as version 2.4.0, so the rest of a graph stays."""
    print("\n── Random numbers of the corrected rights ──────────────────────────")
    from adsynth import DATABASE
    from adsynth.adsynth_templates.admin_groups import get_admin_groups
    from adsynth.helpers.getters import get_locations
    from adsynth.synthesizer.misconfig import create_misconfig_group_nesting
    from adsynth.synthesizer.permissions import add_delegation
    from adsynth.templates.groups import get_departments_list
    from adsynth.utils.parameters import get_dict_param_value

    def add(label, name, **properties):
        name += "@TESTLAB.LOCALE"
        values = {"labels": label, "name": name, "objectid": f"{label} {name}", **properties}
        return DATABASE.node_operation(label, list(values), list(values.values()), values["objectid"])

    parameters, security = {"perc_misconfig_nesting_groups": {"Customized": 50}}, [f"T2_IT_Folder{i}_Full" for i in range(30)]

    def nest(seed):
        DATABASE.reset_DB()
        DATABASE.SECURITY_GROUPS.extend([[], [], [name + "@TESTLAB.LOCALE" for name in security]])
        for name in security + [group for tier in range(3) for group in get_admin_groups(tier)]:
            add("Group", name)
        random.seed(seed)
        create_misconfig_group_nesting("TESTLAB.LOCALE", 3, "Customized", parameters, 60)
        names = {n["id"]: n["properties"]["name"] for n in DATABASE.NODES}
        return random.random(), [(names[e["start"]["id"]], names[e["end"]["id"]]) for e in DATABASE.EDGES]

    def next_number_of_2_4_0(seed):
        departments = get_departments_list(get_dict_param_value("Group", "departmentProbability", parameters))
        random.seed(seed)
        for _ in range(30):
            tier = random.randrange(2, 3)
            if random.choice(["Distribution", "Security"]) == "Distribution":
                random.choice(departments)
                random.choice(get_locations(parameters))
            else:
                random.choice(security)
            random.choice(get_admin_groups(random.randrange(0, tier + 1)))
        return random.random()

    results = {seed: nest(seed) for seed in range(1, 6)}
    check("The random numbers after the nesting in admin groups are those of version 2.4.0",
          all(number == next_number_of_2_4_0(seed) for seed, (number, _) in results.items()))
    check("This nesting is the same for the same seed and differs between seeds",
          all(nest(seed) == result for seed, result in results.items())
          and len({str(edges) for _, edges in results.values()}) == 5)

    DATABASE.reset_DB()
    group, inner, empty, other = (add("Group", name) for name in ("ADMINS", "INNER", "EMPTY", "OTHER"))
    ou, sub_ou, empty_ou = (add("OU", name) for name in ("DEVICES", "CITY", "NOTHING"))
    people = {name: add("User", name, enabled=name != "DISABLED") for name in ("DIRECT", "NESTED", "DISABLED", "STRANGER")}
    computers = {name: add("Computer", name, enabled=name != "OFF") for name in ("PC", "SERVER", "OFF", "ELSEWHERE")}
    for start, label, end in ((people["DIRECT"], "MemberOf", group), (people["DISABLED"], "MemberOf", group), (inner, "MemberOf", group),
                              (people["NESTED"], "MemberOf", inner), (group, "MemberOf", inner), (people["STRANGER"], "MemberOf", other),
                              (people["DISABLED"], "MemberOf", empty), (ou, "Contains", sub_ou), (ou, "Contains", computers["PC"]),
                              (sub_ou, "Contains", computers["SERVER"]), (sub_ou, "Contains", computers["OFF"])):
        DATABASE.edge_operation(start, end, label)
    before, state = len(DATABASE.EDGES), random.getstate()
    for seed in range(40):
        add_delegation(group, ou, random.Random(seed))
    new = {(e["start"]["id"], e["label"], e["end"]["id"]) for e in DATABASE.EDGES[before:]}
    ids = [n["id"] for n in DATABASE.NODES]
    check("A delegation uses every enabled account of the group and every enabled computer in the OU",
          new == {(ids[people[a]], "AllowedToDelegate", ids[computers[c]]) for a in ("DIRECT", "NESTED") for c in ("PC", "SERVER")}, new)
    before = len(DATABASE.EDGES)
    add_delegation(empty, ou, random.Random(1))
    add_delegation(group, empty_ou, random.Random(1))
    check("A group without an enabled account and an OU without a computer get no delegation", len(DATABASE.EDGES) == before)
    check("A delegation takes no common random number", random.getstate() == state)
    DATABASE.reset_DB()


def check_directed_graph(command, graph):
    """In a directed graph, a right on an OU is also a right on every object in it, and no other right occurs."""
    name = {n["id"]: n["properties"].get("name", "").split("@")[0] for n in graph[0]}
    kind = {n["id"]: type_of(n["labels"]) for n in graph[0]}
    contained, rights = {}, set()
    for edge in graph[1]:
        start, end = edge["start"]["id"], edge["end"]["id"]
        if edge["label"] == "Contains":
            contained.setdefault(start, []).append(end)
        elif edge["label"] not in ("GpLink", "MemberOf", "HasSession"):
            rights.add((start, edge["label"], end))

    def fits(right, item):
        types = {"AddMember": "Group", "AddSelf": "Group", "AdminTo": "Computer", "CanRDP": "Computer",
                 "ExecuteDCOM": "Computer", "AllowedToDelegate": "Computer", "ReadLAPSPassword": "Computer"}
        return types.get(right, kind[item]) == kind[item]

    def objects(ou):
        return [i for item in contained.get(ou, []) for i in (objects(item) if kind[item] == "OU" else [item])]

    on_ous = [r for r in rights if kind[r[2]] == "OU"]
    expected = {(start, right, item) for start, right, ou in on_ous for item in objects(ou)
                if item != start and fits(right, item)}
    check(f"Directed graph of {command}: a right on an OU is also a right on every object in it",
          len(on_ous) > 150 and expected <= rights, (len(on_ous), len(expected), len(expected - rights)))
    local = {r for r in rights if "Local Admins" in name[r[0]] and kind[r[2]] != "OU"}
    check(f"Directed graph of {command}: a local admin group has rights on the objects of its OUs only",
          local and local <= expected, (len(local), len(local - expected)))
    check(f"Directed graph of {command}: no object has a right on itself", not any(r[0] == r[2] for r in rights))
    misplaced = [i for ou in contained if re.match(r"T2 Workstations \w\w", name[ou])
                 for i in contained[ou] if kind[i] == "User"]
    wrong = {right for start, right, ou in on_ous
             if "Local Admins" in name[start] and re.match(r"T\d Admin (Accounts|Devices)", name[ou])}
    check(f"Directed graph of {command}: the graph has misplaced users and wrong rights of all kinds",
          misplaced and wrong & {"AddMember", "AddSelf"} and wrong - {"AddMember", "AddSelf"}, (len(misplaced), wrong))


def test_on_premises_settings(folder):
    print("\n── On-premises graph with other settings ───────────────────────────")
    settings = {"convert_to_directed_graphs": 1, "Tier_1_Servers": {"extraServers": ["Backup Servers"]},
                "nodeMisconfig": {"admin_regular": 10, "user_comp": 10},
                "perc_misconfig_permissions_on_groups": {"Customized": 100}, "misconfig_group": {"acl_ratio": 80}}
    for command in ("generate", "generate_hybrid"):
        graph = run_command(folder, command, settings)
        check_directed_graph(command, graph)
        check_group_members(command, graph)

    for domain, suffix in (("lab", "DC=LAB"), ("corp.example.com", "DC=CORP,DC=EXAMPLE,DC=COM")):
        nodes, _ = run_command(folder, "generate", {}, domain=domain)
        names = [n["properties"].get("distinguishedname", "").upper() for n in nodes]
        names = [n for n in names if n not in ("", "NULL")]
        wrong = [n for n in names if not re.search(rf"[^,]*,{suffix}$|^{suffix}$", n) or n.count("DC=") != suffix.count("DC=")]
        check(f"Domain {domain}: every distinguished name ends with the whole domain",
              len(names) > 500 and not wrong, wrong[:3])

    nodes, _ = run_command(folder, "generate", {"Group": {"departmentProbability": {"HR": 50, "Human Rights": 50}}})
    departments = {n["properties"]["name"].split("@")[0].split(" ", 2)[2] for n in nodes
                   if type_of(n["labels"]) == "OU" and re.match(r"T2 Security (?!Groups)", n["properties"]["name"])}
    check("A graph has the departments of the user", departments == {"HR", "Human Rights"}, departments)

    with open(os.path.join(REPO, "params_template.json"), encoding="utf-8") as fh:
        two = dict(json.load(fh), nTiers=2)
    few = {"nTiers": 5, "nLocations": 10, "Group": {"nResourcesThresholds": [1, 5]}}
    for text, parameters, level in (("Two tiers with the level High", two, "High"),
                                    ("Five tiers with few groups", few, "Customized")):
        errors = format_errors(run_command(folder, "generate", parameters, level))
        check(f"{text} give a graph with a correct format", not errors, errors)
    return []


def test_settings(folder):
    print("\n── Settings of the interactive program ─────────────────────────────")
    from adsynth.adsynth_templates.default_config import DEFAULT_CONFIGURATIONS

    parameters, read = copy.deepcopy(DEFAULT_CONFIGURATIONS), set()
    parameters["misconfig_group"]["acl_ratio"] = 100    # otherwise the program rarely needs the next setting
    parameters["ADCS"].update(enabled=1, misconfigured=100)
    for section in ("CloudContent", "AgentIdentity"):
        parameters[section].update(enabled=1, misconfigured={"good": 100, "average": 100, "poor": 100})
    for command, level in (("generate", "Customized"), ("generate", "Low"), ("generate", "High"),
                           ("generate_azure", "Customized"), ("generate_hybrid_v2", "Customized")):
        run_command(folder, command, ReadRecorder(parameters, read), level)
    settings = {(section, key) for section, values in parameters.items() if isinstance(values, dict) for key in values}
    settings |= {(None, key) for key, value in parameters.items() if not isinstance(value, dict)}
    check("The program reads every default setting", len(settings) > 50 and settings <= read, settings - read)

    states = []
    for share in (0, 100):
        parameters["AZVM"] = {"nVMs": 20, "enabled": share}
        nodes, _ = run_command(folder, "generate_azure", parameters)
        states.append(Counter(n["properties"]["enabled"] for n in nodes if "AZVM" in n["labels"]))
    check("AZVM.enabled has an effect", states == [{False: 20}, {True: 20}], states)


def test_source_files():
    print("\n── Source files ────────────────────────────────────────────────────")
    problems = []
    for path in glob.glob(os.path.join(REPO, "**", "*.py"), recursive=True):
        with open(path, encoding="utf-8") as fh, warnings.catch_warnings():
            warnings.simplefilter("error", SyntaxWarning)
            warnings.simplefilter("error", DeprecationWarning)      # the same warning before Python 3.12
            try:
                compile(fh.read(), path, "exec")
            except SyntaxError as error:
                problems.append(f"{os.path.relpath(path, REPO)}: {error}")
    check("Python compiles every file without a warning", not problems, problems)


def test_reset():
    """Fill every list and dictionary of the graph store, and compare them after the reset with the start."""
    print("\n── Reset between two graphs ────────────────────────────────────────")
    from adsynth import DATABASE

    def stores():
        return {name: value for name, value in vars(DATABASE).items()
                if isinstance(value, (list, dict)) and not name.startswith("__")
                and name not in ("AD_NODE", "AD_NODE_ADMIN", "AD_EDGE")}     # templates of a record

    def fill(store):
        if isinstance(store, list):
            store.append("rest")
        else:
            for value in store.values():
                fill(value)
            if not store:
                store["rest"] = "rest"

    empty = copy.deepcopy(stores())
    for store in stores().values():
        fill(store)
    DATABASE.neo4j_id, DATABASE.RUN_ID = 99, "rest"
    DATABASE.reset_DB()
    rest = [name for name, store in stores().items() if store != empty[name]]
    check("Nothing of the previous graph remains", not rest, rest)
    check("Node numbers and run identifier start again", (DATABASE.neo4j_id, DATABASE.RUN_ID) == (0, ""))


# ---------------------------------------------------------------------------
# Test 3: Shares of permission types
# ---------------------------------------------------------------------------
def test_permission_shares(folder):
    print("\n── Shares of permission types ──────────────────────────────────────")
    from adsynth.adsynth_templates.default_config import DEFAULT_CONFIGURATIONS
    from adsynth.adsynth_templates.permissions import get_non_acls_list
    from adsynth.templates.acls import ACLS_LIST, get_acls_list

    def quiet(function, *arguments):
        with contextlib.redirect_stdout(io.StringIO()):
            return function(*arguments)

    mix = {"GenericAll": 1, "AddMember": 3}
    check("Permission types occur in the shares of the user",
          Counter(quiet(get_acls_list, mix)) == Counter(mix), Counter(quiet(get_acls_list, mix)))
    mix = {"CanRDP": 2, "CanPSRemote": 1}
    check("Rights on computers occur in the shares of the user",
          Counter(quiet(get_non_acls_list, mix)) == Counter(mix), Counter(quiet(get_non_acls_list, mix)))
    check("Invalid shares give the default list", quiet(get_acls_list, {"GenericAll": -5}) == ACLS_LIST)

    defaults = set(DEFAULT_CONFIGURATIONS["ACLs"]["ACLsProbability"])
    presets = glob.glob(os.path.join(REPO, "adsynth", "experiment_params", "*.json"))
    wrong = []
    for path in presets + [os.path.join(REPO, "params_template.json")]:
        with open(path, encoding="utf-8") as fh:
            if set(json.load(fh)["ACLs"]["ACLsProbability"]) != set(ACLS_LIST):
                wrong.append(os.path.basename(path))
    check("Defaults, presets and template have a share for every type",
          defaults == set(ACLS_LIST) and not wrong, wrong)
    return []


# ---------------------------------------------------------------------------
# Test 4: Entra ID and first hybrid version
# ---------------------------------------------------------------------------
def test_cloud(folder):
    print("\n── Entra ID and hybrid graph ───────────────────────────────────────")
    template = os.path.join(REPO, "params_template.json")
    code, output = run_adsynth(folder, [
        f"setparams {template}", "generate_azure", "generate_hybrid", "generate_hybrid"])
    check("Commands work with params_template.json", code == 0 and "Traceback" not in output, output[-300:])

    graphs = load_graphs(folder, "2*.json") + load_graphs(folder, "hybrid_*.json")
    check("Each command writes a graph", len(graphs) == 3, len(graphs))
    for name, graph in zip(("Entra ID graph", "Hybrid graph", "Second hybrid graph"), graphs):
        errors = format_errors(graph)
        if not check(f"{name} has a correct format", not errors, errors):
            continue
        counts = edge_types(graph)
        starts = {k[0] for k in counts if k[1] == "AZContains"}
        check(f"{name}: AZContains starts at a container",
              starts == {"AZTenant", "AZSubscription", "AZManagementGroup"}, starts)
        contained = {e["end"]["id"] for e in graph[1] if e["label"] == "AZContains"}
        lost = {type_of(n["labels"]) for n in graph[0] if type_of(n["labels"]).startswith("AZ")
                and type_of(n["labels"]) != "AZTenant" and n["id"] not in contained}
        check(f"{name}: every cloud object has a container", not lost, lost)
        roles = {n["properties"]["name"]: n["properties"]["roleTemplateId"]
                 for n in graph[0] if type_of(n["labels"]) == "AZRole"}
        check(f"{name}: Global Administrator has its fixed template ID",
              roles["Global Administrator"] == "62e90394-69f5-4237-9190-012177145e10", roles)

    counts = edge_types(graphs[1])
    synced = [n for n in graphs[1][0] if n["properties"].get("syncedFromOnPremises")]
    check("Every synced user has SyncedTo and SyncedFrom",
          len(synced) == counts["User", "SyncedTo", "AZUser"] == counts["AZUser", "SyncedFrom", "User"] > 0,
          (len(synced), counts["User", "SyncedTo", "AZUser"]))
    hybrid = [("Group", "SyncedTo", "AZGroup"), ("AZUser", "ForceChangePassword", "User"),
              ("AZUser", "AdminTo", "Computer"), ("AZServicePrincipal", "ReadLAPSPassword", "Computer"),
              ("Computer", "AzureADJoined", "AZVM")]
    check("All types of hybrid relationships occur", all(counts[k] for k in hybrid),
          [k for k in hybrid if not counts[k]])

    # A parameter file with exactly three members in each group
    with open(os.path.join(folder, "three.json"), "w", encoding="utf-8") as fh:
        json.dump({"AZGroup": {"nMembersPerGroup": [3, 3]}, "AZMisconfig": {"misconfig_group_members": 0}}, fh)
    run_adsynth(folder, ["setparams three.json", "generate_azure"])
    nodes, edges = load_graphs(folder, "2*.json")[-1]
    members = Counter(e["end"]["id"] for e in edges if e["label"] == "AZMemberOf")
    groups = [n["id"] for n in nodes if type_of(n["labels"]) == "AZGroup"]
    check("Setting AZGroup.nMembersPerGroup has an effect", groups and all(members[g] == 3 for g in groups), members)

    nodes, edges = run_command(folder, "generate_azure", {
        "AZGroup": {"nMembersPerGroup": [10, 1]},       # not valid, so the program uses the default range
        "AZSubscription": {"nSubscriptions": 5}, "AZManagementGroup": {"nManagementGroups": 4}})
    members = Counter(e["end"]["id"] for e in edges if e["label"] == "AZMemberOf")
    check("A wrong range of AZGroup.nMembersPerGroup gives the default range", 1 <= max(members.values()) <= 10, members)
    kind = {n["id"]: type_of(n["labels"]) for n in nodes}
    parents = Counter(e["end"]["id"] for e in edges if e["label"] == "AZContains"
                      and kind[e["start"]["id"]] == "AZManagementGroup" and kind[e["end"]["id"]] == "AZSubscription")
    check("A subscription has at most one management group", parents and max(parents.values()) == 1, parents)

    nodes, _ = run_command(folder, "generate_hybrid", {"User": {"enabled": 0}})
    check("generate_hybrid works without an enabled user",
          not any(n["properties"].get("syncedFromOnPremises") for n in nodes))
    return [("generate_azure", graphs[0]), ("generate_hybrid", graphs[1])]


# ---------------------------------------------------------------------------
# Test 5: Second hybrid version
# ---------------------------------------------------------------------------
def test_hybrid_v2(folder):
    print("\n── Second hybrid version ───────────────────────────────────────────")
    code, output = run_adsynth(folder, ["generate_hybrid_v2", "generate_hybrid_v2"])
    check("Two graphs in one session", code == 0 and "Traceback" not in output, output[-300:])
    check("Invariants pass", output.count("ALL INVARIANTS PASS") == 2)
    graphs = load_graphs(folder, "hybrid_v2_*.json")
    check("Each command writes a graph", len(graphs) == 2, len(graphs))
    check_group_members("generate_hybrid_v2", graphs[0])

    def names(graph):
        name = {n["id"]: (type_of(n["labels"]), n["properties"]["name"]) for n in graph[0]}
        return Counter(name.values()), Counter((name[e["start"]["id"]], e["label"], name[e["end"]["id"]]) for e in graph[1])
    check("The same seed gives the same names and the same relationships between them", names(graphs[0]) == names(graphs[1]),
          list((names(graphs[0])[0] - names(graphs[1])[0]))[:3])
    identities = [name for kind, name in names(graphs[0])[0].elements() if kind == "SyncIdentity"]
    check("Every SyncIdentity has a name of its own", len(set(identities)) == len(identities) > 1, identities)

    for name, graph in zip(("First graph", "Second graph"), graphs):
        nodes, edges = graph
        errors = format_errors(graph)
        check(f"{name} has a correct format", not errors, errors)
        counts = edge_types(graph)
        identities = sum(type_of(n["labels"]) == "SyncIdentity" for n in nodes)
        check(f"{name}: an edge leads from the server into every SyncIdentity",
              counts["ConnectorHost", "HOSTS_PRINCIPAL", "SyncIdentity"] == identities > 0, identities)

        enabled = {n["id"]: n["properties"].get("enabled") for n in nodes}
        synced = [enabled[e["start"]["id"]] for e in edges if e["label"] == "SYNCED_TO"]
        check(f"{name}: no disabled user is synchronized",
              synced and False not in synced and False in enabled.values(), Counter(synced))

        users, cloud, agents = Counter(), Counter(), {}
        for node in nodes:
            kind, props = type_of(node["labels"]), node["properties"]
            tenant = props.get("tenantId") or props.get("tenantid")
            if kind == "AZUser":
                users[tenant] += 1
            if kind == "ManagedIdentity" or kind == "AZServicePrincipal" and not props["isCrossTenant"]:
                cloud[tenant] += 1
            if props.get("isAIAgent"):
                agents.setdefault(tenant, []).append((props["agentType"], props["name"]))
        expected = {tenant: n_cloud(count) for tenant, count in users.items()}
        check(f"{name}: number of non-human identities follows from the number of users",
              cloud == expected and len(expected) > 1, (dict(cloud), expected))
        check(f"{name}: every tenant has an Orchestrator and a Subagent",
              all({"Orchestrator", "Subagent"} <= {t for t, _ in agents.get(tenant, [])} for tenant in users))
        names = [(t, n) for a in agents.values() for t, n in a]
        check(f"{name}: names of AI agents are AIAgent_<type>_<tenant>_<number>",
              all(re.fullmatch(rf"AIAgent_{t}_[^_]+_\d+", n) for t, n in names), names)

    def tenants_and_links(settings):
        nodes, edges = run_command(folder, "generate_hybrid_v2", {"hybrid": settings})
        return ({n["properties"]["posture"] for n in nodes if type_of(n["labels"]) == "AZTenant"},
                [e["properties"]["syncMode"] for e in edges if e["label"] == "SYNC_LINK"],
                sum(e["label"] == "SYNCED_TO" for e in edges))

    postures, modes, synced = tenants_and_links({
        "nTenants": 4, "postureDistribution": {"poor": 1}, "syncModeDistribution": {"ADFS": 1}, "syncPercentage": 10})
    check("Settings in the section hybrid have an effect",
          postures == {"poor"} and modes == ["ADFS"] * 4 and synced < tenants_and_links({"nTenants": 4})[2],
          (postures, modes, synced))
    check("Without a tenant, the program uses the default number", len(tenants_and_links({"nTenants": 0})[1]) == 3)
    return [("generate_hybrid_v2", graphs[0])]


# ---------------------------------------------------------------------------
# Test 6: Invariant checks
# ---------------------------------------------------------------------------
def small_run_config():
    """Configuration of a small run.py graph in which every setting matters."""
    from adsynth.hybrid_system.hybrid_config import DEFAULT_HYBRID_CONFIG
    config = copy.deepcopy(DEFAULT_HYBRID_CONFIG)
    config["Domain"].update(nDomains=3, nDomainTrusts=2, p_domain_multisync=0)
    config["Tenant"]["nTenantsPerDomain"] = 2
    config["SyncMode"] = {"PHS": 0, "PTA": 0, "ADFS": 0, "Mixed": 100}
    config["User"]["nUsers"] = 60
    return config


def run_graph(config, other_seed=None):
    """
    Generate a graph with the generators of run.py and return a copy of its nodes and edges.
    other_seed is a component of the seed that gets another value.
    """
    import run
    from adsynth.hybrid_system.export_writer import HYBRID_EDGES, HYBRID_NODES
    seed = run.build_seed_vector(7)
    seed.update(_run_id="test", _reference_time=REFERENCE_TIME)
    if other_seed:
        seed[other_seed] += 1
    run.generate_graph(config, seed)
    return copy.deepcopy(HYBRID_NODES), copy.deepcopy(HYBRID_EDGES)


def test_invariants(graph_v2):
    print("\n── Invariant checks ────────────────────────────────────────────────")
    from adsynth.hybrid_system.invariant_validators import validate_graph_invariants

    check("An empty graph does not pass", any(validate_graph_invariants([], []).values()))

    # In each case, the named invariant must fail after we remove the edges of one type
    removed = {"SYNC_LINK": "I1_sync_identity", "SERVICES_LINK": "I1_sync_identity",
               "SYNCS_TO": "I1_sync_identity", "RUNS_ON": "I1_sync_identity",
               "HAS_PTA_AGENT": "I2_pta_mode", "IS_FEDERATED_WITH": "I3_adfs_mode",
               "SYNCED_TO": "I4_phs_mode"}
    for name, (nodes, edges) in (("run.py", run_graph(small_run_config())),
                                 ("generate_hybrid_v2", graph_v2)):
        results = validate_graph_invariants(nodes, edges)
        check(f"Graph of {name} passes", not any(results.values()), results)
        modes = {(e.get("properties") or {}).get("syncMode") for e in edges
                 if (e.get("relType") or e["label"]) == "SYNC_LINK"}
        needed = {"HAS_PTA_AGENT": {"PTA", "Mixed"}, "IS_FEDERATED_WITH": {"ADFS", "Mixed"},
                  "SYNCED_TO": {"PHS", "Mixed"}}
        for rel_type, invariant in removed.items():
            if not modes & needed.get(rel_type, modes):
                continue    # this random graph has no link with such a mode
            rest = [e for e in edges if (e.get("relType") or e["label"]) != rel_type]
            check(f"Graph of {name} without {rel_type} fails",
                  validate_graph_invariants(nodes, rest)[invariant])

    # An error in one of the two links of a tenant. The other link stays correct
    for mode in ("PHS", "PTA", "ADFS", "Mixed"):
        config = small_run_config()
        config["Domain"]["p_domain_multisync"] = 1      # some tenants get a second domain
        config["SyncMode"] = dict(dict.fromkeys(config["SyncMode"], 0), **{mode: 100})
        nodes, edges = run_graph(config)
        links = [(e["start"], e["end"]) for e in edges if e["relType"] == "SYNC_LINK"]
        tenants = Counter(tenant for _, tenant in links)
        link = next(link for link in links if tenants[link[1]] > 1)
        props = {n["id"]: n["properties"] for n in nodes}
        role = {n["id"]: n["properties"].get("serverRole") for n in nodes}
        of_link = {i for i, p in props.items() if (p.get("domainId"), p.get("tenantId")) == link}

        def without_role(wanted):
            """Take the role away from the servers of the link."""
            changed = copy.deepcopy(nodes)
            for node in changed:
                if node["id"] in of_link and node["properties"].get("serverRole") == wanted:
                    node["properties"]["serverRole"] = "Other"
            return changed, edges

        twin = copy.deepcopy(next(n for n in nodes if n["id"] in of_link and n["labels"][0] == "SyncIdentity"))
        twin["id"] = "twin"
        copies = [dict(e, start="twin") for e in edges if e["start"] in of_link and props[e["start"]].get("linkKey")]
        cases = [("I1_sync_identity", "two SyncIdentity nodes", (nodes + [twin], edges + copies)),
                 ("I1_sync_identity", "no Entra Connect server", without_role("EntraConnect"))]
        if mode in ("PTA", "Mixed"):
            cases += [("I2_pta_mode", "no PTA agent", (nodes, [
                          e for e in edges if not (e["relType"] == "HAS_PTA_AGENT" and e["end"] in of_link)])),
                      ("I2_pta_mode", "no server with the role PTAAgent", without_role("PTAAgent"))]
        if mode in ("ADFS", "Mixed"):
            cases += [("I3_adfs_mode", "no ADFS server", without_role("ADFS"))]
        if mode in ("PHS", "Mixed"):
            cases += [("I4_phs_mode", "no synchronized user", (nodes, [
                e for e in edges if not (e["relType"] == "SYNCED_TO" and props[e["start"]]["domainId"] == link[0]
                                         and props[e["end"]]["tenantId"] == link[1])]))]
        check(f"Graph with {mode} links passes", not any(validate_graph_invariants(nodes, edges).values()))
        for invariant, text, graph in cases:
            failed = {key: len(found) for key, found in validate_graph_invariants(*graph).items() if found}
            check(f"One {mode} link with {text} fails", failed == {invariant: 1}, failed)

    config = small_run_config()
    config["User"]["enabled"] = 0
    results = validate_graph_invariants(*run_graph(config))
    check("A graph without an enabled user passes", not any(results.values()), results)


# ---------------------------------------------------------------------------
# Test 7: run.py
# ---------------------------------------------------------------------------
def test_run_py(folder):
    print("\n── run.py ──────────────────────────────────────────────────────────")
    script = os.path.join(REPO, "run.py")

    def graph_file(path):
        with open(os.path.join(folder, path, "graph.jsonl"), "rb") as fh:
            return fh.read()

    # Many consoles, such as the one of Western Windows, do not have all characters
    code, output = run_program(folder, [script, "--seed", "5", "--run-id", "first"], hash_seed=1, encoding="cp1252")
    check("run.py works in another folder, and on a console with few characters", code == 0, output[-300:])
    first = graph_file("generated_datasets/first")

    # Another process, with another hash of every string. A mark in the graph file of
    # the first run shows whether the re-run writes to it
    bundle = os.path.join("generated_datasets", "first")
    with open(os.path.join(folder, bundle, "graph.jsonl"), "wb") as fh:
        fh.write(b"mark")
    code, output = run_program(folder, [
        script, "--seed-file", os.path.join(bundle, "seed.json"),
        "--config", os.path.join(bundle, "config.json")], hash_seed=2)
    check("A re-run from the seed file writes to a new folder",
          code == 0 and os.path.isdir(os.path.join(folder, bundle + "-rerun")), output[-300:])
    check("The re-run gives an identical graph", graph_file(bundle + "-rerun") == first)
    check("The first run stays unchanged", graph_file(bundle) == b"mark")
    with open(os.path.join(folder, bundle, "seed.json"), encoding="utf-8") as fh:
        check("The seed file has the time of the first run", "_reference_time" in json.load(fh))

    with open(os.path.join(folder, "config.json"), "w", encoding="utf-8") as fh:
        json.dump({"User": {"nUsers": 30, "nUser": 5}, "Output": {"outputDir": "elsewhere"},
                   "NonHumanIdentity": {"nServicePrincipals": 5}}, fh)
    code, output = run_program(folder, [script, "--config", "config.json", "--run-id", "third"])
    check("Output.outputDir has an effect", os.path.isdir(os.path.join(folder, "elsewhere", "third")), output[-300:])
    check("An unknown setting gives a warning", "User.nUser " in output and "User.nUsers " not in output)
    check("The program reports a fixed number of non-human identities", "nServicePrincipals=5\n" in output, output)

    # Every setting, except those of the section Output, with a value that must change the graph
    changed = {
        "Domain": {"nDomains": 4, "nDomainTrusts": 1, "domainNamePrefix": "other",
                   "domainSuffix": "test", "p_domain_multisync": 1},
        "Tenant": {"nTenantsPerDomain": 1, "tenantNamePrefix": "other"},
        "SyncMode": {"PHS": 100, "PTA": 100, "ADFS": 100, "Mixed": 0},
        "User": {"nUsers": 50, "syncPercentage": 20, "enabled": 10},
        "Group": {"nADGroups": 5, "nEntraGroups": 5, "nGroupsPerUserMin": 3, "nGroupsPerUserMax": 1},
        "NonHumanIdentity": {
            "nServicePrincipals": 9, "nManagedIdentities": 9, "nAutomationAccounts": 9,
            "miTypeDistribution": {"SystemAssigned": 0, "UserAssigned": 100},
            "automationKindDistribution": {"service": 0, "scheduled-task": 0, "deployment": 0, "script": 100},
            "ownerTypeDistribution": {"Team": 0, "System": 0, "Unknown": 100},
            "lifecycleDistribution": {"LongLived": 0, "Ephemeral": 100}},
        "Server": {"nPTAAgentServers": 2, "nADFSServers": 2},
    }
    from adsynth.hybrid_system.hybrid_config import DEFAULT_HYBRID_CONFIG
    settings = {(s, k) for s in DEFAULT_HYBRID_CONFIG if s != "Output" for k in DEFAULT_HYBRID_CONFIG[s]}
    tested = {(s, k) for s in changed for k in changed[s]}
    check("This test knows every setting", settings == tested, settings ^ tested)

    base = run_graph(small_run_config())
    without_effect = []
    for section, key in sorted(settings & tested):
        config = small_run_config()
        if section == "SyncMode":
            config[section] = dict.fromkeys(config[section], 0)
        if section == "Group" and key == "nGroupsPerUserMax":
            config[section]["nGroupsPerUserMin"] = 1
        config[section][key] = changed[section][key]
        if section == "SyncMode" and key == "Mixed":
            config[section]["PHS"] = 100
        if run_graph(config) == base:
            without_effect.append(f"{section}.{key}")
    check("Every setting has an effect", not without_effect, without_effect)

    # Settings that are wrong, and unusual ones that are right
    from adsynth.hybrid_system.hybrid_config import load_hybrid_config, validate_config
    phs = {"PHS": 100, "PTA": 0, "ADFS": 0, "Mixed": 0}
    wrong = [{"SyncMode": {"PHS": 90}}, {"Domain": {"nDomains": 0}}, {"Tenant": {"nTenantsPerDomain": 0}},
             {"Output": {"format": "csv"}}, {"Server": {"nPTAAgentServers": 0}}, {"Server": {"nADFSServers": 0}},
             {"Group": {"nGroupsPerUserMin": 5}}, {"Group": {"nGroupsPerUserMin": -1}},
             {"NonHumanIdentity": {"nManagedIdentities": -1}},
             {"NonHumanIdentity": {"miTypeDistribution": {"UserAssigned": 40}}},
             {"NonHumanIdentity": {"miTypeDistribution": {"UserAsigned": 100}}}]
    right = [{}, {"Server": {"nPTAAgentServers": 0, "nADFSServers": 0}, "SyncMode": phs},
             {"Group": {"nADGroups": 2, "nGroupsPerUserMin": 3, "nGroupsPerUserMax": 3}},
             {"NonHumanIdentity": {"miTypeDistribution": {"UserAssigned": 100}}}]
    found = []
    for settings in wrong + right:
        with open(os.path.join(folder, "settings.json"), "w", encoding="utf-8") as fh:
            json.dump(settings, fh)
        config = load_hybrid_config(os.path.join(folder, "settings.json"))
        found.append(len(validate_config(config)))
        if settings in right and not found[-1]:
            run_graph(config)       # must not stop with an error
    check("Every wrong setting gives one error, and no right one does",
          found == [1] * len(wrong) + [0] * len(right), found)

    # One component of the seed changes only its own part of the graph
    def links(component):
        config = small_run_config()
        config["SyncMode"] = dict.fromkeys(config["SyncMode"], 25)
        nodes, edges = run_graph(config, component)
        name = {n["id"]: n["properties"]["name"] for n in nodes}
        return sorted((name[e["start"]], name[e["end"]], e["properties"]["syncMode"])
                      for e in edges if e["relType"] == "SYNC_LINK")
    check("The links and their modes follow from syncSeed only",
          links(None) == links("domainSeed") == links("userSeed") != links("syncSeed"))

    config = small_run_config()
    config["User"]["nUsers"] = 1200
    config["Domain"]["nDomains"] = config["Tenant"]["nTenantsPerDomain"] = 1
    nodes, edges = run_graph(config)
    sids = Counter(n["properties"]["objectid"] for n in nodes if n["properties"].get("objectid"))
    check("With 1,200 users, no two objects have the same SID", max(sids.values()) == 1, sids.most_common(1))

    config = small_run_config()
    config["User"]["enabled"] = 50
    nodes, edges = run_graph(config)
    enabled = {n["id"]: n["properties"]["enabled"] for n in nodes if n["labels"][0] == "User"}
    synced = [enabled[e["start"]] for e in edges if e["relType"] == "SYNCED_TO"]
    check("Only enabled users are synchronized", synced and all(synced) and not all(enabled.values()),
          Counter(synced))

    nodes, edges = base
    users, cloud = Counter(), Counter()
    for node in nodes:
        label, props = node["labels"][0], node["properties"]
        if label == "User" and props["plane"] == "Entra":
            users[props["tenantId"]] += 1
        if label == "ManagedIdentity" or label == "ServicePrincipal" and not props["isCrossTenant"]:
            cloud[props["tenantId"]] += 1
    expected = {tenant: n_cloud(count) for tenant, count in users.items()}
    check("Number of non-human identities follows from the number of users", cloud == expected,
          (dict(cloud), expected))

    dates = [n["properties"]["lastlogon"] for n in nodes if "lastlogon" in n["properties"]]
    check("Dates are relative to the time in the seed", 0 < max(dates) <= REFERENCE_TIME, max(dates))

    label_by_id = {n["id"]: n["labels"][0] for n in nodes}
    into = {e["end"] for e in edges if e["relType"] == "HOSTS_PRINCIPAL" and label_by_id[e["start"]] == "Server"}
    check("An edge leads from the server into every SyncIdentity",
          into == {i for i, label in label_by_id.items() if label == "SyncIdentity"} != set())
    return [("run.py", base)]


# ---------------------------------------------------------------------------
# Test 8: BloodHound export
# ---------------------------------------------------------------------------
# BloodHound deletes uploaded edges of these kinds, because it computes them itself
COMPUTED_KINDS = {
    "AdminTo", "CanRDP", "ExecuteDCOM", "CanPSRemote", "Owns", "WriteOwner", "DCSync",
    "SyncedToEntraUser", "SyncedToADUser", "AZAddMembers", "AZAddSecret", "AZResetPassword",
}


def opengraph_errors(payload):
    """Problems of a payload with the OpenGraph format of BloodHound."""
    if set(payload) != {"metadata", "graph"} or set(payload["graph"]) != {"nodes", "edges"}:
        return ["wrong keys at the top"]
    nodes, edges = payload["graph"]["nodes"], payload["graph"]["edges"]
    ids = {n["id"] for n in nodes}
    errors = []
    if len(ids) != len(nodes) or any(":" in i or i != i.upper() for i in ids):
        errors.append("identifiers are not unique, or they have a colon or a small letter")
    if any(not 1 <= len(n["kinds"]) <= 2 for n in nodes):
        errors.append("a node has no kind or more than two")
    for item in nodes + edges:
        for name, value in item["properties"].items():
            values = value if isinstance(value, list) else [value]
            if name != name.lower() or name == "objectid":
                errors.append(f"property name {name}")
            if any(not isinstance(v, (str, int, float, bool)) for v in values):
                errors.append(f"value of {name}: {value!r}")
    if any(e["start"]["value"] not in ids or e["end"]["value"] not in ids for e in edges):
        errors.append("an edge without a start or an end")
    kinds = {e["kind"] for e in edges}
    if not all(re.fullmatch(r"\w+", kind) for kind in kinds):
        errors.append("an edge kind with a special character")
    if kinds & COMPUTED_KINDS:
        errors.append(f"BloodHound deletes {kinds & COMPUTED_KINDS}")
    return sorted(set(errors))


def triples(payload):
    return {(e["start"]["value"], e["kind"], e["end"]["value"]) for e in payload["graph"]["edges"]}


def test_exporter_cases():
    """Export small graphs and compare all edges with the ones that we expect."""
    print("\n── BloodHound export: special cases ────────────────────────────────")
    from bloodhound_exporter import convert_graph

    # Format of the interactive commands. OU1 contains C1 and OU2, OU2 contains C2, H has the member G,
    # and G has the member C2
    labels = {"d": "Domain", "ou1": "OU", "ou2": "OU", "c1": "Computer", "c2": "Computer", "g": "Group",
              "h": "Group", "u": "User", "t": "AZTenant", "a": "AZUser", "gpo": "GPO"}
    nodes = [{"type": "node", "id": i, "labels": ["Base", label], "properties": {
                  "name": i, "objectid": f"id:{i}", "nothing": None, "text": "null"}}
             for i, label in labels.items()]
    nodes[-2]["properties"]["tenantid"] = "id:t"
    edges = [{"type": "relationship", "label": label, "properties": {},
              "start": {"id": start}, "end": {"id": end}}
             for start, label, end in (
                 ("d", "Contains", "ou1"), ("ou1", "Contains", "c1"), ("ou1", "Contains", "ou2"),
                 ("ou2", "Contains", "c2"), ("c2", "MemberOf", "g"), ("gpo", "GpLink", "ou1"),
                 ("u", "AdminTo", "ou1"), ("u", "AdminTo", "c1"), ("u", "CanRDP", "g"), ("u", "Owns", "c1"),
                 ("g", "MemberOf", "h"), ("u", "ExecuteDCOM", "h"),
                 ("u", "SQLAdmin", "c1"), ("c1", "HasSession", "u"),
                 ("u", "SyncedTo", "a"), ("a", "SyncedFrom", "u"), ("a", "AZResetPassword", "a"))]
    payload = convert_graph(nodes, edges)
    check("Interactive format: valid OpenGraph", not opengraph_errors(payload), opengraph_errors(payload))
    expected = {
        ("ID-D", "Contains", "ID-OU1"), ("ID-OU1", "Contains", "ID-C1"), ("ID-OU1", "Contains", "ID-OU2"),
        ("ID-OU2", "Contains", "ID-C2"), ("ID-C2", "MemberOf", "ID-G"), ("ID-GPO", "GPLink", "ID-OU1"),
        # AdminTo on OU1 is a right on C1 and C2
        ("ID-U", "MemberOfLocalGroup", "ID-C1-544"), ("ID-C1-544", "LocalToComputer", "ID-C1"),
        ("ID-U", "MemberOfLocalGroup", "ID-C2-544"), ("ID-C2-544", "LocalToComputer", "ID-C2"),
        # CanRDP on G is a right on C2, and BloodHound needs the logon right too
        ("ID-U", "MemberOfLocalGroup", "ID-C2-555"), ("ID-C2-555", "LocalToComputer", "ID-C2"),
        ("ID-C2-555", "RemoteInteractiveLogonRight", "ID-C2"),
        # ExecuteDCOM on H is a right on C2, because G is a member of H
        ("ID-G", "MemberOf", "ID-H"), ("ID-U", "MemberOfLocalGroup", "ID-C2-562"),
        ("ID-C2-562", "LocalToComputer", "ID-C2"),
        ("ID-U", "OwnsRaw", "ID-C1"), ("ID-U", "ADSynth_SQLAdmin", "ID-C1"), ("ID-C1", "HasSession", "ID-U"),
        ("ID-A", "ADSynth_AZResetPassword", "ID-A"), ("ID-T", "AZContains", "ID-A"),
    }
    check("Interactive format: all edges as expected", triples(payload) == expected, triples(payload) ^ expected)
    check("Interactive format: no edge occurs twice", len(payload["graph"]["edges"]) == len(expected))
    cloud_user = next(n for n in payload["graph"]["nodes"] if n["id"] == "ID-A")
    check("Synced user refers to the on-premises user",
          cloud_user["kinds"] == ["AZUser", "AZBase"] and cloud_user["properties"].get("onpremid") == "ID-U"
          and cloud_user["properties"].get("onpremsyncenabled") is True, cloud_user)
    check("Null values are left out", not {"nothing", "text"} & set(cloud_user["properties"]))
    twins = [dict(nodes[0], id=i) for i in ("1", "2")]
    check("Two objects with one identifier stay two nodes",
          len({n["id"] for n in convert_graph(twins, [])["graph"]["nodes"]}) == 2)

    # Format of run.py
    labels = {"d1": "ADDomain", "d2": "ADDomain", "d3": "ADDomain", "u": "User", "s": "Server", "i": "SyncIdentity"}
    nodes = [{"type": "node", "id": i, "labels": [label, "Base"], "properties": {"name": i, "plane": "AD"}}
             for i, label in labels.items()]
    edges = [{"type": "relationship", "relType": rel_type, "start": start, "end": end, "properties": props}
             for start, rel_type, end, props in (
                 ("d1", "DOMAIN_TRUSTS", "d2", {"trustType": "ParentChild", "direction": "Bidirectional"}),
                 ("d2", "DOMAIN_TRUSTS", "d1", {"trustType": "ParentChild", "direction": "Outbound"}),
                 ("d1", "DOMAIN_TRUSTS", "d3", {"trustType": "External", "direction": "Outbound"}),
                 ("u", "HAS_SESSION", "s", {}), ("s", "HOSTS_PRINCIPAL", "i", {}))]
    payload = convert_graph(nodes, edges)
    check("Format of run.py: valid OpenGraph", not opengraph_errors(payload), opengraph_errors(payload))
    expected = {("D1", "SameForestTrust", "D2"), ("D2", "SameForestTrust", "D1"), ("D1", "CrossForestTrust", "D3"),
                ("S", "HasSession", "U"), ("S", "ADSynth_HOSTS_PRINCIPAL", "I")}
    check("Format of run.py: all edges as expected", triples(payload) == expected, triples(payload) ^ expected)
    check("Format of run.py: no edge occurs twice", len(payload["graph"]["edges"]) == len(expected))


def test_exporter(folder, graphs):
    print("\n── BloodHound export: all graph types ──────────────────────────────")
    from bloodhound_exporter import convert_graph
    script = os.path.join(REPO, "bloodhound_exporter.py")

    for name, (nodes, edges) in graphs:
        with contextlib.redirect_stdout(io.StringIO()):
            payload = convert_graph(nodes, edges)
        errors = opengraph_errors(payload)
        check(f"Graph of {name}: valid OpenGraph", not errors, errors)

        path = os.path.join(folder, "graph.jsonl")
        with open(path, "w", encoding="utf-8") as fh:
            for record_type, records in (("node", nodes), ("relationship", edges)):
                fh.writelines(json.dumps(dict(record, type=record_type)) + "\n" for record in records)
        code, output = run_program(folder, [script, "--jsonl", path, "--output-dir", "out", "--run-id", name])
        zip_path = os.path.join(folder, "out", f"{name}_bloodhound.zip")
        if check(f"Graph of {name}: the script writes a zip file", code == 0 and os.path.isfile(zip_path), output[-300:]):
            with zipfile.ZipFile(zip_path) as zf:
                contents = [json.loads(zf.read(member)) for member in zf.namelist()]
            check(f"Graph of {name}: the zip file has the same payload", contents == [payload])

    with open(os.path.join(folder, "old.json"), "w", encoding="utf-8") as fh:
        fh.write('{"type": "node", "id": "1", "labels": ["AZUser"], "name": "old format"}\n')
    code, output = run_program(folder, [script, "--jsonl", "old.json"])
    check("A file in the old format gives a clear message",
          code != 0 and "Traceback" not in output and "line 1" in output, output[-300:])


# ---------------------------------------------------------------------------
# Test 9: Import into Neo4j
# ---------------------------------------------------------------------------
class DatabaseStandIn:
    """Takes the place of Neo4j: it evaluates the fields that the two import queries read."""

    def __init__(self, records):
        self.records, self.nodes, self.edges = records, {}, []

    def session(self):
        return self

    def close(self):
        pass

    def run(self, query):
        def field(record, path):
            for key in path.split(".")[1:]:
                record = record[key]
            return record

        if "apoc.create.node" in query:
            self.nodes = {r["id"]: r["labels"] for r in self.records if r["type"] == "node"}
            return types.SimpleNamespace(single=lambda: {"nodeCount": len(self.nodes)})
        if "apoc.create.relationship" in query:
            start, end = re.search(r"\(start \{id: ([\w.]+)\}\), \(end \{id: ([\w.]+)\}\)", query).groups()
            label = re.search(r"relationship\(start, ([\w.]+),", query).group(1)
            self.edges = [(field(r, start), field(r, label), field(r, end))
                          for r in self.records if r["type"] == "relationship"]
            return types.SimpleNamespace(single=lambda: {"relCount": len(self.edges)})
        return []


def test_importdb(folder):
    print("\n── Import into Neo4j ───────────────────────────────────────────────")
    import adsynth.ADSynth as program

    node = {"type": "node", "id": "a", "labels": ["User"], "properties": {"name": "A"}}
    group = {"type": "node", "id": "b", "labels": ["Group"], "properties": {"name": "B"}}
    layouts = {
        "interactive.json": {"type": "relationship", "id": "r_0", "label": "MemberOf", "properties": {},
                             "start": {"id": "a", "labels": ["User"]}, "end": {"id": "b", "labels": ["Group"]}},
        "graph.jsonl": {"type": "relationship", "start": "a", "end": "b", "relType": "MEMBER_OF", "properties": {}},
    }
    saved = program.MainMenu.test_db_conn, program.MainMenu.do_cleardb, shutil.copy2, os.remove, builtins.input
    program.MainMenu.test_db_conn = program.MainMenu.do_cleardb = lambda self, *arguments: None
    shutil.copy2 = os.remove = lambda *arguments: None      # nothing goes to the import folder of Neo4j
    try:
        for name, edge in layouts.items():
            path = os.path.join(folder, name)
            with open(path, "w", encoding="utf-8") as fh:
                fh.writelines(json.dumps(r) + "\n" for r in (node, group, edge))
            menu, builtins.input = program.MainMenu(), lambda prompt="", path=path: path
            menu.driver, menu.connected = DatabaseStandIn([node, group, edge]), True
            with contextlib.redirect_stdout(io.StringIO()):
                menu.do_importdb("")
            check(f"importdb reads the nodes and edges of {name}", len(menu.driver.nodes) == 2
                  and menu.driver.edges == [("a", edge.get("label") or edge["relType"], "b")], menu.driver.edges)
    finally:
        program.MainMenu.test_db_conn, program.MainMenu.do_cleardb, shutil.copy2, os.remove, builtins.input = saved


# ---------------------------------------------------------------------------
# Test 10: smartparams
# ---------------------------------------------------------------------------
def test_smartparams():
    print("\n── smartparams ─────────────────────────────────────────────────────")
    # Two stand-ins, because this test makes no connection
    openai, dotenv = types.ModuleType("openai"), types.ModuleType("dotenv")
    openai.AzureOpenAI = lambda **settings: None
    env_files = []
    dotenv.load_dotenv = env_files.append
    saved_modules = {name: sys.modules.get(name) for name in ("openai", "dotenv")}
    saved_env = dict(os.environ)
    sys.modules.update(openai=openai, dotenv=dotenv)
    os.environ.update(AZURE_OPENAI_API_KEY="SECRET-0123456789", AZURE_OPENAI_ENDPOINT="https://example.invalid")
    output = io.StringIO()
    try:
        from adsynth.azure_ai.smart_params import SmartParameterGenerator
        with contextlib.redirect_stdout(output):
            SmartParameterGenerator()
    finally:
        os.environ.clear()
        os.environ.update(saved_env)
        for name, module in saved_modules.items():
            if module is None:
                del sys.modules[name]
            else:
                sys.modules[name] = module
    check("No part of the key is on the screen", "SECRET" not in output.getvalue(), output.getvalue())
    check("The program looks for .env in the main folder first", env_files[:1] == [os.path.join(REPO, ".env")], env_files)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def attempt(function, *arguments):
    """Run a test function. An error inside it is a failed test, and the other tests still run."""
    try:
        return function(*arguments) or []
    except Exception as error:
        check(f"{function.__name__} runs to its end", False, f"{type(error).__name__}: {error}")
        return []


def main():
    allow_all_characters()
    print("\n" + "="*60)
    print("  Regression tests")
    print("="*60)

    with tempfile.TemporaryDirectory() as top:
        def folder(name):
            path = os.path.join(top, name)
            os.makedirs(path)
            return path

        graphs = []
        for function in (test_on_premises, test_permission_shares, test_cloud, test_hybrid_v2, test_run_py):
            graphs += attempt(function, folder(function.__name__))
        graph_v2 = dict(graphs).get("generate_hybrid_v2", ([], []))
        attempt(test_reset)
        attempt(test_nesting_random_numbers)
        attempt(test_rights_of_windows, folder("rights_of_windows"))
        attempt(test_corrected_rights_random_numbers)
        attempt(test_on_premises_settings, folder("on_premises_settings"))
        attempt(test_settings, folder("settings"))
        attempt(test_source_files)
        attempt(test_invariants, graph_v2)
        attempt(test_exporter_cases)
        attempt(test_exporter, folder("exporter"), graphs)
        attempt(test_importdb, folder("importdb"))
        attempt(test_smartparams)

    passed = sum(1 for _, ok in _results if ok)
    total  = len(_results)
    failed = total - passed
    print(f"\n{'='*60}")
    print(f"  Results: {passed}/{total} tests passed", end="")
    print(f"  ({failed} FAILED)" if failed else "  ✓ ALL PASS")
    print(f"{'='*60}\n")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
