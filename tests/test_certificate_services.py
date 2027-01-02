"""
test_certificate_services.py — Tests of Active Directory Certificate Services (AD CS)
Run with:  python tests/test_certificate_services.py

The function accounts_by_rules() is a second calculation of the escalations. It shares no code with
adsynth/synthesizer/certificate_escalations.py: it reads only the file for BloodHound, which has no computed
relationships, and decides for every single account whether the account has all the necessary rights.

Tests:
  1. Switched off or on: all other objects and relationships stay the same
  2. Misconfigurations: one class at a time, with the exact list of accounts that can use it, and a
     harmless variant of each class
  3. Comparison with the second calculation: ten parameter files, other settings, directed graphs
  4. First common groups: small examples that we solved by hand after the rules of BloodHound
  5. Structure and export: every escalation that is not for administrators has a misconfiguration, the
     export has all data that BloodHound reads, and none of the relationships that it computes
  6. generate_hybrid_v2, and wrong settings
  7. Classes that are off by default (ESC6, ESC9, ESC10, ESC14, ESC16), with exact lists and harmless variants
The parts run at the same time, each in its own process.
"""
import contextlib
import copy
import glob
import io
import json
import os
import random
import sys
import tempfile
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "tests"))

from adsynth.helpers.console import allow_all_characters
from test_regressions import _results, attempt, check, format_errors, opengraph_errors, run_command, type_of

ESCALATIONS = ("GoldenCert", "ADCSESC1", "ADCSESC3", "ADCSESC4", "ADCSESC13", "ADCSESC6a", "ADCSESC6b", "ADCSESC9a",
               "ADCSESC9b", "ADCSESC10a", "ADCSESC10b", "ADCSESC16")
COMPUTED = ESCALATIONS + ("TrustedForNTAuth", "IssuedSignedBy", "EnterpriseCAFor", "EnrollOnBehalfOf", "ExtendedByPolicy")
NEW_TYPES = ("RootCA", "AIACA", "EnterpriseCA", "NTAuthStore", "CertTemplate", "IssuancePolicy")
CLASSES = ("ESC1", "ESC3", "ESC4", "ESC13")       # those with a template of their own
RARE_CLASSES = ("ESC6", "ESC9", "ESC10", "ESC14", "ESC16")      # off by default
DC_SETTINGS = ("strongcertificatebindingenforcementraw", "strongcertificatebindingenforcement",
               "certificatemappingmethodsraw", "certificatemappingmethods")
CA_SETTINGS = ("isuserspecifiessanenabled", "disabledextensions")
CHANGING = ("lastlogontimestamp", "pwdlastset", "lastlogon", "runId")      # differ between two runs
CONTROL = ("GenericAll", "GenericWrite", "OwnsRaw", "WriteOwnerRaw", "WriteDacl")
TLS_LOGIN = {"1.3.6.1.5.5.7.3.2", "2.5.29.37.0"}
LOGIN = {"1.3.6.1.5.5.7.3.2", "1.3.6.1.5.2.3.4", "1.3.6.1.4.1.311.20.2.2", "2.5.29.37.0"}
AGENT, ANY = "1.3.6.1.4.1.311.20.2.1", "2.5.29.37.0"


def settings(seed=1, classes=CLASSES, misconfigured=100, number=1, **other):
    section = {"enabled": 1, "misconfigured": misconfigured, "nMisconfigurations": number,
               "classProbability": {name: 1 for name in classes}}
    section.update(other.pop("ADCS", {}))
    return dict(other, seed=seed, ADCS=section)


def export(graph):
    from bloodhound_exporter import convert_graph
    with contextlib.redirect_stdout(io.StringIO()):
        return convert_graph(*graph)


# ---------------------------------------------------------------------------
# The two results that we compare: accounts for each (escalation, target)
# ---------------------------------------------------------------------------
class Payload:
    """Nodes and edges of a file for BloodHound."""

    def __init__(self, payload):
        self.nodes = {n["id"]: n for n in payload["graph"]["nodes"]}
        self.by_type = defaultdict(list)
        for i, node in self.nodes.items():
            self.by_type[node["kinds"][0]].append(i)
        self.out, self.into = defaultdict(set), defaultdict(set)
        for edge in payload["graph"]["edges"]:
            start, end = edge["start"]["value"], edge["end"]["value"]
            self.out[edge["kind"], start].add(end)
            self.into[edge["kind"], end].add(start)
        self.accounts = self.by_type["User"] + self.by_type["Computer"]
        everyone = {i for i in self.by_type["Group"] if i.endswith(("S-1-5-11", "S-1-1-0"))}
        self.identity = {account: self.closure({account} | everyone) for account in self.accounts}

    def closure(self, start):
        """An account together with all its groups."""
        seen, stack = set(start), list(start)
        while stack:
            for group in self.out["MemberOf", stack.pop()] - seen:
                seen.add(group)
                stack.append(group)
        return seen

    def get(self, i, key):
        return self.nodes[i]["properties"][key]

    def holders(self, target, *rights):
        principals = set().union(*(self.into[right, target] for right in rights))
        return {account for account in self.accounts if self.identity[account] & principals}


def accounts_by_rules(payload):
    graph = Payload(payload)
    found = defaultdict(set)

    def chain_has_root(ca, domain):
        """Follow the chain of certificates in the properties up to a root CA of the domain."""
        prints = graph.get(ca, "certchain")
        roots = {graph.get(r, "certthumbprint") for r in graph.by_type["RootCA"] if domain in graph.out["RootCAFor", r]}
        return bool(set(prints) & roots)

    domains = {}
    for ca in graph.by_type["EnterpriseCA"]:
        hosts = {h for h in graph.into["HostsCAService", ca] if graph.get(h, "enabled") is True}
        domains[ca] = {d for d in graph.by_type["Domain"] if hosts and chain_has_root(ca, d) and any(
            graph.get(ca, "certthumbprint") in graph.get(s, "certthumbprints") for s in graph.into["NTAuthStoreFor", d])}
        for domain in domains[ca]:
            found["GoldenCert", domain] |= hosts

    def controllers(domain):
        return [graph.nodes[c]["properties"] for c in graph.into["DCFor", domain]]

    no_sid_needed = {d for d in graph.by_type["Domain"]
                     if any(c["strongcertificatebindingenforcementraw"] < 2 for c in controllers(d))}
    upn_only = {d for d in graph.by_type["Domain"]
                if any(c["certificatemappingmethodsraw"] in (4, 5, 6, 7, 12, 13, 14, 15, 20, 21, 22, 23, 28, 29, 30, 31)
                       for c in controllers(d))}
    users, computers = set(graph.by_type["User"]), set(graph.by_type["Computer"])
    controlled = {account: graph.holders(account, *CONTROL) for account in graph.accounts
                  if any(graph.into[right, account] for right in CONTROL)}

    enroll = {t: graph.holders(t, "Enroll", "GenericAll", "AllExtendedRights") for t in graph.by_type["CertTemplate"]}
    request = {ca: graph.holders(ca, "Enroll") for ca in domains}
    for t in graph.by_type["CertTemplate"]:
        node = graph.nodes[t]["properties"]
        ekus, old = set(node["effectiveekus"]), node["schemaversion"] == 1
        login = not ekus or bool(ekus & LOGIN)
        check_needed = node["requiresmanagerapproval"] or not (old or node["authorizedsignatures"] == 0)
        control = graph.holders(t, "GenericAll", "WriteDacl", "WriteOwnerRaw", "OwnsRaw")
        control |= graph.holders(t, "GenericWrite") & graph.holders(t, "Enroll", "AllExtendedRights")

        for ca in graph.out["PublishedTo", t]:
            for domain in domains[ca]:
                found["ADCSESC4", domain] |= control & request[ca]
                if login and not check_needed and node["enrolleesuppliessubject"]:
                    found["ADCSESC1", domain] |= enroll[t] & request[ca]
                if check_needed:
                    continue

                # Classes that depend on settings of the CA or of the domain controllers
                can_enroll, tls_login = enroll[t] & request[ca], not ekus or bool(ekus & TLS_LOGIN)
                if node["subjectaltrequiredns"]:
                    can_enroll = can_enroll - users
                if graph.get(ca, "isuserspecifiessanenabled"):
                    if login and node["nosecurityextension"]:
                        found["ADCSESC6a", domain] |= can_enroll
                    if tls_login and domain in upn_only:
                        found["ADCSESC6b", domain] |= can_enroll
                    if login and "1.3.6.1.4.1.311.25.2" in graph.get(ca, "disabledextensions"):
                        found["ADCSESC16", domain] |= can_enroll
                if not node["enrolleesuppliessubject"]:
                    for label, possible in (("ADCSESC9", login and node["nosecurityextension"] and domain in no_sid_needed),
                                            ("ADCSESC10", tls_login and domain in upn_only)):
                        for victim in can_enroll & controlled.keys() if possible else ():
                            if node["subjectaltrequireupn"]:
                                found[label + "a", domain] |= controlled[victim]
                            if node["subjectaltrequiredns"] and victim in computers:
                                found[label + "b", domain] |= controlled[victim]
            if login and not check_needed:
                for policy in graph.by_type["IssuancePolicy"]:
                    if domains[ca] and graph.get(policy, "certtemplateoid") in node["certificatepolicy"]:
                        for group in graph.out["OIDGroupLink", policy]:
                            found["ADCSESC13", group] |= enroll[t] & request[ca]
            if not login or node["requiresmanagerapproval"]:
                continue
            for a in graph.by_type["CertTemplate"]:     # a is the template of the enrollment agent
                agent = graph.nodes[a]["properties"]
                purposes = set(agent["effectiveekus"])
                if agent["requiresmanagerapproval"] or (agent["schemaversion"] > 1 and agent["authorizedsignatures"]):
                    continue
                if old and purposes and not purposes & {AGENT, ANY}:
                    continue
                if not old and (a == t or AGENT not in purposes or ANY in purposes
                                or node["authorizedsignatures"] != 1 or AGENT not in node["applicationpolicies"]):
                    continue
                for first in graph.out["PublishedTo", a]:
                    for domain in domains[ca] & domains[first]:
                        found["ADCSESC3", domain] |= enroll[a] & enroll[t] & request[ca] & request[first]
    return {key: accounts for key, accounts in found.items() if accounts}


def object_ids(graph, payload):
    """Identifier in the graph -> identifier in the export, which has the same order of the nodes."""
    return {n["id"]: e["id"] for n, e in zip(graph[0], payload["graph"]["nodes"])}


def accounts_by_edges(graph, exported):
    """Accounts that can use the escalation relationships of a graph, directly or as members of a group."""
    ids, payload = object_ids(graph, exported), Payload(exported)
    found = defaultdict(set)
    for edge in graph[1]:
        if edge["label"] in ESCALATIONS:
            start = ids[edge["start"]["id"]]
            found[edge["label"], ids[edge["end"]["id"]]] |= {a for a in payload.accounts if start in payload.identity[a]}
    return dict(found)


def compare(name, graph):
    exported = export(graph)
    rules, edges = accounts_by_rules(exported), accounts_by_edges(graph, exported)
    check(f"{name}: both calculations give the same accounts for every escalation", rules == edges,
          {key: (len(rules.get(key, ())), len(edges.get(key, ()))) for key in set(rules) | set(edges)
           if rules.get(key) != edges.get(key)})
    return rules


def short(node):
    return node["properties"]["name"].split("@")[0]


def names_of(graph, label):
    """Names at the start of all relationships of one type."""
    name = {n["id"]: short(n) for n in graph[0]}
    return {name[e["start"]["id"]] for e in graph[1] if e["label"] == label}


def records(graph, settings=True):
    """Nodes and relationships without the values that differ between two runs of the program."""
    tenants = {n["properties"]["objectid"]: n["properties"]["name"] for n in graph[0] if type_of(n["labels"]) == "AZTenant"}
    guid = ("OU", "GPO", "Container", "AZTenant", "AZUser", "AZServicePrincipal", "ManagedIdentity", "SyncIdentity")
    nodes = []
    for node in graph[0]:
        properties = {k: tenants.get(v, v) if isinstance(v, str) else v for k, v in node["properties"].items()
                      if k not in CHANGING and "timestamp" not in k.lower() and (settings or k not in DC_SETTINGS)}
        if type_of(node["labels"]) in guid and type_of(node["labels"]) != "Container":
            properties = {"name": properties.get("name") if type_of(node["labels"]) != "SyncIdentity" else ""}
        elif type_of(node["labels"]) == "Container" and "Policy" in properties["name"]:
            properties = {"name": properties["name"]}
        nodes.append(json.dumps((node["id"], node["labels"], properties), sort_keys=True))
    return nodes, [(e["id"], e["start"]["id"], e["label"], e["end"]["id"]) for e in graph[1]]


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
def test_other_parts_unchanged(folder):
    print("\n── Other parts of the graph ────────────────────────────────────────")
    for name, command, other in (("generate", "generate", {}),
                                 ("generate, directed graph", "generate", {"convert_to_directed_graphs": 1}),
                                 ("generate_hybrid_v2", "generate_hybrid_v2", {})):
        off = run_command(folder, command, dict(other, seed=1))
        safe = run_command(folder, command, settings(misconfigured=0, **copy.deepcopy(other)))
        wrong = run_command(folder, command, settings(number=4, **copy.deepcopy(other)))
        check(f"{name}: no object of AD CS by default",
              not any(type_of(n["labels"]) in NEW_TYPES for n in off[0]))
        for text, graph in (("AD CS", safe), ("AD CS with misconfigurations", wrong)):
            (old_nodes, old_edges), (nodes, edges) = records(off), records(graph, settings=False)
            check(f"{name}: {text} leaves all other objects and relationships unchanged",
                  nodes[:len(old_nodes)] == old_nodes and edges[:len(old_edges)] == old_edges and len(nodes) > len(old_nodes),
                  next(((a, b) for a, b in zip(old_nodes, nodes) if a != b), None))

        controllers = [n for n in safe[0] if set(DC_SETTINGS) & set(n["properties"])]
        check(f"{name}: only the three domain controllers get new properties",
              sorted(short(n).split(".")[0] for n in controllers) == ["LABDC0", "LABDC1", "MAINDC"]
              and all(set(DC_SETTINGS) <= set(n["properties"]) for n in controllers), [short(n) for n in controllers])

        def content(graph):
            name_of = {n["id"]: (type_of(n["labels"]), short(n)) for n in graph[0]}
            return ({(name_of[n["id"]], n["properties"].get("objectid") if type_of(n["labels"]) in NEW_TYPES else "")
                     for n in graph[0] if type_of(n["labels"]) != "SyncIdentity"}
                    | {(name_of[e["start"]["id"]], e["label"], name_of[e["end"]["id"]]) for e in graph[1]
                       if "SyncIdentity" not in (name_of[e["start"]["id"]][0], name_of[e["end"]["id"]][0])})
        check(f"{name}: the misconfigurations only add objects and relationships",
              content(safe) < content(wrong), sorted(content(safe) - content(wrong), key=str)[:3])


def recompute(graph, change=lambda node: None, keep=lambda label, end: True):
    """Change some nodes, keep only some relationships, and compute the relationships of AD CS again."""
    from adsynth import DATABASE
    from adsynth.synthesizer.certificate_escalations import add_computed_edges
    DATABASE.reset_DB()
    for node in copy.deepcopy(graph[0]):
        change(node)
        DATABASE.NODE_GROUPS[type_of(node["labels"])].append(len(DATABASE.NODES))
        DATABASE.NODES.append(node)
    name = {n["id"]: short(n) for n in graph[0]}
    DATABASE.EDGES.extend(e for e in copy.deepcopy(graph[1])
                          if e["label"] not in COMPUTED and keep(e["label"], name[e["end"]["id"]]))
    try:
        add_computed_edges()
        return copy.deepcopy(DATABASE.NODES), copy.deepcopy(DATABASE.EDGES)
    finally:
        DATABASE.reset_DB()


def test_planted_misconfigurations(folder):
    print("\n── Planted misconfigurations ───────────────────────────────────────")
    administrators = {"DOMAIN ADMINS", "ENTERPRISE ADMINS"}
    safe = run_command(folder, "generate", settings(misconfigured=0))
    for escalation in ("ADCSESC1", "ADCSESC3", "ADCSESC4", "ADCSESC13"):
        expected = set() if escalation == "ADCSESC13" else administrators
        check(f"Without a misconfiguration, {escalation} is for administrators only",
              names_of(safe, escalation) == expected, names_of(safe, escalation))
    check("GoldenCert goes from the server of the CA to the domain", names_of(safe, "GoldenCert") == {"CA-00000"})

    # A change that removes the escalation again
    template_names = {"ESC1": "Partner Access", "ESC3": "Help Desk Enrollment Agent",
                      "ESC4": "Department Login", "ESC13": "Privileged Smart Card"}
    harmless = {
        "ESC1": [("manager approval", "requiresmanagerapproval", True), ("a signature", "authorizedsignatures", 1),
                 ("a subject from AD", "enrolleesuppliessubject", False), ("no login", "authenticationenabled", False)],
        "ESC3": [("manager approval", "requiresmanagerapproval", True),
                 ("another purpose", "effectiveekus", ["1.3.6.1.5.5.7.3.3"])],
        "ESC4": [],
        "ESC13": [("manager approval", "requiresmanagerapproval", True), ("another policy", "certificatepolicy", ["1.2.3"])],
    }
    for escalation in CLASSES:
        label, groups = "ADCS" + escalation, set()
        for seed in range(1, 9):
            graph = run_command(folder, "generate", settings(seed, [escalation]))
            by_id = {n["id"]: n for n in graph[0]}
            rights = [(by_id[e["start"]["id"]], e["label"]) for e in graph[1]
                      if e["label"] in ("Enroll", "GenericAll", "WriteDacl", "GenericWrite")
                      and short(by_id[e["end"]["id"]]) == template_names[escalation]]
            group = {short(n) for n, _ in rights} - administrators
            if len(group) != 1:
                check(f"{escalation}, seed {seed}: one group without privileges has rights on the template", False, group)
                continue
            groups |= group

            # Known answer: all members of the group and of the two administrator groups
            exported = export(graph)
            payload, ids = Payload(exported), object_ids(graph, exported)
            wanted = {ids[n["id"]] for n, _ in rights}
            if escalation == "ESC13":       # the administrators can enroll too
                target = next(ids[n["id"]] for n in graph[0] if short(n) == "T0 Smart Card Access")
            else:
                target = payload.by_type["Domain"][0]
            accounts = {a for a in payload.accounts if payload.identity[a] & wanted}
            if escalation == "ESC3":        # an agent also needs the right to enroll for the template User or Computer
                allowed = {ids[n["id"]] for n in graph[0]
                           if short(n) in administrators | {"DOMAIN USERS", "DOMAIN COMPUTERS"}}
                accounts = {a for a in accounts if payload.identity[a] & allowed}
            found = accounts_by_edges(graph, exported).get((label, target), set())
            if found != accounts or len(accounts) < 3:
                check(f"{escalation}, seed {seed}: the members of the group can use it", False, (len(found), len(accounts)))
                break

            for text, key, value in harmless[escalation]:
                def change(node):
                    if short(node) == template_names[escalation]:
                        node["properties"][key] = value
                left = names_of(recompute(graph, change), label)
                if not left <= administrators:
                    check(f"{escalation}, seed {seed}: harmless with {text}", False, left)

            # Every escalation needs the right to enroll, except for a full control of the template
            without = [template_names[escalation]]
            if escalation == "ESC3":    # the templates for which an agent can request a certificate for others
                without = ["User", "Computer", "Smart Card User", "Device Enrollment"]
            left = names_of(recompute(graph, keep=lambda kind, end: kind != "Enroll" or end not in without), label)
            control = escalation == "ESC4" and {right for n, right in rights if short(n) in group} & {"GenericAll", "WriteDacl"}
            admin_ids = {ids[n["id"]] for n in graph[0] if short(n) in administrators}
            members = {short(n) for n in graph[0] if payload.identity.get(ids[n["id"]], set()) & admin_ids}
            if bool(left - administrators - members) != bool(control):
                check(f"{escalation}, seed {seed}: only with the right to enroll", False, left)
        else:
            check(f"{escalation}: exactly the members of the group can use it, for eight seeds", True)
            check(f"{escalation}: a harmless variant has no escalation for them", True)
        check(f"{escalation}: the seeds give different groups", len(groups) > 1, groups)

    graph = run_command(folder, "generate", settings(number=4))
    for text, kind, key, value in (("the server is off", "Computer", "enabled", False),
                                   ("the CA is not in NTAuthCertificates", "NTAuthStore", "certthumbprints", [])):
        def change(node):
            if type_of(node["labels"]) == kind:
                node["properties"][key] = value
        labels = Counter(e["label"] for e in recompute(graph, change)[1])
        check(f"No escalation if {text}", not set(ESCALATIONS) & set(labels), {k: labels[k] for k in ESCALATIONS})


def test_rare_classes(folder):
    print("\n── Classes that are off by default ─────────────────────────────────")
    plain = run_command(folder, "generate", settings(misconfigured=100, number=40, classes=CLASSES))
    rare = set(ESCALATIONS[5:]) | {"WriteAltSecurityIdentities"}
    default = run_command(folder, "generate", {"seed": 1, "ADCS": {"enabled": 1, "misconfigured": 100, "nMisconfigurations": 40}})
    check("The other classes never lead to one of them, and the default weights leave them out",
          not rare & {e["label"] for e in plain[1] + default[1]})

    secure = {"strongcertificatebindingenforcementraw": 2, "certificatemappingmethodsraw": 24}
    everybody = {"DOMAIN USERS", "DOMAIN COMPUTERS", "DOMAIN CONTROLLERS", "ENTERPRISE READ-ONLY DOMAIN CONTROLLERS",
                 "DOMAIN ADMINS", "ENTERPRISE ADMINS"}
    # Settings that stop each escalation: (type of the object, or the start of its name; property; value)
    san, sid = ("EnterpriseCA", "isuserspecifiessanenabled", False), ("Legacy", "nosecurityextension", False)
    approval = ("CertTemplate", "requiresmanagerapproval", True)
    binding = ("Computer", "strongcertificatebindingenforcementraw", 2)
    mapping = [("Computer", "certificatemappingmethodsraw", value) for value in (24, 27, -1)]
    harmless = {"ADCSESC6a": [san, sid, approval], "ADCSESC6b": [san, approval] + mapping,
                "ADCSESC9a": [binding, sid, approval], "ADCSESC9b": [binding, sid, approval],
                "ADCSESC10a": [approval] + mapping, "ADCSESC10b": [approval] + mapping,
                "ADCSESC16": [san, approval, ("EnterpriseCA", "disabledextensions", [])]}
    still = {"ADCSESC9a": ("Computer", "strongcertificatebindingenforcementraw", -1),
             "ADCSESC10a": ("Computer", "certificatemappingmethodsraw", 4)}

    def changed(graph, kind, key, value):
        def change(node):
            if (type_of(node["labels"]) == kind or short(node).startswith(kind)) and key in node["properties"]:
                node["properties"][key] = value
        return {e["label"] for e in recompute(graph, change)[1]}

    wrong, seen = [], Counter()
    for escalation in RARE_CLASSES:
        for seed in range(1, 9):
            graph = run_command(folder, "generate", settings(seed, [escalation]))
            safe = run_command(folder, "generate", settings(seed, misconfigured=0))
            by_id, labels = {n["id"]: n for n in graph[0]}, {e["label"] for e in graph[1]}
            exported = export(graph)
            payload, ids = Payload(exported), object_ids(graph, exported)
            domain = payload.by_type["Domain"][0]
            found = accounts_by_edges(graph, exported)

            # Apart from settings, the misconfiguration only adds objects and relationships
            old = {n["properties"]["objectid"]: n["properties"] for n in safe[0] if type_of(n["labels"]) in NEW_TYPES + ("Computer", "User")}
            new = {n["properties"]["objectid"]: n["properties"] for n in graph[0]}
            keys = {k for i in old for k in old[i] if old[i][k] != new[i][k] and k not in CHANGING}
            allowed = {"ESC6": set(DC_SETTINGS) | {CA_SETTINGS[0]}, "ESC9": set(DC_SETTINGS[:2]), "ESC10": set(DC_SETTINGS[2:]),
                       "ESC14": set(), "ESC16": set(CA_SETTINGS)}[escalation]
            count = Counter((e["label"], short(by_id[e["start"]["id"]]), short(by_id[e["end"]["id"]])) for e in graph[1])
            name = {n["id"]: short(n) for n in safe[0]}
            count.subtract(Counter((e["label"], name[e["start"]["id"]], name[e["end"]["id"]]) for e in safe[1]))
            added = [edge for edge, number in count.items() if number > 0 and edge[0] not in COMPUTED]
            if keys - allowed or min(count.values()) < 0:
                wrong.append((escalation, seed, "changes more than it should", keys - allowed))

            def members(*groups):
                wanted = {ids[n["id"]] for n in graph[0] if short(n) in groups}
                return {a for a in payload.accounts if payload.identity[a] & wanted}

            def control_of(kind, *groups):
                victims = members(*groups) & set(payload.by_type[kind])
                sources = {s for v in victims for right in CONTROL for s in payload.into[right, v]}
                return {a for a in payload.accounts if payload.identity[a] & sources}

            # Known answers
            group = next((start for label, start, end in added if label in CONTROL + ("WriteAltSecurityIdentities",)
                          and start not in ("DOMAIN ADMINS", "ENTERPRISE ADMINS")), None)
            expected = {}
            if escalation == "ESC6" and any(end == "Legacy Login" for _, _, end in added):
                group = next(start for label, start, end in added if label == "Enroll" and end == "Legacy Login")
                expected["ADCSESC6a"] = members(group, "DOMAIN ADMINS", "ENTERPRISE ADMINS")
            elif escalation == "ESC6":
                expected["ADCSESC6b"] = members(*everybody)
            elif escalation == "ESC16":
                expected["ADCSESC16"] = members(*everybody)
            elif escalation == "ESC9":
                if any(end == "Legacy VPN User" for _, _, end in added):
                    expected["ADCSESC9a"] = control_of("User", "DOMAIN USERS", "DOMAIN ADMINS", "ENTERPRISE ADMINS")
                else:
                    expected["ADCSESC9b"] = control_of("Computer", "DOMAIN COMPUTERS")
            if escalation in ("ESC6", "ESC10") and "ADCSESC6a" not in expected:
                expected["ADCSESC10a"] = control_of("User", "DOMAIN USERS", "DOMAIN ADMINS", "ENTERPRISE ADMINS")
                if control_of("Computer", "DOMAIN COMPUTERS", "DOMAIN CONTROLLERS"):
                    expected["ADCSESC10b"] = control_of("Computer", "DOMAIN COMPUTERS", "DOMAIN CONTROLLERS")
            result = {label: accounts for (label, _), accounts in found.items() if label in rare}
            if result != expected:
                wrong.append((escalation, seed, "other accounts", {k: (len(result.get(k, ())), len(expected.get(k, ())))
                                                                  for k in set(result) | set(expected)}))
            if escalation in ("ESC9", "ESC10") and not any(members(group) <= accounts for accounts in expected.values()):
                wrong.append((escalation, seed, "the planted group cannot use it", group))
            if escalation == "ESC14":
                targets = {end for label, _, end in added if label == "WriteAltSecurityIdentities"}
                admins = {short(by_id[e["start"]["id"]]) for e in graph[1] if e["label"] == "MemberOf"
                          and short(by_id[e["end"]["id"]]) == "DOMAIN ADMINS" and by_id[e["start"]["id"]]["properties"].get("enabled")}
                if len(added) != 1 or not targets <= admins or labels & rare != {"WriteAltSecurityIdentities"}:
                    wrong.append((escalation, seed, "not exactly one right on a domain administrator", added))
            seen.update(set(expected) or {escalation})

            for label in expected:
                for change in harmless[label]:
                    if label in changed(graph, *change):
                        wrong.append((escalation, seed, label + " in spite of", change))
                if label in still and label not in changed(graph, *still[label]):
                    wrong.append((escalation, seed, label + " is missing with", still[label]))
        check(f"{escalation}: exactly the expected accounts for eight seeds, and a harmless variant stops it",
              not [w for w in wrong if w[0] == escalation], [w for w in wrong if w[0] == escalation][:3])
    check("The seeds give every variant", set(seen) == set(harmless) | {"ESC14"}, seen)

    # Each of the five rights alone is sufficient to control an account
    graph = run_command(folder, "generate", settings(1, ["ESC10"], number=6))
    by_id, rights, bad = {n["id"]: n for n in graph[0]}, ("GenericAll", "GenericWrite", "Owns", "WriteOwner", "WriteDacl"), []
    accounts = {short(n) for n in graph[0] if type_of(n["labels"]) in ("User", "Computer")}
    for right in rights:
        alone = recompute(graph, keep=lambda label, end: label not in rights or label == right or end not in accounts)
        sources = {short(by_id[e["start"]["id"]]) for e in alone[1] if e["label"] == right and short(by_id[e["end"]["id"]]) in accounts}
        if not sources or names_of(alone, "ADCSESC10a") | names_of(alone, "ADCSESC10b") != sources:
            bad.append((right, len(sources)))
    check("Each right that controls an account is sufficient for ESC10", not bad, bad)

    only_users = run_command(folder, "generate", settings(2, ["ESC9", "ESC10"], number=6, Computer={"nComputers": 1}))
    check("ESC9 and ESC10 also work in a small network", {"ADCSESC9a", "ADCSESC10a"} & {e["label"] for e in only_users[1]})
    right = run_command(folder, "generate", settings(classes=["ESC14"]))
    check("The export has the right behind ESC14", [e["kind"] for e in export(right)["graph"]["edges"]].count("WriteAltSecurityIdentities") == 1)
    values = {n["properties"][key] if "raw" in key else 0 for n in default[0] for key in DC_SETTINGS if key in n["properties"]}
    check("Secure settings of the domain controllers by default", values == set(secure.values()) | {0}, values)


def test_second_calculation(folder):
    print("\n── Comparison with a second calculation ────────────────────────────")
    for path in sorted(glob.glob(os.path.join(REPO, "adsynth", "experiment_params", "*.json"))):
        with open(path, encoding="utf-8") as fh:
            parameters = json.load(fh)
        if max(parameters.get("User", {}).get("nUsers", 0), parameters.get("Computer", {}).get("nComputers", 0)) > 20000:
            continue        # the same code, but too slow for a test
        parameters.update(settings(parameters.get("seed", 1), CLASSES + RARE_CLASSES, number=6))
        compare(os.path.basename(path), run_command(folder, "generate", parameters))

    sizes = set()
    for seed in range(1, 21):
        classes = CLASSES + RARE_CLASSES if seed % 2 else CLASSES
        graph = run_command(folder, "generate", settings(seed, classes, number=1 + seed % 5, ADCS={"nCAs": 1 + seed % 3, "nTemplates": 3 * seed}))
        exported = export(graph)
        rules, edges = accounts_by_rules(exported), accounts_by_edges(graph, exported)
        if rules != edges:
            check(f"Seed {seed}: both calculations give the same accounts", False)
            break
        sizes |= {len(accounts) for accounts in rules.values()}
    else:
        check("20 seeds with other numbers of CAs, templates and misconfigurations: the same accounts", len(sizes) > 20, sizes)

    for name, other in (("One tier", {"nTiers": 1}), ("Two tiers", {"nTiers": 2}), ("Five tiers", {"nTiers": 5}),
                        ("Directed graph", {"convert_to_directed_graphs": 1})):
        graph = run_command(folder, "generate", settings(classes=CLASSES + RARE_CLASSES, number=8, **other))
        compare(name, graph)
        check(f"{name}: the graph has a correct format", not format_errors(graph), format_errors(graph))

    by_id = {n["id"]: n for n in graph[0]}      # the directed graph
    ous = defaultdict(set)
    for edge in graph[1]:
        if edge["label"] not in ("Contains", "GpLink"):
            ous[short(by_id[edge["end"]["id"]])].add((edge["start"]["id"], edge["label"]))
    on_ou = {r for r in ous["T0 Admin Devices"] if r[1] not in ("AddMember", "AddSelf")}
    check("Directed graph: a right on the OU is also a right on the server of the CA",
          on_ou and on_ou <= ous["CA-00000"], on_ou - ous["CA-00000"])


def test_first_common_groups(folder):
    print("\n── First common groups ─────────────────────────────────────────────")
    from adsynth import DATABASE
    from adsynth.synthesizer.certificate_escalations import CertificateGraph

    def build(memberships, names, everyone):
        DATABASE.reset_DB()
        names = sorted({n for pair in memberships for n in pair} | names | set(everyone))
        for name in names:
            kind = "User" if name.startswith("u") else "Group"
            sid = "TESTLAB-S-1-5-11" if name in everyone else name
            DATABASE.node_operation(kind, ["labels", "objectid", "name"], [kind, sid, name], sid)
        for member, group in memberships:
            DATABASE.edge_operation(names.index(member), names.index(group), "MemberOf")
        return CertificateGraph(), names

    def solve(memberships, sets, everyone=()):
        graph, names = build(memberships, set().union(*sets), everyone)
        result = graph.principals_with_all(*({names.index(n) for n in s} for s in sets))
        DATABASE.reset_DB()
        return {names[i] for i in result}

    def victims(memberships, template, authority, everyone):
        graph, names = build(memberships, template | authority, everyone)
        graph.enrollers = lambda index: {names.index(n) for n in template}
        graph.with_right = lambda index, *rights: {names.index(n) for n in authority}
        result = {names[i] for i in graph.accounts_that_enroll(0, 0)}
        DATABASE.reset_DB()
        return result

    nested = [("u1", "A"), ("u2", "A"), ("A", "B"), ("u3", "B"), ("u4", "C"), ("u1", "C")]
    for text, memberships, sets, everyone, expected in (
            ("the same group in both sets", nested, [{"A"}, {"A"}], (), {"A"}),
            ("a group inside the group of the other set", nested, [{"B"}, {"A"}], (), {"A"}),
            ("the same, in the other order", nested, [{"A"}, {"B"}], (), {"A"}),
            ("groups with one common user", nested, [{"A"}, {"C"}], (), {"u1"}),
            ("groups without a common member", nested, [{"A"}, {"u3"}], (), set()),
            ("three sets", nested, [{"B"}, {"A", "u3"}, {"C", "u3"}], (), {"u1", "u3"}),
            ("a set with all accounts excludes nobody", nested, [{"ALL"}, {"B", "u4"}], ("ALL",), {"B", "u4"}),
            ("a group that contains all accounts", nested + [("ALL", "D")], [{"D"}, {"C"}], ("ALL",), {"C"}),
            ("only sets with all accounts", nested, [{"ALL", "A"}, {"ALL"}], ("ALL",), {"ALL", "A"}),
            ("a cycle of groups", nested + [("B", "A")], [{"A"}, {"B"}], (), {"A"}),
            ("an empty set", nested, [{"A"}, set()], (), set())):
        result = solve(memberships, sets, everyone)
        check(f"First common groups: {text}", result == expected, result)

    for text, template, authority, expected in (
            ("the same accounts in both groups", {"A"}, {"B"}, {"u1", "u2"}),
            ("all accounts may send requests to the CA", {"B"}, {"ALL"}, {"u1", "u2", "u3"}),
            ("all accounts may use the template", {"ALL"}, {"C"}, {"u1", "u4"}),
            ("a group that contains all accounts", {"D"}, {"C"}, {"u1", "u4"})):
        result = victims(nested + [("ALL", "D")], template, authority, {"ALL"})
        check(f"Accounts that can enroll: {text}", result == expected, result)


def test_structure(folder):
    print("\n── Structure and export ────────────────────────────────────────────")
    graph = run_command(folder, "generate", settings(number=16, ADCS={"nCAs": 2, "nTemplates": 30}))
    nodes, edges = graph
    kinds = Counter(type_of(n["labels"]) for n in nodes)
    check("Numbers of CAs and templates follow the settings",
          (kinds["RootCA"], kinds["EnterpriseCA"], kinds["AIACA"], kinds["NTAuthStore"], kinds["CertTemplate"])
          == (1, 2, 3, 1, 11 + 30 + 16), kinds)
    templates = [n["properties"]["name"] for n in nodes if type_of(n["labels"]) == "CertTemplate"]
    check("Every template has its own name", len(set(templates)) == len(templates))
    check("The graph has a correct format", not format_errors(graph), format_errors(graph))

    by_id = {n["id"]: n for n in nodes}
    pattern = {(type_of(by_id[e["start"]["id"]]["labels"]), e["label"], type_of(by_id[e["end"]["id"]]["labels"]))
               for e in edges}
    for triple in (("Computer", "HostsCAService", "EnterpriseCA"), ("CertTemplate", "PublishedTo", "EnterpriseCA"),
                   ("RootCA", "RootCAFor", "Domain"), ("NTAuthStore", "NTAuthStoreFor", "Domain"),
                   ("Group", "Enroll", "CertTemplate"), ("Group", "Enroll", "EnterpriseCA"),
                   ("Group", "ManageCA", "EnterpriseCA"), ("Group", "ManageCertificates", "EnterpriseCA"),
                   ("EnterpriseCA", "TrustedForNTAuth", "NTAuthStore"), ("EnterpriseCA", "IssuedSignedBy", "RootCA"),
                   ("EnterpriseCA", "EnterpriseCAFor", "AIACA"), ("CertTemplate", "EnrollOnBehalfOf", "CertTemplate"),
                   ("CertTemplate", "ExtendedByPolicy", "IssuancePolicy"), ("Computer", "GoldenCert", "Domain")):
        check("Relationship " + " ".join(triple), triple in pattern)

    # Path search of BloodHound CE 9.11.2 does not follow these types
    followed = {"DCFor", "ManageCA", "ManageCertificates", "Contains", "MemberOf", "GenericAll", "GenericWrite", "WriteDacl"}
    new = {e["label"]: e["properties"].get("traversable", True) for e in edges
           if {type_of(by_id[e[end]["id"]]["labels"]) for end in ("start", "end")} & set(NEW_TYPES)}
    check("The property traversable is false for the types that an attack path does not follow",
          all(new[label] is (label in followed) for label in new) and len(new) > 15,
          {k: v for k, v in new.items() if v is not (k in followed)})
    check("The escalations are traversable", not any("traversable" in e["properties"] for e in edges if e["label"] in ESCALATIONS))

    payload = export(graph)
    check("The export has the format of BloodHound", not opengraph_errors(payload), opengraph_errors(payload))
    exported = Counter(e["kind"] for e in payload["graph"]["edges"])
    check("The export has no relationship that BloodHound computes", not set(COMPUTED) & set(exported), set(COMPUTED) & set(exported))
    source = Counter(e["label"] for e in edges)
    for label in ("Enroll", "PublishedTo", "HostsCAService", "ManageCA", "ManageCertificates", "RootCAFor", "NTAuthStoreFor", "OIDGroupLink", "DCFor"):
        if exported[label] != source[label] or not source[label]:
            check(f"The export has every relationship {label}", False, (exported[label], source[label]))
    check("The new types have the same name in the export", not [k for k in exported if "ADCS" in k or "CA" in k and k.startswith("ADSynth_")])

    needed = {"EnterpriseCA": {"certthumbprint": str, "certchain": list, "domainsid": str, "hasenrollmentagentrestrictions": bool,
                               "isuserspecifiessanenabled": bool, "disabledextensions": list},
              "RootCA": {"certthumbprint": str, "certchain": list, "domainsid": str},
              "NTAuthStore": {"certthumbprints": list, "domainsid": str},
              "IssuancePolicy": {"certtemplateoid": str, "domainsid": str},
              "CertTemplate": {"schemaversion": int, "authorizedsignatures": int, "requiresmanagerapproval": bool,
                               "authenticationenabled": bool, "enrolleesuppliessubject": bool, "effectiveekus": list,
                               "applicationpolicies": list, "certificatepolicy": list, "nosecurityextension": bool,
                               "subjectaltrequiredns": bool, "subjectaltrequiredomaindns": bool, "domainsid": str,
                               "subjectaltrequireupn": bool, "subjectaltrequirespn": bool,
                               "schannelauthenticationenabled": bool}}
    missing = [(n["kinds"][0], key) for n in payload["graph"]["nodes"] for key, kind in needed.get(n["kinds"][0], {}).items()
               if type(n["properties"].get(key)) is not kind]
    check("The export has every property that BloodHound reads", not missing, missing[:5])

    shares = []
    for seed in range(1, 201):
        from adsynth.synthesizer.certificate_services import CertificateServices
        services = CertificateServices.__new__(CertificateServices)
        services.parameters = settings(seed, ["ESC1"], misconfigured=35)
        services.authorities, services.add_template = [0], None
        try:
            services.add_misconfigurations(random.Random(f"ADCS misconfigurations {seed}"))
            shares.append(0)
        except TypeError:       # it wants to add a template
            shares.append(1)
    check("About 35% of the networks have a misconfiguration", 55 <= sum(shares) <= 85, sum(shares))
    return []


def test_hybrid_and_wrong_settings(folder):
    print("\n── generate_hybrid_v2 and wrong settings ───────────────────────────")
    graph = run_command(folder, "generate_hybrid_v2", settings(classes=CLASSES + RARE_CLASSES, number=12))
    compare("generate_hybrid_v2", graph)
    check("generate_hybrid_v2: the graph has a correct format", not format_errors(graph), format_errors(graph))
    errors = opengraph_errors(export(graph))
    check("generate_hybrid_v2: valid export", not errors, errors)
    plain = run_command(folder, "generate", settings(classes=CLASSES + RARE_CLASSES, number=12))
    check("The same seed gives the same misconfigurations in both commands",
          all(names_of(graph, label) == names_of(plain, label) for label in ESCALATIONS))

    for text, shares in (("an unknown class", {"ESC99": 1}), ("only zeros", {"ESC1": 0}), ("a negative share", {"ESC1": 2, "ESC3": -1})):
        try:
            run_command(folder, "generate", settings(ADCS={"classProbability": shares}))
            message = ""
        except ValueError as error:
            message = str(error)
        check(f"classProbability with {text} gives a clear message", "ADCS.classProbability" in message, message)
    only = run_command(folder, "generate", settings(number=6, ADCS={"classProbability": {"ESC1": 1, "ESC3": 0}}))
    def planted(graph):
        name = {n["id"]: short(n) for n in graph[0]}
        return {(name[e["start"]["id"]], e["label"], name[e["end"]["id"]]) for e in graph[1]
                if name[e["end"]["id"]].startswith(("Partner Access", "Department Login", "Help Desk", "Privileged Smart"))}
    plain = run_command(folder, "generate", settings(number=4))
    more = run_command(folder, "generate", settings(number=4, ADCS={"nTemplates": 25}))
    check("The number of templates does not change the misconfigurations",
          planted(more) >= planted(plain) > set(), planted(plain) - planted(more))
    check("A class with the share 0 does not occur", not any("Help Desk" in n["properties"]["name"] for n in only[0]))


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
    print("  Tests of Active Directory Certificate Services")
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
