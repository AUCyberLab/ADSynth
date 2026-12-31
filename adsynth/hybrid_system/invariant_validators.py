"""
adsynth/hybrid_system/invariant_validators.py
=============================================
Semantic invariant validators for a hybrid graph (paper Appendix A.3).

ADSynth has two graph stores with different formats: DATABASE.py, which the
interactive commands fill, and export_writer.py, which run.py fills. The
caller passes the nodes and edges of the graph, in either format. Without
arguments, the functions read the store of run.py.

The checks read only the graph itself and none of the tracking structures of
the generators, so they also find an object that a generator lost.

Invariants:
  I1 — Per-link SyncIdentity: the graph has at least one SYNC_LINK, and every
       SYNC_LINK has a valid syncMode and exactly one SyncIdentity with
       SERVICES_LINK, SYNCS_TO, and RUNS_ON(EntraConnect)
  I2 — PTA: the tenant of every PTA or Mixed link has a HAS_PTA_AGENT edge
       to a PTAAgent server of the same domain and tenant
  I3 — ADFS: every ADFS or Mixed link has IS_FEDERATED_WITH + an ADFS server
       of the same domain and tenant
  I4 — PHS: the SyncIdentity of every PHS or Mixed link has syncMode PHS or
       Mixed, and a SYNCED_TO edge leads from a user of the domain to a user
       of the tenant if the domain has enabled users
"""

from collections import defaultdict
from typing import Any, Dict, List, Optional

from adsynth.hybrid_system.export_writer import HYBRID_EDGES, HYBRID_NODES
from adsynth.hybrid_system.schema_registry import VALID_SYNC_MODES


# ============================================================
# One view of a graph in either format
# ============================================================

class GraphView:
    """
    The parts of a graph that the checks need.

    In the format of run.py, "id" is the identifier of a node, and an edge has
    "relType" and the two identifiers. In the format of the interactive
    commands, "id" is a running number, the identifier is the property
    "objectid", and an edge has "label" and one object for each end.
    """

    def __init__(self,
                 nodes: Optional[List[Dict[str, Any]]] = None,
                 edges: Optional[List[Dict[str, Any]]] = None):
        if nodes is None or edges is None:
            nodes, edges = HYBRID_NODES, HYBRID_EDGES

        self.key = {}                              # node id -> identifier
        self.tenant_of = {}                        # node id -> identifier of its tenant
        self.sync_identities = defaultdict(list)   # linkKey -> [(node id, syncMode)]
        self.servers = defaultdict(list)           # serverRole -> [node]
        self.domain_of = {}                        # node id of an AD user -> identifier of its domain
        self.domains_with_users = set()            # identifiers of the domains with enabled AD users
        self.edges = defaultdict(set)              # edge type -> {(start id, end id)}
        self.sync_links = []                       # [(domain id, tenant id, syncMode)]

        interactive = any(isinstance(edge["start"], dict) for edge in edges[:1])
        domain_ids = {}                            # name of a domain -> its identifier
        ad_users = []

        for node in nodes:
            node_id, props = node["id"], node["properties"]
            label = next((l for l in node["labels"] if l != "Base"), "")
            self.key[node_id] = props.get("objectid") if interactive else node_id
            self.tenant_of[node_id] = props.get("tenantId") or props.get("tenantid")

            if label == "SyncIdentity":
                self.sync_identities[props.get("linkKey")].append((node_id, props.get("syncMode")))
            if props.get("serverRole"):
                self.servers[props["serverRole"]].append(node)
            if label in ("Domain", "ADDomain"):
                domain_ids[str(props.get("name")).upper()] = self.key[node_id]
            if label == "User" and props.get("plane") != "Entra":
                ad_users.append((node_id, props))

        for node_id, props in ad_users:
            domain = props.get("domainId") or domain_ids.get(str(props.get("domain")).upper())
            self.domain_of[node_id] = domain
            if props.get("enabled", True):
                self.domains_with_users.add(domain)

        for edge in edges:
            if interactive:
                rel_type, start, end = edge["label"], edge["start"]["id"], edge["end"]["id"]
            else:
                rel_type, start, end = edge["relType"], edge["start"], edge["end"]
            self.edges[rel_type].add((start, end))
            if rel_type == "SYNC_LINK":
                self.sync_links.append((start, end, edge["properties"].get("syncMode")))

    def link_key(self, domain_id: str, tenant_id: str) -> str:
        return f"{self.key.get(domain_id)}->{self.key.get(tenant_id)}"

    def links_with_mode(self, *modes: str) -> List[tuple]:
        return [(d, t) for d, t, mode in self.sync_links if mode in modes]


# ============================================================
# Invariant I1 — Per-link SyncIdentity
# ============================================================

def check_sync_identity_invariant(graph: Optional[GraphView] = None) -> List[str]:
    """
    For every SYNC_LINK(domain, tenant):
      a) The edge has a valid syncMode
      b) Exactly one SyncIdentity with linkKey = "domain->tenant" exists
      c) SERVICES_LINK(sync, domain) exists
      d) SYNCS_TO(sync, tenant) exists
      e) RUNS_ON(sync, server) exists for a server with serverRole=EntraConnect

    A graph without any SYNC_LINK is a violation too. An empty graph must not
    pass as a correct hybrid graph.
    """
    graph = graph or GraphView()
    if not graph.sync_links:
        return ["the graph has no SYNC_LINK edge, so it is not a hybrid graph"]

    violations = []
    entra_connect_ids = {node["id"] for node in graph.servers["EntraConnect"]}

    for domain_id, tenant_id, mode in graph.sync_links:
        link_key = graph.link_key(domain_id, tenant_id)

        if mode not in VALID_SYNC_MODES:
            violations.append(f"SYNC_LINK {link_key}: syncMode is {mode!r}")

        identities = graph.sync_identities.get(link_key, [])
        if len(identities) != 1:
            violations.append(
                f"SYNC_LINK {link_key}: {len(identities)} SyncIdentity nodes, expected 1"
            )

        for sync_id, _ in identities:
            if (sync_id, domain_id) not in graph.edges["SERVICES_LINK"]:
                violations.append(f"SyncIdentity of {link_key}: missing SERVICES_LINK -> domain")
            if (sync_id, tenant_id) not in graph.edges["SYNCS_TO"]:
                violations.append(f"SyncIdentity of {link_key}: missing SYNCS_TO -> tenant")
            if not any(start == sync_id and end in entra_connect_ids
                       for start, end in graph.edges["RUNS_ON"]):
                violations.append(
                    f"SyncIdentity of {link_key}: not RUNS_ON any EntraConnect server"
                )

    return violations


# ============================================================
# Invariant I2 — PTA mode
# ============================================================

def check_pta_invariant(graph: Optional[GraphView] = None) -> List[str]:
    """For every PTA or Mixed link: HAS_PTA_AGENT(tenant, PTAAgent server of the link) exists."""
    graph = graph or GraphView()
    links_with_agent = {
        (node["properties"].get("domainId"), tenant_id)
        for node in graph.servers["PTAAgent"]
        for tenant_id, end in graph.edges["HAS_PTA_AGENT"] if end == node["id"]
    }
    return [
        f"PTA link {graph.link_key(domain_id, tenant_id)}: "
        f"no HAS_PTA_AGENT edge from the tenant to a PTAAgent server of the link"
        for domain_id, tenant_id in graph.links_with_mode("PTA", "Mixed")
        if (graph.key.get(domain_id), tenant_id) not in links_with_agent
    ]


# ============================================================
# Invariant I3 — ADFS mode
# ============================================================

def check_adfs_invariant(graph: Optional[GraphView] = None) -> List[str]:
    """
    For every ADFS or Mixed link:
      a) IS_FEDERATED_WITH(domain, tenant) exists
      b) A server with serverRole=ADFS exists for the same domain and tenant
    """
    graph = graph or GraphView()
    adfs_links = {
        (node["properties"].get("domainId"), node["properties"].get("tenantId"))
        for node in graph.servers["ADFS"]
    }
    violations = []
    for domain_id, tenant_id in graph.links_with_mode("ADFS", "Mixed"):
        link_key = graph.link_key(domain_id, tenant_id)
        if (domain_id, tenant_id) not in graph.edges["IS_FEDERATED_WITH"]:
            violations.append(f"ADFS link {link_key}: missing IS_FEDERATED_WITH")
        if (graph.key.get(domain_id), graph.key.get(tenant_id)) not in adfs_links:
            violations.append(f"ADFS link {link_key}: no ADFS server")
    return violations


# ============================================================
# Invariant I4 — PHS mode
# ============================================================

def check_phs_invariant(graph: Optional[GraphView] = None) -> List[str]:
    """
    For every PHS or Mixed link:
      a) The SyncIdentity has syncMode PHS or Mixed
      b) If the domain has enabled users, a SYNCED_TO edge leads from a user of
         the domain to a user of the tenant
    """
    graph = graph or GraphView()
    synced_links = {(graph.domain_of.get(start), graph.tenant_of.get(end))
                    for start, end in graph.edges["SYNCED_TO"]}
    violations = []
    for domain_id, tenant_id in graph.links_with_mode("PHS", "Mixed"):
        link_key = graph.link_key(domain_id, tenant_id)
        for _, mode in graph.sync_identities.get(link_key, []):
            if mode not in ("PHS", "Mixed"):
                violations.append(
                    f"PHS link {link_key}: SyncIdentity has syncMode {mode!r}, expected PHS or Mixed"
                )
        link = (graph.key.get(domain_id), graph.key.get(tenant_id))
        if link[0] in graph.domains_with_users and link not in synced_links:
            violations.append(
                f"PHS link {link_key}: no SYNCED_TO edge from a user of the domain to a user of the tenant"
            )
    return violations


# ============================================================
# Full validation — run all invariants
# ============================================================

def validate_graph_invariants(nodes: Optional[List[Dict[str, Any]]] = None,
                              edges: Optional[List[Dict[str, Any]]] = None) -> Dict[str, List[str]]:
    """
    Run all invariant checks on a graph, by default the graph of run.py.
    Returns {invariant_name: [violation_strings]}.
    Empty list means the invariant holds.
    """
    graph = GraphView(nodes, edges)
    return {
        "I1_sync_identity": check_sync_identity_invariant(graph),
        "I2_pta_mode": check_pta_invariant(graph),
        "I3_adfs_mode": check_adfs_invariant(graph),
        "I4_phs_mode": check_phs_invariant(graph),
    }


def print_validation_report(results: Optional[Dict[str, List[str]]] = None) -> bool:
    """
    Print a human-readable validation report.
    Returns True if all invariants pass.
    """
    if results is None:
        results = validate_graph_invariants()

    all_pass = all(len(v) == 0 for v in results.values())

    print("\n" + "=" * 60)
    print("Semantic Invariant Validation Report")
    print("=" * 60)

    for name, violations in results.items():
        status = "PASS" if not violations else "FAIL"
        print(f"  [{status}] {name}")
        for v in violations:
            print(f"         ⚠  {v}")

    print("-" * 60)
    print(f"  Result: {'ALL INVARIANTS PASS' if all_pass else 'VIOLATIONS FOUND'}")
    print("=" * 60 + "\n")

    return all_pass
