"""
bloodhound_exporter.py — Export a graph to BloodHound CE (OpenGraph format)
===========================================================================
Reads a graph from run.py or from an interactive command and writes a zip
file for the "Upload Files" button of BloodHound Community Edition 8.0 or
later. The zip file has one JSON file in the OpenGraph format:

  {"metadata": {"source_kind": "ADSynth"},
   "graph": {"nodes": [{"id", "kinds", "properties"}, ...],
             "edges": [{"start", "end", "kind", "properties"}, ...]}}

  https://bloodhound.specterops.io/opengraph/developer/graph-data

Kinds:
  An object of AD or Entra ID has the built-in kind of BloodHound (User,
  Group, AZUser ...), because path finding needs it. An object or an edge
  without a counterpart in BloodHound (SyncIdentity, SYNC_LINK ...) has its
  ADSynth type with the prefix ADSynth_. These edges appear in Cypher
  searches, but path finding does not follow them.

Edges that BloodHound computes itself:
  After an upload, BloodHound deletes the edges of these kinds and computes
  them again from other data, so we export the other data instead:

  AdminTo, CanRDP, ExecuteDCOM, CanPSRemote
      Membership in a local group of the computer. A right on an OU or a
      group becomes a right on every computer in it.
  Owns, WriteOwner
      The edges OwnsRaw and WriteOwnerRaw.
  SyncedTo, SyncedFrom, SYNCED_TO between users
      The properties onpremsyncenabled and onpremid of the Entra ID user.
  TrustedForNTAuth, IssuedSignedBy, EnterpriseCAFor, EnrollOnBehalfOf,
  ExtendedByPolicy, GoldenCert, ADCSESC1, ADCSESC3, ADCSESC4, ADCSESC6a,
  ADCSESC6b, ADCSESC9a, ADCSESC9b, ADCSESC10a, ADCSESC10b, ADCSESC13, ADCSESC16
      The properties of the certificate authorities, the templates and the
      domain controllers, and the rights on them and on accounts.
  AZAddMembers, AZAddSecret, AZAddOwner, AZResetPassword, AZGlobalAdmin,
  AZPrivilegedRoleAdmin, AZPrivilegedAuthAdmin and the types AZMGAdd... and
  AZMGGrant... with the property "computed"
      The directory roles, their holders and the permissions of Microsoft
      Graph. BloodHound derives these edges from nothing else, so the edges of
      generate_azure, which have no such property, get the prefix ADSynth_.

Agent identities and servers of AD in Azure:
  BloodHound CE does not know the types AZAgent_... and ADSynth_.... Its path
  search follows them only after you install the two schemas in the folder
  bloodhound_schemas.

Usage:
  python bloodhound_exporter.py --jsonl generated_datasets/myrun/graph.jsonl --run-id myrun
"""

import argparse
import json
import os
import zipfile
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Tuple

SOURCE_KIND = "ADSynth"
CUSTOM_PREFIX = "ADSynth_"

# ADSynth type -> kinds in BloodHound. The second kind is Base for an object of
# AD and AZBase for an object of Entra ID.
NODE_KINDS: Dict[str, Tuple[str, ...]] = {
    "ADDomain":           ("Domain", "Base"),
    "Domain":             ("Domain", "Base"),
    "User":               ("User", "Base"),
    "Group":              ("Group", "Base"),
    "OU":                 ("OU", "Base"),
    "GPO":                ("GPO", "Base"),
    "Container":          ("Container", "Base"),
    "Computer":           ("Computer", "Base"),
    **{kind: (kind, "Base") for kind in (
        "RootCA", "AIACA", "EnterpriseCA", "NTAuthStore", "CertTemplate", "IssuancePolicy")},
    "Server":             ("Computer", "Base"),
    "ConnectorHost":      ("Computer", "Base"),
    "PTAAgentHost":       ("Computer", "Base"),
    "ADFSServer":         ("Computer", "Base"),
    "Tenant":             ("AZTenant", "AZBase"),
    "AZTenant":           ("AZTenant", "AZBase"),
    "AZUser":             ("AZUser", "AZBase"),
    "AzureADGroup":       ("AZGroup", "AZBase"),
    "AZGroup":            ("AZGroup", "AZBase"),
    "AzureADRole":        ("AZRole", "AZBase"),
    "AZRole":             ("AZRole", "AZBase"),
    "ServicePrincipal":   ("AZServicePrincipal", "AZBase"),
    "AZServicePrincipal": ("AZServicePrincipal", "AZBase"),
    "ManagedIdentity":    ("AZServicePrincipal", "AZBase"),
    "AZApp":              ("AZApp", "AZBase"),
    "AZVM":               ("AZVM", "AZBase"),
    "AZKeyVault":         ("AZKeyVault", "AZBase"),
    "AZSubscription":     ("AZSubscription", "AZBase"),
    "AZManagementGroup":  ("AZManagementGroup", "AZBase"),
    "AZResourceGroup":    ("AZResourceGroup", "AZBase"),
    **{kind: (kind, "AZBase") for kind in (
        "AZAgent_Blueprint", "AZAgent_BlueprintPrincipal", "AZAgent_Identity", "AZAgent_AgentUser")},
    "DelegatedGrant":     (CUSTOM_PREFIX + "DelegatedGrant", "AZBase"),
}

# ADSynth edge type -> kind in BloodHound
EDGE_KINDS: Dict[str, str] = {
    **{kind: kind for kind in (
        "AddMember", "AddSelf", "AllExtendedRights", "AllowedToAct",
        "AllowedToDelegate", "Contains", "ForceChangePassword", "GenericAll",
        "GenericWrite", "GetChanges", "GetChangesAll", "HasSession", "MemberOf",
        "ReadLAPSPassword", "WriteDacl",
        "Enroll", "HostsCAService", "ManageCA", "ManageCertificates", "NTAuthStoreFor",
        "OIDGroupLink", "PublishedTo", "RootCAFor", "DCFor", "WriteAltSecurityIdentities",
        "AZContains", "AZHasRole", "AZKeyVaultContributor", "AZMemberOf",
        "AZOwns", "AZRunsAs", "AZVMContributor",
        "AZContributor", "AZGetCertificates", "AZGetKeys", "AZGetSecrets", "AZManagedIdentity",
        "AZOwner", "AZUserAccessAdministrator", "AZVMAdminLogin",
        "AZMGApplication_ReadWrite_All", "AZMGAppRoleAssignment_ReadWrite_All",
        "AZMGGroup_ReadWrite_All", "AZMGGroupMember_ReadWrite_All",
        "AZMGRoleManagement_ReadWrite_Directory",
        "AZAgent_AddBlueprintCredential", "AZAgent_BlueprintOwns", "AZAgent_HasAgentUser",
        "AZAgent_HasBlueprintPrincipal", "AZAgent_IdentityIsServicePrincipal", "AZAgent_Owns",
        "AZAgent_Sponsors",
    )},
    "GpLink":          "GPLink",
    "Owns":            "OwnsRaw",
    "WriteOwner":      "WriteOwnerRaw",
    "MEMBER_OF":       "MemberOf",
    "CLOUD_MEMBER_OF": "AZMemberOf",
    "HAS_AZ_ROLE":     "AZHasRole",
}

# Edges of AD CS that BloodHound computes from other data. We do not export them.
COMPUTED_EDGES = (
    "TrustedForNTAuth", "IssuedSignedBy", "EnterpriseCAFor", "EnrollOnBehalfOf", "ExtendedByPolicy",
    "GoldenCert", "ADCSESC1", "ADCSESC3", "ADCSESC4", "ADCSESC6a", "ADCSESC6b", "ADCSESC9a", "ADCSESC9b",
    "ADCSESC10a", "ADCSESC10b", "ADCSESC13", "ADCSESC16",
)

# Rights that BloodHound computes from the local groups of a computer:
# edge type -> (RID, name) of the group
LOCAL_GROUPS: Dict[str, Tuple[str, str]] = {
    "AdminTo":     ("544", "ADMINISTRATORS"),
    "ADMIN_TO":    ("544", "ADMINISTRATORS"),
    "CanRDP":      ("555", "REMOTE DESKTOP USERS"),
    "CAN_RDP":     ("555", "REMOTE DESKTOP USERS"),
    "ExecuteDCOM": ("562", "DISTRIBUTED COM USERS"),
    "CanPSRemote": ("580", "REMOTE MANAGEMENT USERS"),
}

# Properties that have another name in BloodHound, after the change to lower case
PROPERTY_NAMES = {
    "os": "operatingsystem",
    "upn": "userprincipalname",
    "roletemplateid": "templateid",
    "roleid": "templateid",
}

# Type of the service principal of an agent. An agent identity has no credentials of its own, but
# BloodHound would compute the right to add a secret to every service principal that a tenant contains.
# We therefore export no AZContains for it. The tenant contains its blueprint instead.
AGENT_TYPE = "ServiceIdentity"

# Properties that are lists in BloodHound, but text with commas in some graphs
LIST_PROPERTIES = ("serviceprincipalnames", "sidhistory")


# ---------------------------------------------------------------------------
# Nodes
# ---------------------------------------------------------------------------

def _node_type(node: Dict[str, Any]) -> str:
    """ADSynth type of a node: its first label that is not a general one."""
    return next((l for l in node["labels"] if l not in ("Base", "Compromised")), "Unknown")


def _node_kinds(node: Dict[str, Any]) -> Tuple[str, ...]:
    """Kinds of a node in BloodHound."""
    node_type = _node_type(node)
    if node_type == "User" and node["properties"].get("plane") == "Entra":
        return NODE_KINDS["AZUser"]
    return NODE_KINDS.get(node_type, (CUSTOM_PREFIX + node_type,))


def _clean_id(value: Any) -> str:
    """BloodHound writes identifiers in upper case and does not support a colon."""
    return str(value).upper().replace(":", "-")


def _object_id(node: Dict[str, Any]) -> str:
    """SID or GUID of a node, or its identifier in the graph if it has neither."""
    props = node["properties"]
    return _clean_id(next((props[key] for key in ("objectid", "objectId", "sid", "tenantGuid")
                           if props.get(key)), node["id"]))


def _clean_properties(props: Dict[str, Any]) -> Dict[str, Any]:
    """Properties that BloodHound accepts: names in lower case, no null, no nested object."""
    clean = {}
    for name, value in props.items():
        if isinstance(value, list) and len(value) == 1 and isinstance(value[0], bool):
            value = value[0]
        if value is None or value == "null" or isinstance(value, dict):
            continue
        name = name.lower()
        if name in LIST_PROPERTIES and isinstance(value, str):
            value = [item for item in value.split(",") if item]
        clean[PROPERTY_NAMES.get(name, name)] = value
    return clean


def _convert_nodes(nodes: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Return {identifier in the graph: OpenGraph node}."""
    kinds = {node["id"]: _node_kinds(node) for node in nodes}

    ids: Dict[str, str] = {}
    used = set()
    for node in nodes:
        object_id = _object_id(node)
        if object_id in used:   # BloodHound would merge two nodes with one identifier
            object_id = _clean_id(f"{object_id}-{node['id']}")
        used.add(object_id)
        ids[node["id"]] = object_id

    # A node refers to its domain and its tenant by identifier, SID, GUID or name
    domains: Dict[str, str] = {}
    tenants: Dict[str, str] = {}
    for node in nodes:
        known = {"Domain": domains, "AZTenant": tenants}.get(kinds[node["id"]][0])
        if known is not None:
            for key in (node["id"], ids[node["id"]], node["properties"].get("name")):
                known[_clean_id(key)] = ids[node["id"]]

    records = {}
    for node in nodes:
        node_id, props = node["id"], node["properties"]
        kind = kinds[node_id][0]
        clean = _clean_properties(props)
        for name in ("id", "objectid", "domainid", "tenantid"):
            clean.pop(name, None)

        domain = domains.get(_clean_id(props.get("domainId"))) or domains.get(_clean_id(props.get("domain")))
        tenant = tenants.get(_clean_id(props.get("tenantId") or props.get("tenantid")))
        if kind == "Domain":
            domain = ids[node_id]
        if kind == "AZTenant":
            tenant = ids[node_id]
        if domain:
            clean["domainsid"] = domain
        if tenant:
            clean["tenantid"] = tenant

        if kind in ("Domain", "AZTenant"):
            clean["collected"] = True       # BloodHound analyzes only collected domains
        if kind == "User":
            clean.setdefault("samaccountname", str(props.get("name", "")).split("@")[0])
        if kind == "AZServicePrincipal" and clean.get("serviceprincipaltype") != AGENT_TYPE:
            clean["serviceprincipaltype"] = (
                "ManagedIdentity" if _node_type(node) == "ManagedIdentity" else "Application")
        if kind == "AZRole":
            # BloodHound reads this property of every role and compares it in lower case
            clean["templateid"] = str(clean.get("templateid", "")).lower()
        if "Compromised" in node["labels"]:
            clean["owned"] = True
        clean["adsynthtype"] = _node_type(node)

        records[node_id] = {"id": ids[node_id], "kinds": list(kinds[node_id]), "properties": clean}
    return records


# ---------------------------------------------------------------------------
# Conversion of a graph
# ---------------------------------------------------------------------------

def convert_graph(nodes: List[Dict[str, Any]], edges: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Convert a graph from run.py or from an interactive command to an OpenGraph payload."""
    records = _convert_nodes(nodes)
    out_nodes = list(records.values())
    out_edges: List[Dict[str, Any]] = []

    def kind_of(node_id: str) -> str:
        return records[node_id]["kinds"][0]

    def add_edge(start_id: str, kind: str, end_id: str, props: Optional[Dict[str, Any]] = None) -> None:
        out_edges.append({
            "start": {"match_by": "id", "value": start_id},
            "end":   {"match_by": "id", "value": end_id},
            "kind":  kind,
            "properties": _clean_properties(props or {}),
        })

    # One view of an edge in either format: (type, start, end, properties)
    triples = []
    inside = defaultdict(list)      # OU, container or group -> the objects in it
    for edge in edges:
        start, end = edge["start"], edge["end"]
        if isinstance(start, dict):
            start, end = start["id"], end["id"]
        rel_type = edge.get("relType") or edge["label"]
        triples.append((rel_type, start, end, edge.get("properties")))
        if rel_type == "Contains":
            inside[start].append(end)
        elif rel_type in ("MemberOf", "MEMBER_OF"):
            inside[end].append(start)

    computers_in: Dict[str, List[str]] = {}

    def find_computers(target: str) -> List[str]:
        """The target itself if it is a computer, otherwise all computers in the OU or the group."""
        if target not in computers_in:
            found, seen, stack = [], {target}, [target]
            while stack:
                current = stack.pop()
                if kind_of(current) == "Computer":
                    found.append(current)
                    continue
                for item in inside.get(current, ()):
                    if item not in seen:
                        seen.add(item)
                        stack.append(item)
            computers_in[target] = found
        return computers_in[target]

    local_groups = set()

    def local_group_of(computer: str, rel_type: str) -> str:
        """Identifier of the local group that gives a right on a computer."""
        rid, name = LOCAL_GROUPS[rel_type]
        computer_id, props = records[computer]["id"], records[computer]["properties"]
        group_id = f"{computer_id}-{rid}"
        if group_id not in local_groups:
            local_groups.add(group_id)
            host = str(props.get("name", computer_id)).replace("@", ".")
            out_nodes.append({
                "id": group_id,
                "kinds": ["ADLocalGroup", "Base"],
                "properties": _clean_properties({
                    "name": f"{name}@{host}", "domainsid": props.get("domainsid")}),
            })
            add_edge(group_id, "LocalToComputer", computer_id)
            if rel_type in ("CanRDP", "CAN_RDP"):
                # BloodHound also needs the right to log on through this group
                add_edge(group_id, "RemoteInteractiveLogonRight", computer_id)
        return group_id

    memberships = set()
    trusts = set()
    contained = set()               # Entra ID objects that have a container
    without_computer = 0

    for rel_type, start, end, props in triples:
        start_id, end_id = records[start]["id"], records[end]["id"]

        if rel_type in COMPUTED_EDGES or (props or {}).get("computed"):
            continue

        if rel_type in LOCAL_GROUPS:
            computers = find_computers(end)
            without_computer += not computers
            for computer in computers:
                membership = (start_id, local_group_of(computer, rel_type))
                if membership not in memberships:
                    memberships.add(membership)
                    add_edge(start_id, "MemberOfLocalGroup", membership[1])
            continue

        if rel_type in ("SyncedTo", "SYNCED_TO", "SyncedFrom"):
            ad_user, az_user = (end, start) if rel_type == "SyncedFrom" else (start, end)
            if kind_of(ad_user) == "User" and kind_of(az_user) == "AZUser":
                az_props = records[az_user]["properties"]
                if az_props.setdefault("onpremid", records[ad_user]["id"]) == records[ad_user]["id"]:
                    az_props["onpremsyncenabled"] = True
                    continue

        if rel_type == "HAS_SESSION":       # User -> Computer in the schema of run.py
            add_edge(end_id, "HasSession", start_id, props)
        elif rel_type == "DOMAIN_TRUSTS":   # The start domain trusts the end domain
            kind = "SameForestTrust" if props.get("trustType") == "ParentChild" else "CrossForestTrust"
            directions = [(start_id, end_id)]
            if props.get("direction") == "Bidirectional":
                directions.append((end_id, start_id))
            for trust in directions:
                if (trust, kind) not in trusts:     # The graph can have an edge for each direction
                    trusts.add((trust, kind))
                    add_edge(trust[0], kind, trust[1], props)
        else:
            add_edge(start_id, EDGE_KINDS.get(rel_type, CUSTOM_PREFIX + rel_type), end_id, props)
            if rel_type == "AZContains":
                contained.add(end)

    # BloodHound finds the objects of a tenant through AZContains
    for node_id, record in records.items():
        tenant_id = record["properties"].get("tenantid")
        if (tenant_id and "AZBase" in record["kinds"] and node_id not in contained
                and kind_of(node_id) not in ("AZTenant", CUSTOM_PREFIX + "DelegatedGrant")
                and record["properties"].get("serviceprincipaltype") != AGENT_TYPE):
            add_edge(tenant_id, "AZContains", record["id"])

    if without_computer:
        print(f"  [BH] {without_computer} rights on an OU or a group without computers are not exported")

    return {
        "metadata": {"source_kind": SOURCE_KIND},
        "graph": {"nodes": out_nodes, "edges": out_edges},
    }


# ---------------------------------------------------------------------------
# Main export function
# ---------------------------------------------------------------------------

def export_bloodhound(
    nodes: List[Dict[str, Any]],
    edges: List[Dict[str, Any]],
    output_dir: str,
    run_id: str = "export",
) -> str:
    """
    Write a graph as a zip file for BloodHound CE.

    Parameters
    ----------
    nodes, edges : the graph, as in HYBRID_NODES and HYBRID_EDGES (run.py) or
                   as in NODES and EDGES (interactive commands)
    output_dir   : directory to write the zip into
    run_id       : used as zip filename prefix

    Returns
    -------
    Full path to the written zip file.
    """
    payload = convert_graph(nodes, edges)
    graph = payload["graph"]

    node_counts = Counter(node["kinds"][0] for node in graph["nodes"])
    edge_counts = Counter(edge["kind"] for edge in graph["edges"])
    for title, counts in (("nodes", node_counts), ("edges", edge_counts)):
        print(f"  [BH] {sum(counts.values())} {title}")
        for kind, count in sorted(counts.items()):
            print(f"         {kind:<32} {count:>8}")

    os.makedirs(output_dir, exist_ok=True)
    zip_path = os.path.join(output_dir, f"{run_id}_bloodhound.zip")
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{run_id}.json", json.dumps(payload, separators=(",", ":")))

    print(f"\n  BloodHound zip written: {zip_path}")
    return zip_path


# ---------------------------------------------------------------------------
# Standalone mode: reads a graph file
# ---------------------------------------------------------------------------

def load_jsonl(path: str) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Load the nodes and the edges of a graph file with one JSON object per line."""
    nodes, edges = [], []
    with open(path, "r", encoding="utf-8") as fh:
        for number, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            record = json.loads(line)
            is_node = record.get("type") == "node"
            if not record.keys() >= ({"id", "labels", "properties"} if is_node else {"start", "end"}):
                # generate_azure and generate_hybrid wrote such lines up to version 2.0.0
                raise ValueError(f"{path}, line {number}: unknown format of a "
                                 f"{'node' if is_node else 'relationship'}. Generate the graph again.")
            (nodes if is_node else edges).append(record)
    return nodes, edges


def main():
    from adsynth.helpers.console import allow_all_characters
    allow_all_characters()
    parser = argparse.ArgumentParser(
        description="Export an ADSynth graph to a BloodHound CE OpenGraph zip"
    )
    parser.add_argument(
        "--jsonl", required=True,
        help="Path to a graph file: graph.jsonl from run.py, or a file that an "
             "interactive command wrote to generated_datasets"
    )
    parser.add_argument(
        "--output-dir", default=".",
        help="Directory to write the BloodHound zip (default: current dir)"
    )
    parser.add_argument(
        "--run-id", default="export",
        help="Prefix for the output zip filename (default: export)"
    )
    args = parser.parse_args()

    print(f"\nLoading {args.jsonl} ...")
    try:
        nodes, edges = load_jsonl(args.jsonl)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(f"  Loaded {len(nodes)} nodes, {len(edges)} edges")

    print(f"\nConverting to BloodHound CE format ...")
    zip_path = export_bloodhound(nodes, edges, args.output_dir, args.run_id)

    print(f"\nDone. Upload this file to BloodHound CE:")
    print(f"  {zip_path}")
    print(f"\nInstructions:")
    print(f"  1. Open BloodHound CE in your browser (default: http://localhost:8080)")
    print(f"  2. Click 'Upload Files' in the top-right")
    print(f"  3. Select: {os.path.basename(zip_path)}")
    print(f"  4. Wait for ingestion to complete")
    print(f"  5. Use the Search bar to find nodes and explore the graph")


if __name__ == "__main__":
    main()
