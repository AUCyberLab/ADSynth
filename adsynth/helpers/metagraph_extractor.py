from adsynth.DATABASE import EDGES, NODES, edge_operation, get_node_index
from adsynth.adsynth_templates.permissions import NON_ACL_RIGHTS

# These rights exist for one type of object only
COMPUTER_RIGHTS = ["AdminTo"] + NON_ACL_RIGHTS
GROUP_RIGHTS = ["AddMember", "AddSelf"]


def extract_hyperedges(start_name, start_type, end_set, end_type, rel_type, props = [], values = []):
    # All nodes are assumed to have a full name, including domain name
    start_index = get_node_index(f"{start_name}_{start_type}", "name")
    for node in end_set:
        end_index = node if isinstance(node, int) else get_node_index(f"{node}_{end_type}", "name")
        edge_operation(start_index, end_index, rel_type, props, values)


def extract_rights_on_ous(only=None):
    """
    Give every right on an OU also on the single objects in the OU (directed graph).

    We read from the graph which objects an OU contains. A right therefore also holds for the
    objects in the OUs below it, and for objects in a wrong OU (setting nodeMisconfig).

    only: if this list has node indices, we add the rights on these objects only.
    """
    index = {node["id"]: i for i, node in enumerate(NODES)}
    contents, rights = {}, []
    for edge in EDGES:
        start, end = index[edge["start"]["id"]], index[edge["end"]["id"]]
        if edge["label"] == "Contains":
            contents.setdefault(start, []).append(end)
        elif edge["label"] != "GpLink" and "OU" in NODES[end]["labels"]:
            rights.append((start, edge["label"], end, edge["properties"]))

    for start, right, ou, properties in rights:
        props = [key for key in ("isacl", "isInherited") if key in properties]
        values = [properties[key] for key in props]
        ous = [ou]
        while ous:
            for item in contents.get(ous.pop(), []):
                labels = NODES[item]["labels"]
                if "OU" in labels:
                    ous.append(item)
                elif right in COMPUTER_RIGHTS and "Computer" not in labels:
                    continue
                elif right in GROUP_RIGHTS and "Group" not in labels:
                    continue
                elif item != start and (only is None or item in only):
                    edge_operation(start, item, right, props, values)
