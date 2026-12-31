"""
Shared helpers of the Entra ID and Azure modules.

Every node and edge goes through node_operation() and edge_operation() of
DATABASE.py. A cloud graph therefore has the same format as an on-premises
graph, and the same import and export code reads both.
"""

from adsynth.DATABASE import NODES, RUN_ID, edge_operation, get_node_index, node_operation


def az_create_node(label, object_id, container_id, properties):
    """Create a cloud node and the AZContains edge from its container to the node."""
    keys = ["labels", "objectid", "plane", "runId"] + list(properties.keys())
    values = [label, object_id, "Entra", RUN_ID] + list(properties.values())
    node_operation(label, keys, values, object_id)
    az_create_edge(container_id, object_id, "AZContains")


def az_create_edge(start_id, end_id, rel_type, props=[], values=[]):
    """Create an edge between two nodes that we look up by object ID."""
    start_index = get_node_index(start_id, "objectid")
    end_index = get_node_index(end_id, "objectid")
    edge_operation(start_index, end_index, rel_type, props, values)


def az_get_name(object_id):
    """Return the name of the node with this object ID."""
    return NODES[get_node_index(object_id, "objectid")]["properties"]["name"]
