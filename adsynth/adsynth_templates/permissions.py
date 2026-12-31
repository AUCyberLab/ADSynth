from adsynth.utils.parameters import get_weighted_list

NON_ACL_RIGHTS = ["CanRDP", "ExecuteDCOM", "AllowedToDelegate", "ReadLAPSPassword", "CanPSRemote"]

NON_ACLS_LIST = ["CanRDP"] * 25 + ["ExecuteDCOM"] * 25 + \
                ["AllowedToDelegate"] * 25 + ["ReadLAPSPassword"] * 25 + ["CanPSRemote"] * 0

def get_non_acls_list(prob):
    return get_weighted_list(prob, NON_ACL_RIGHTS, NON_ACLS_LIST, "nonACLsProbability")
