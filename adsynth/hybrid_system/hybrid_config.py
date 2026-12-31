"""
Hybrid Identity Graph — Default Configuration (Θ)
==================================================
Defines the configuration object Θ described in the paper.

Θ controls:
  - Domain topology (number of domains, trust relationships)
  - Tenant topology (number of tenants per domain, sync modes)
  - Principal counts (users, groups, SPs, MIs, AutomationAccounts)
  - Non-human identity parameters (ownerType distribution, lifecycle distribution)
  - Sync mode distribution per domain-tenant pair
  - Multi-tenant options (single domain → multiple tenants)

Every setting in the defaults is read by a generator or by run.py. For a
setting that is not in the defaults, unknown_settings() returns its name.

This module also provides helpers to load Θ from JSON.
"""

import copy
import json
import os
from typing import Any, Dict, List, Optional

# Default configuration Θ

DEFAULT_HYBRID_CONFIG: Dict[str, Any] = {

    # Domain topology 
    "Domain": {
        "nDomains": 1,                        # Number of AD domains to generate
        "nDomainTrusts": 0,                   # DOMAIN_TRUSTS edges between domains
        "domainNamePrefix": "corp",           # e.g. corp.local, corp2.local …
        "domainSuffix": "local",
        "p_domain_multisync": 0.15,           # Probability that a domain syncs to one more tenant
    },

    # Tenant topology 
    "Tenant": {
        "nTenantsPerDomain": 1,               # Per paper: multi-tenant = 1 domain → N tenants
        "tenantNamePrefix": "contoso",        # e.g. contoso.onmicrosoft.com
    },

    # Sync mode distribution 
    # For each domain-tenant SYNC_LINK, pick mode according to this distribution.
    # Values must sum to 100.
    "SyncMode": {
        "PHS":  60,   # Password Hash Sync (most common)
        "PTA":  20,   # Pass-Through Authentication
        "ADFS": 10,   # Active Directory Federation Services
        "Mixed": 10,  # Multiple modes simultaneously
    },

    # User principal counts ─
    "User": {
        "nUsers": 100,           # On-prem AD users
        "syncPercentage": 80,    # % of AD users synced to Entra (via SYNCED_TO)
        "enabled": 90,           # % of users that are enabled
    },

    # Group principal counts 
    "Group": {
        "nADGroups": 20,           # On-prem AD security groups
        "nEntraGroups": 10,        # Entra ID (AzureADGroup) cloud groups
        "nGroupsPerUserMin": 1,    # AD security groups per AD user
        "nGroupsPerUserMax": 3,
    },

    # Non-human identity counts 
    # None (null in JSON) keeps the paper's priors: the counts follow from
    # N_generic(t) = clamp(floor(0.14 · U_t), 6, 2500) (§5.5), and ownerType
    # depends on the posture of the tenant (Appendix B.4). A value replaces them.
    "NonHumanIdentity": {
        # ServicePrincipal: cloud app registrations, per tenant
        "nServicePrincipals": None,

        # ManagedIdentity: Azure-managed identities, per tenant
        "nManagedIdentities": None,
        "miTypeDistribution": {
            "SystemAssigned": 70,
            "UserAssigned": 30,
        },

        # AutomationAccount: on-prem automation (scripts, pipelines), per domain
        "nAutomationAccounts": None,
        "automationKindDistribution": {
            "service": 40,
            "scheduled-task": 30,
            "deployment": 20,
            "script": 10,
        },

        # ownerType distribution (shared across all NHI subtypes),
        # e.g. {"Team": 60, "System": 30, "Unknown": 10}
        "ownerTypeDistribution": None,

        # lifecycle distribution (shared across all NHI subtypes)
        "lifecycleDistribution": {
            "LongLived":  75,
            "Ephemeral":  25,
        },
    },

    # ── Server topology 
    # How many servers of each role to generate per domain-tenant link. The
    # number of Entra Connect servers is not a setting, because every link has
    # exactly one SyncIdentity on one server (invariant I1).
    "Server": {
        "nPTAAgentServers": 1,      # Role: PTAAgent      (links with mode PTA or Mixed)
        "nADFSServers": 1,          # Role: ADFS          (links with mode ADFS or Mixed)
    },

    # ── Output / reproducibility 
    "Output": {
        "format": "jsonl",     # only "jsonl" supported
        "outputDir": "generated_datasets",   # the option --output-dir replaces it
    },
}


# Merge helpers

def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    """
    Recursively merge override into base.
    Override values take precedence; nested dicts are merged, not replaced.
    Only a distribution of non-human identities replaces the default as a
    whole, because its shares must sum to 100.
    """
    result = dict(base)
    for key, val in override.items():
        nested = isinstance(result.get(key), dict) and isinstance(val, dict)
        if nested and not key.endswith("Distribution"):
            result[key] = _deep_merge(result[key], val)
        else:
            result[key] = val
    return result


def load_hybrid_config(json_path: Optional[str] = None) -> Dict[str, Any]:
    """
    Load a hybrid configuration from a JSON file, merging with defaults.

    If json_path is None, returns a copy of DEFAULT_HYBRID_CONFIG.
    Unknown keys in the JSON file are preserved (future extensibility),
    see unknown_settings().
    """
    if json_path is None:
        return copy.deepcopy(DEFAULT_HYBRID_CONFIG)

    if not os.path.isfile(json_path):
        raise FileNotFoundError(f"Config file not found: {json_path}")

    with open(json_path, "r", encoding="utf-8") as fh:
        user_config = json.load(fh)

    return _deep_merge(copy.deepcopy(DEFAULT_HYBRID_CONFIG), user_config)


def unknown_settings(config: Dict[str, Any]) -> List[str]:
    """
    Return the settings that no generator reads, as "Section.setting", for
    example after a typing error in the configuration file.
    """
    unknown = []
    for section, settings in config.items():
        if section not in DEFAULT_HYBRID_CONFIG:
            unknown.append(section)
        elif isinstance(settings, dict):
            unknown += [f"{section}.{name}" for name in settings
                        if name not in DEFAULT_HYBRID_CONFIG[section]]
    return unknown


def validate_config(config: Dict[str, Any]) -> List[str]:
    """
    Basic structural validation of a configuration dict.
    Returns a list of warning/error strings (empty = all good).
    """
    errors = []

    # SyncMode probabilities must sum to 100
    sync_probs = config.get("SyncMode", {})
    total = sum(sync_probs.get(k, 0) for k in ("PHS", "PTA", "ADFS", "Mixed"))
    if abs(total - 100) > 1:
        errors.append(f"SyncMode probabilities sum to {total}, expected 100")

    # The distributions of the non-human identities must sum to 100
    nhi = config.get("NonHumanIdentity", {})
    for name in ("ownerTypeDistribution", "lifecycleDistribution",
                 "miTypeDistribution", "automationKindDistribution"):
        if nhi.get(name):
            total = sum(nhi[name].values())
            if abs(total - 100) > 1:
                errors.append(f"{name} sums to {total}, expected 100")
            known = DEFAULT_HYBRID_CONFIG["NonHumanIdentity"][name]
            unknown = [entry for entry in nhi[name] if known and entry not in known]
            if unknown:
                errors.append(f"{name} has unknown entries: {', '.join(unknown)}")

    # A fixed number of non-human identities, or None for the paper's formula
    for name in ("nServicePrincipals", "nManagedIdentities", "nAutomationAccounts"):
        count = nhi.get(name)
        if count is not None and (not isinstance(count, int) or count < 0):
            errors.append(f"NonHumanIdentity.{name} must be null or a number >= 0, got {count!r}")

    # A link that needs a PTA agent or an ADFS server has at least one (I2, I3)
    for name, mode in (("nPTAAgentServers", "PTA"), ("nADFSServers", "ADFS")):
        count = config.get("Server", {}).get(name, 1)
        needed = 1 if sync_probs.get(mode, 0) + sync_probs.get("Mixed", 0) > 0 else 0
        if not isinstance(count, int) or count < needed:
            errors.append(f"Server.{name} must be a number >= {needed}, got {count!r}")

    # Every user is a member of nGroupsPerUserMin to nGroupsPerUserMax groups
    group = config.get("Group", {})
    low, high = group.get("nGroupsPerUserMin", 1), group.get("nGroupsPerUserMax", 3)
    if not isinstance(low, int) or not isinstance(high, int) or not 0 <= low <= high:
        errors.append("Group.nGroupsPerUserMin and Group.nGroupsPerUserMax must be numbers "
                      f"with 0 <= Min <= Max, got {low!r} and {high!r}")

    output_format = config.get("Output", {}).get("format", "jsonl")
    if output_format != "jsonl":
        errors.append(f"Output.format must be 'jsonl', got {output_format!r}")

    # nDomains must be positive
    n_domains = config.get("Domain", {}).get("nDomains", 1)
    if not isinstance(n_domains, int) or n_domains < 1:
        errors.append(f"Domain.nDomains must be a positive integer, got {n_domains!r}")

    # nTenantsPerDomain must be positive
    n_tenants = config.get("Tenant", {}).get("nTenantsPerDomain", 1)
    if not isinstance(n_tenants, int) or n_tenants < 1:
        errors.append(f"Tenant.nTenantsPerDomain must be a positive integer, got {n_tenants!r}")

    return errors


if __name__ == "__main__":
    import json as _json

    cfg = load_hybrid_config()
    errs = validate_config(cfg)
    print("Default config validation:", "PASS" if not errs else f"FAIL: {errs}")
    print("\nDefault config Θ:")
    print(_json.dumps(cfg, indent=2))
