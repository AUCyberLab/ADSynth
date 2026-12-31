#!/usr/bin/env python3
"""
run.py — CLI entry point for the Hybrid Identity Graph Generator
=================================================================
Generates a hybrid graph (domains, tenants, sync links, users, groups and
non-human identities), checks its semantic invariants, and writes the graph,
the reproducibility bundle and a BloodHound CE file to <output-dir>/<run-id>/.

Examples:
  python run.py --seed 1337 --run-id my-run
  python run.py --seed-file generated_datasets/my-run/seed.json \\
                --config generated_datasets/my-run/config.json

The second command generates the same graph again, in the folder my-run-rerun.
"""

import argparse
import json
import os
import random
import sys
import time
import uuid

# ─── allow running from repo root without installing ──────────────────────────
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from adsynth.helpers.console import allow_all_characters
from adsynth.hybrid_system import (
    # schema
    SCHEMA_VERSION,
    print_registry_summary,
    validate_config,
    # graph
    reset_graph,
    HYBRID_NODES,
    HYBRID_EDGES,
    # config
    load_hybrid_config,
    unknown_settings,
    DEFAULT_HYBRID_CONFIG,
    # validation
    print_validation_report,
    validate_graph_invariants,
    # bundle
    write_reproducibility_bundle,
    print_bundle_summary,
)


# Seed vector helpers

def build_seed_vector(global_seed: int) -> dict:
    """
    Expand a scalar global seed into a reproducible seed vector s.
    Each sub-seed is derived deterministically from the global seed.
    """
    rng = random.Random(global_seed)
    return {
        "globalSeed":      global_seed,
        "domainSeed":      rng.randint(0, 2**31),
        "tenantSeed":      rng.randint(0, 2**31),
        "userSeed":        rng.randint(0, 2**31),
        "groupSeed":       rng.randint(0, 2**31),
        "nhSeed":          rng.randint(0, 2**31),   # non-human identity
        "syncSeed":        rng.randint(0, 2**31),
        "misconfigSeed":   rng.randint(0, 2**31),
    }


def load_seed_vector(seed_file: str) -> dict:
    """Load a seed vector from a JSON file."""
    with open(seed_file, "r", encoding="utf-8") as fh:
        return json.load(fh)


def unused_run_dir(run_dir: str) -> str:
    """Return run_dir, or a new folder beside it if run_dir exists already."""
    candidate, n = run_dir, 1
    while os.path.exists(candidate):
        candidate = f"{run_dir}-rerun" if n == 1 else f"{run_dir}-rerun-{n}"
        n += 1
    return candidate


# Week 2 generator

def generate_graph(config: dict, seed: dict) -> dict:
    """
    Week 3: topology + principal generation.
      1. Domains + trust edges
      2. Tenants
      3. Sync links + bridge components
      4. Human principals (AD users/groups, Entra users/groups, SYNCED_TO)
      5. Non-human principals (ServicePrincipal, ManagedIdentity, AutomationAccount)
    """
    from adsynth.generators.domain_generator import create_domains, create_trusts
    from adsynth.generators.tenant_generator import create_tenants
    from adsynth.generators.sync_link_generator import create_sync_links
    from adsynth.generators.user_generator import create_humans
    from adsynth.generators.group_generator import create_groups
    from adsynth.generators.nhi_generator import create_non_humans

    reset_graph()
    random.seed(seed["globalSeed"])

    run_id = seed.get("_run_id", "run")

    # Step 1 — topology
    domains = create_domains(config, seed, run_id)
    _trusts = create_trusts(domains, config, seed, run_id)
    tenants = create_tenants(config, seed, run_id)
    links   = create_sync_links(domains, tenants, config, seed, run_id)

    # Step 2 — human principals
    humans  = create_humans(domains, tenants, links, config, seed, run_id)

    # Step 2b — groups + membership edges
    groups  = create_groups(
        domains, tenants,
        humans["ad_users"], humans["entra_users"],
        config, seed, run_id,
    )

    # Step 2c — non-human principals
    nhi = create_non_humans(
        domains, tenants, humans["users_per_tenant"],
        config, seed, run_id,
    )

    return {
        "domains": domains, "tenants": tenants, "links": links,
        "humans": humans, "groups": groups, "nhi": nhi,
    }


# CLI

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="run.py",
        description="Hybrid AD-Entra Identity Graph Generator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "--config", metavar="PATH",
        help="Path to configuration JSON file Θ",
    )
    parser.add_argument(
        "--seed", type=int, default=42, metavar="INT",
        help="Global random seed (default: 42)",
    )
    parser.add_argument(
        "--seed-file", metavar="PATH",
        help="Path to JSON file containing the full seed vector s (overrides --seed)",
    )
    parser.add_argument(
        "--output-dir", metavar="DIR",
        help="Output directory for the run bundle "
             "(default: Output.outputDir in the configuration, ./generated_datasets)",
    )
    parser.add_argument(
        "--run-id", metavar="STR",
        help="Human-readable run identifier, which is part of the identifiers in the graph "
             "(default: the identifier in the seed file, otherwise auto-generated)",
    )
    parser.add_argument(
        "--no-validate", action="store_true",
        help="Skip semantic invariant checks",
    )
    parser.add_argument(
        "--registry-info", action="store_true",
        help="Print schema registry summary and exit",
    )
    return parser


def main(argv=None) -> int:
    allow_all_characters()
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    # ── Schema registry info mode 
    if args.registry_info:
        print_registry_summary()
        return 0

    # ── Banner 
    print(f"\n{'='*60}")
    print(f"  Hybrid AD-Entra Identity Graph Generator")
    print(f"  Schema Version: {SCHEMA_VERSION}")
    print(f"{'='*60}\n")

    # ── Load configuration Θ 
    print(f"[1/5] Loading configuration...")
    config = load_hybrid_config(args.config)
    config_errors = validate_config(config)
    if config_errors:
        print("  ERROR: Configuration validation failed:")
        for e in config_errors:
            print(f"    ✗ {e}")
        return 1
    for name in unknown_settings(config):
        print(f"  WARNING: {name} is not a setting of run.py and has no effect")
    print(f"       Config loaded: {len(config)} top-level sections")
    if args.config:
        print(f"       Source: {args.config}")
    else:
        print(f"       Source: built-in defaults")
    # Version 2.0.0 ignored these numbers, and its config.json contains 5, 3 and 2
    fixed = [f"{name}={count}" for name, count in config["NonHumanIdentity"].items()
             if name.startswith("n") and count is not None]
    if fixed:
        print(f"       Fixed numbers of non-human identities: {', '.join(fixed)}")

    # ── Build seed vector s ───────────────────────────────────────────────────
    print(f"\n[2/5] Building seed vector...")
    if args.seed_file:
        seed = load_seed_vector(args.seed_file)
        print(f"       Loaded from: {args.seed_file}")
    else:
        seed = build_seed_vector(args.seed)
        print(f"       globalSeed={seed['globalSeed']} → expanded to {len(seed)} sub-seeds")

    # ── Run ID ────────────────────────────────────────────────────────────────
    # The run ID is part of the identifiers in the graph, so a re-run from a
    # seed file keeps it, and writes to a new folder.
    run_id = (args.run_id or seed.get("_run_id")
              or f"run-{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}")
    run_dir = os.path.join(args.output_dir or config["Output"]["outputDir"], run_id)
    if args.seed_file and not args.run_id:
        run_dir = unused_run_dir(run_dir)
    print(f"       runId: {run_id}")
    print(f"       runDir: {run_dir}")
    seed["_run_id"] = run_id   # make available to generators
    # The dates of passwords and logons are relative to this time
    seed.setdefault("_reference_time", int(time.time()))

    # ── Generate graph ────────────────────────────────────────────────────────
    print(f"\n[3/5] Generating graph...")
    t0 = time.time()
    generate_graph(config, seed)
    elapsed = time.time() - t0
    print(f"       Nodes: {len(HYBRID_NODES)}")
    print(f"       Edges: {len(HYBRID_EDGES)}")
    print(f"       Time:  {elapsed:.3f}s")

    # ── Semantic invariant validation ─────────────────────────────────────────
    if not args.no_validate:
        print(f"\n[4/5] Validating semantic invariants...")
        results = validate_graph_invariants()
        all_pass = print_validation_report(results)
        if not all_pass:
            print("  WARNING: Semantic invariant violations detected (see report above)")
    else:
        print(f"\n[4/5] Validation skipped (--no-validate)")

    # ── Write reproducibility bundle ──────────────────────────────────────────
    print(f"\n[5/5] Writing reproducibility bundle...")
    paths = write_reproducibility_bundle(run_id, run_dir, config, seed)
    print_bundle_summary(paths, run_id)

    # ── BloodHound CE export ───────────────────────────────────────────────────
    print(f"\n[+] Exporting to BloodHound CE format...")
    from bloodhound_exporter import export_bloodhound
    bh_zip = export_bloodhound(HYBRID_NODES, HYBRID_EDGES, run_dir, run_id)
    print(f"       Upload this to BloodHound CE: {bh_zip}")

    print(f"Done\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())