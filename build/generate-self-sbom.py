#!/usr/bin/env python3
"""
Generates a deterministic CycloneDX 1.5 Self-SBOM for DepRisk (S58, ADR 0057).
Zero external dependencies (Python 3 stdlib only).

Documents:
  - Root application: pkg:nuget/DepRisk.Cli@<version> (Apache-2.0)
  - 0 external NuGet product dependencies (4 internal .NET 10 assemblies)
  - All pinned Rust crates from analyzers/reach/Cargo.lock (pkg:cargo/<name>@<version>)
  - Formally verified Ada/SPARK kernel (kernel/spark/, deprisk-kernel)
"""

import argparse
import json
import pathlib
import re
import sys


def read_version(repo_root: pathlib.Path) -> str:
    props = (repo_root / "Directory.Build.props").read_text(encoding="utf-8")
    m = re.search(r"<VersionPrefix>([^<]+)</VersionPrefix>", props)
    if not m:
        raise SystemExit("Could not find <VersionPrefix> in Directory.Build.props")
    return m.group(1).strip()


def parse_cargo_lock(lock_path: pathlib.Path) -> list[dict]:
    packages: list[dict] = []
    current: dict | None = None
    in_deps = False

    for raw in lock_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line == "[[package]]":
            current = {"name": None, "version": None, "source": None, "dependencies": []}
            packages.append(current)
            in_deps = False
            continue
        if line.startswith("[") and line.endswith("]"):
            in_deps = False
            continue
        if current is None:
            continue

        if in_deps:
            for m in re.finditer(r'"([^"]+)"', line):
                dep_name = m.group(1).split()[0]
                current["dependencies"].append(dep_name)
            if "]" in line:
                in_deps = False
            continue

        for field in ("name", "version", "source"):
            m = re.match(rf'^{field}\s*=\s*"([^"]*)"$', line)
            if m:
                current[field] = m.group(1)
        if line.startswith("dependencies") and "=" in line:
            rhs = line.split("=", 1)[1].strip()
            if rhs.startswith("["):
                for m in re.finditer(r'"([^"]+)"', rhs):
                    dep_name = m.group(1).split()[0]
                    current["dependencies"].append(dep_name)
                if "]" not in rhs:
                    in_deps = True

    return packages


def generate_sbom(repo_root: pathlib.Path, version: str) -> dict:
    cargo_packages = parse_cargo_lock(repo_root / "analyzers" / "reach" / "Cargo.lock")
    root_ref = f"pkg:nuget/DepRisk.Cli@{version}"

    components: list[dict] = []
    direct_cargo_refs: list[str] = []
    external_by_name: dict[str, list[str]] = {}

    # 1. External Rust crates from Cargo.lock
    external_crates = [
        p for p in cargo_packages
        if p["name"] and p["version"] and p["source"]
    ]
    external_crates.sort(key=lambda p: (p["name"].lower(), p["version"]))

    seen: set[str] = set()
    for p in external_crates:
        ref = f"pkg:cargo/{p['name']}@{p['version']}"
        if ref in seen:
            continue
        seen.add(ref)
        external_by_name.setdefault(p["name"], []).append(ref)
        components.append({
            "bom-ref": ref,
            "type": "library",
            "name": p["name"],
            "version": p["version"],
            "purl": ref,
        })

    # Identify direct dependencies of deprisk-reach root crate
    for p in cargo_packages:
        if p["name"] == "deprisk-reach" and not p["source"]:
            for dep in sorted(set(p["dependencies"])):
                for ref in external_by_name.get(dep, []):
                    direct_cargo_refs.append(ref)

    # 2. Internal components (Ada/SPARK kernel — zero external dependencies)
    kernel_ref = f"urn:deprisk:component:deprisk-kernel@{version}"
    components.append({
        "bom-ref": kernel_ref,
        "type": "application",
        "name": "deprisk-kernel",
        "version": version,
        "description": "Formally verified Ada/SPARK remediation plan verification kernel (P1-P6, GNATprove)",
        "licenses": [{"license": {"id": "Apache-2.0"}}],
    })

    # Build deterministic dependency graph
    dep_entries = [
        {
            "ref": root_ref,
            "dependsOn": sorted(set(direct_cargo_refs + [kernel_ref])),
        }
    ]

    for p in external_crates:
        ref = f"pkg:cargo/{p['name']}@{p['version']}"
        child_refs = []
        for dep in sorted(set(p["dependencies"])):
            child_refs.extend(external_by_name.get(dep, []))
        dep_entries.append({
            "ref": ref,
            "dependsOn": sorted(set(child_refs)),
        })

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "bom-ref": root_ref,
                "type": "application",
                "name": "DepRisk.Cli",
                "version": version,
                "purl": root_ref,
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "description": "Offline reachability-aware dependency vulnerability triage and formally verified remediation planning CLI (0 external NuGet product dependencies)",
            },
            "properties": [
                {"name": "deprisk:nuget-product-dependencies", "value": "0"},
                {"name": "deprisk:rust-analyzer-unsafe-code", "value": "forbidden"},
                {"name": "deprisk:spark-kernel-properties", "value": "P1-P6"},
            ],
        },
        "components": components,
        "dependencies": dep_entries,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate deterministic CycloneDX 1.5 Self-SBOM for DepRisk.")
    parser.add_argument("--repo", default=".", help="Path to repository root")
    parser.add_argument("--version", default="", help="Override version (defaults to Directory.Build.props)")
    parser.add_argument("--out", required=True, help="Output .cdx.json path")
    args = parser.parse_args()

    repo_root = pathlib.Path(args.repo).resolve()
    version = args.version.lstrip("v") if args.version else read_version(repo_root)
    sbom = generate_sbom(repo_root, version)

    out_path = pathlib.Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    print(f"Generated DepRisk Self-SBOM ({version}): {len(sbom['components'])} components -> {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
