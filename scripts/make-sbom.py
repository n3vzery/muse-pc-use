#!/usr/bin/env python3
"""Generate an SPDX 2.3 JSON SBOM from agent/Cargo.lock.

Standard library only, no new dependencies. Cargo.lock carries
name, version, source and checksum per package but no license,
so dependency licenses are NOASSERTION (honest, not guessed);
the root package is MIT from agent/Cargo.toml.

Usage:
    python scripts/make-sbom.py --version 0.18.1 \
        --lock agent/Cargo.lock --out dist/muse-pc-use-0.18.1.spdx.json

--version must match the root package version in the lock
file; a mismatch is an error, never a mislabeled SBOM.
"""

import argparse
import datetime
import hashlib
import json
import re
import sys
import tomllib
from pathlib import Path


def spdx_id(name: str, version: str, index: int) -> str:
    clean = re.sub(r"[^A-Za-z0-9.-]", "-", f"{name}-{version}")
    return f"SPDXRef-Package-{clean}-{index}"


def parse_dependency(text: str) -> tuple[str, str | None, str | None]:
    # Cargo.lock dependency strings: "name", "name version" or
    # "name version (source)". The source disambiguates two
    # packages with the same name and version from different
    # registries or git revisions.
    source = None
    if text.endswith(")") and " (" in text:
        text, _, source = text.rpartition(" (")
        source = source[:-1]
    parts = text.split()
    if len(parts) >= 2:
        return parts[0], parts[1], source
    return parts[0], None, source


def download_location(name: str, version: str, source: str | None, is_root: bool) -> str:
    """SPDX downloadLocation from the Cargo.lock source field.

    Registry and sparse-index sources are crates.io packages.
    A git source keeps its repository URL and revision. A
    path or unknown source is NOASSERTION, never a guessed
    crates.io URL for a package that did not come from there.
    """
    if is_root:
        return "https://github.com/n3vzery/muse-pc-use"
    if not source:
        return "NOASSERTION"
    if source.startswith(("registry+", "sparse+")):
        return f"https://crates.io/crates/{name}/{version}"
    if source.startswith("git+"):
        return source[len("git+"):]
    return "NOASSERTION"


def build_sbom(lock_path: Path, version: str) -> dict:
    lock_bytes = lock_path.read_bytes()
    lock = tomllib.loads(lock_bytes.decode("utf-8"))
    packages = lock.get("package", [])
    if not packages:
        raise SystemExit(f"no packages in {lock_path}")

    roots = [pkg for pkg in packages if pkg["name"] == "muse-host-agent"]
    if len(roots) != 1:
        raise SystemExit(
            f"expected exactly one muse-host-agent root package in {lock_path}, "
            f"found {len(roots)}"
        )
    root_version = roots[0]["version"]
    if version != root_version:
        raise SystemExit(
            f"--version {version} does not match root package version "
            f"{root_version} in {lock_path}"
        )

    # Keyed by name, version, source and checksum: the same
    # name and version can legitimately appear twice from
    # different sources, and each occurrence needs its own
    # SPDXID. The index in the id keeps ids unique regardless.
    ids: dict[tuple[str, str, str, str], str] = {}
    by_name_version: dict[tuple[str, str], list[tuple[str, str, str, str]]] = {}
    by_name: dict[str, list[tuple[str, str, str, str]]] = {}
    for index, package in enumerate(packages):
        key = (
            package["name"],
            package["version"],
            package.get("source", ""),
            package.get("checksum", ""),
        )
        ids[key] = spdx_id(package["name"], package["version"], index)
        by_name_version.setdefault((package["name"], package["version"]), []).append(key)
        by_name.setdefault(package["name"], []).append(key)

    def resolve(
        name: str, dep_version: str | None, dep_source: str | None
    ) -> str | None:
        if dep_version:
            candidates = by_name_version.get((name, dep_version), [])
            if dep_source:
                candidates = [k for k in candidates if k[2] == dep_source]
            if len(candidates) == 1:
                return ids[candidates[0]]
            return None
        candidates = by_name.get(name, [])
        if len(candidates) == 1:
            return ids[candidates[0]]
        return None

    spdx_packages = []
    relationships = []
    root_id = None
    for package in packages:
        name = package["name"]
        pkg_version = package["version"]
        source = package.get("source", "")
        key = (name, pkg_version, source, package.get("checksum", ""))
        is_root = name == "muse-host-agent"
        if is_root:
            root_id = ids[key]
        entry = {
            "name": name,
            "SPDXID": ids[key],
            "versionInfo": pkg_version,
            "downloadLocation": download_location(
                name, pkg_version, source or None, is_root
            ),
            "filesAnalyzed": False,
            "supplier": "NOASSERTION",
            "licenseConcluded": "MIT" if is_root else "NOASSERTION",
            "licenseDeclared": "MIT" if is_root else "NOASSERTION",
            "copyrightText": "NOASSERTION",
        }
        if is_root or source.startswith(("registry+", "sparse+")):
            entry["externalRefs"] = [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": f"pkg:cargo/{name}@{pkg_version}",
                }
            ]
        elif source.startswith("git+"):
            entry["externalRefs"] = [
                {
                    "referenceCategory": "OTHER",
                    "referenceType": "vcs",
                    "referenceLocator": source[len("git+"):],
                }
            ]
        checksum = package.get("checksum")
        if checksum:
            entry["checksums"] = [
                {"algorithm": "SHA256", "checksumValue": checksum}
            ]
        spdx_packages.append(entry)
        for dep in package.get("dependencies", []):
            dep_name, dep_version, dep_source = parse_dependency(dep)
            target = resolve(dep_name, dep_version, dep_source)
            if target:
                relationships.append(
                    {
                        "spdxElementId": ids[key],
                        "relationshipType": "DEPENDS_ON",
                        "relatedSpdxElement": target,
                    }
                )

    if root_id:
        relationships.insert(
            0,
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": root_id,
            },
        )

    lock_hash = hashlib.sha256(lock_bytes).hexdigest()[:16]
    created = datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"muse-pc-use-{version}",
        "documentNamespace": (
            f"https://github.com/n3vzery/muse-pc-use/sbom/{version}-{lock_hash}"
        ),
        "creationInfo": {
            "created": created,
            "creators": ["Tool: muse-pc-use scripts/make-sbom.py"],
        },
        "packages": spdx_packages,
        "relationships": relationships,
        "comment": (
            "Generated from agent/Cargo.lock. Dependency licenses are "
            "NOASSERTION because Cargo.lock does not carry them."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", default="agent/Cargo.lock")
    parser.add_argument("--version", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    sbom = build_sbom(Path(args.lock), args.version)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    print(
        f"sbom: {out} packages={len(sbom['packages'])} "
        f"relationships={len(sbom['relationships'])}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
