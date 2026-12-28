#!/usr/bin/env python3
"""Tests for scripts/make-sbom.py. Standard library only.

Run: python -m unittest scripts.test_make_sbom
or:  python scripts/test_make_sbom.py
"""

import importlib.util
import tempfile
import unittest
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "make_sbom", Path(__file__).with_name("make-sbom.py")
)
make_sbom = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(make_sbom)

LOCK = """\
version = 4

[[package]]
name = "muse-host-agent"
version = "0.18.1"
dependencies = [
 "dup 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)",
 "dup 1.0.0 (git+https://github.com/example/dup#abc123)",
 "plain",
]

[[package]]
name = "dup"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaaa"

[[package]]
name = "dup"
version = "1.0.0"
source = "git+https://github.com/example/dup#abc123"

[[package]]
name = "plain"
version = "2.0.0"
source = "sparse+https://index.crates.io/"
checksum = "bbbb"

[[package]]
name = "local-path"
version = "0.1.0"
"""


def build(version="0.18.1", lock=LOCK):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "Cargo.lock"
        path.write_text(lock, encoding="utf-8")
        return make_sbom.build_sbom(path, version)


class SbomTests(unittest.TestCase):
    def test_same_name_version_different_source_unique_ids(self):
        sbom = build()
        ids = [pkg["SPDXID"] for pkg in sbom["packages"]]
        self.assertEqual(len(ids), len(set(ids)), ids)
        dups = [pkg for pkg in sbom["packages"] if pkg["name"] == "dup"]
        self.assertEqual(len(dups), 2)
        self.assertNotEqual(dups[0]["SPDXID"], dups[1]["SPDXID"])
        # Both dup variants are relationship targets, resolved
        # by the source in the dependency string.
        targets = {
            rel["relatedSpdxElement"]
            for rel in sbom["relationships"]
            if rel["relationshipType"] == "DEPENDS_ON"
        }
        self.assertIn(dups[0]["SPDXID"], targets)
        self.assertIn(dups[1]["SPDXID"], targets)

    def test_download_location_from_source(self):
        sbom = build()
        by_name = {}
        for pkg in sbom["packages"]:
            by_name.setdefault(pkg["name"], []).append(pkg)
        self.assertEqual(
            by_name["muse-host-agent"][0]["downloadLocation"],
            "https://github.com/n3vzery/muse-pc-use",
        )
        locations = sorted(pkg["downloadLocation"] for pkg in by_name["dup"])
        self.assertEqual(
            locations,
            [
                "https://crates.io/crates/dup/1.0.0",
                "https://github.com/example/dup#abc123",
            ],
        )
        self.assertEqual(
            by_name["plain"][0]["downloadLocation"],
            "https://crates.io/crates/plain/2.0.0",
        )
        # No source and not the root: NOASSERTION, never a
        # guessed crates.io URL.
        self.assertEqual(by_name["local-path"][0]["downloadLocation"], "NOASSERTION")

    def test_version_must_match_root_lock_version(self):
        with self.assertRaises(SystemExit):
            build(version="0.18.0")
        with self.assertRaises(SystemExit):
            build(version="9.9.9")
        # The matching version builds and names the document.
        self.assertEqual(build()["name"], "muse-pc-use-0.18.1")

    def test_missing_root_is_an_error(self):
        lock = LOCK.replace('name = "muse-host-agent"', 'name = "other"')
        with self.assertRaises(SystemExit):
            build(lock=lock)

    def test_parse_dependency_shapes(self):
        self.assertEqual(make_sbom.parse_dependency("plain"), ("plain", None, None))
        self.assertEqual(
            make_sbom.parse_dependency("dup 1.0.0"), ("dup", "1.0.0", None)
        )
        self.assertEqual(
            make_sbom.parse_dependency(
                "dup 1.0.0 (git+https://github.com/example/dup#abc123)"
            ),
            ("dup", "1.0.0", "git+https://github.com/example/dup#abc123"),
        )


if __name__ == "__main__":
    unittest.main()
