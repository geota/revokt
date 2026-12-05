# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
"""The README's code blocks against the sources the build compiles (#395).

A README block marked `<!-- snippet: <path>#<region> -->` on the line before its opening fence must equal the lines
between `// region <region>` and `// endregion <region>` in that file, dedented. The files are consumer sources the
build compiles against the published artifacts (kotlin-consumer) or on project dependencies (android-minified), so a
README block that no longer compiles, or that drifts from the compiled code, fails here. Every region in a named file
is used by the README, and every `dev.revokt:` artifact and seed jar the README names is one the BOM aligns, or a
channel's seed.

Run: python3 -I -m unittest discover -s .github/scripts -p 'test_*.py' (ci.yml static, which runs on documentation-only
PRs too). Standard library only.
"""
import re
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
README = ROOT / "README.md"

MARKER = re.compile(r"^<!-- snippet: (?P<path>[^#\s]+)#(?P<region>[\w-]+) -->$")
FENCE = re.compile(r"^```")
REGION = re.compile(r"^\s*// region (?P<name>[\w-]+)\s*$")
ENDREGION = re.compile(r"^\s*// endregion (?P<name>[\w-]+)\s*$")
COORDINATE = re.compile(r"dev\.revokt:(?P<artifact>revokt-[a-z0-9-]*[a-z0-9])")
SEED_JAR = re.compile(r"\b(?P<artifact>revokt-seed-[a-z0-9]+)-<date>\.jar")


def readme_lines():
    return README.read_text(encoding="utf-8").splitlines()


def marked_blocks(lines):
    """(path, region, block lines, README line number) for each marker, the block being the fence right after it."""
    blocks = []
    for i, line in enumerate(lines):
        m = MARKER.match(line)
        if not m:
            continue
        if i + 1 >= len(lines) or not FENCE.match(lines[i + 1]):
            raise AssertionError(f"README.md:{i + 1}: a snippet marker is not followed by an opening fence")
        end = next((j for j in range(i + 2, len(lines)) if FENCE.match(lines[j])), None)
        if end is None:
            raise AssertionError(f"README.md:{i + 2}: the block after the snippet marker is never closed")
        blocks.append((m["path"], m["region"], lines[i + 2:end], i + 1))
    return blocks


def regions(path):
    """{name: dedented lines} for every region in path; a region must close, under its own name, and not nest."""
    found, name, body = {}, None, []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        start, end = REGION.match(line), ENDREGION.match(line)
        if start:
            if name is not None:
                raise AssertionError(f"{path}:{n}: region {start['name']} opens inside region {name}")
            name, body = start["name"], []
        elif end:
            if end["name"] != name:
                raise AssertionError(f"{path}:{n}: endregion {end['name']} closes {name or 'no region'}")
            if name in found:
                raise AssertionError(f"{path}:{n}: region {name} appears twice")
            found[name] = textwrap.dedent("\n".join(body)).splitlines()
            name = None
        elif name is not None:
            body.append(line)
    if name is not None:
        raise AssertionError(f"{path}: region {name} never closes")
    return found


def bom_artifacts():
    """The artifact ids revokt-bom constrains: its project(":x") and "dev.revokt:x:<version>" entries."""
    text = (ROOT / "revokt-bom" / "build.gradle.kts").read_text(encoding="utf-8")
    ids = set(re.findall(r'project\(":(revokt-[a-z0-9-]+)"\)', text))
    ids |= set(re.findall(r'"dev\.revokt:(revokt-[a-z0-9-]+):', text))
    return ids | {"revokt-bom"}


def seed_artifacts():
    """revokt-seed-<channel> for each CrliteChannel entry (spec §3: the data artifacts, outside the BOM)."""
    source = next((ROOT / "revokt-engine" / "src").rglob("CrliteChannel.kt")).read_text(encoding="utf-8")
    body = re.search(r"enum class CrliteChannel[^{]*\{(?P<body>[^}]*)\}", source)["body"]
    channels = re.findall(r"^\s*([A-Z][A-Z0-9_]*)\s*[,;(]?", body, re.MULTILINE)
    return {f"revokt-seed-{c.lower()}" for c in channels}


class ReadmeSnippetTest(unittest.TestCase):
    def test_the_readme_marks_the_quickstarts(self):
        names = {(path, region) for path, region, _, _ in marked_blocks(readme_lines())}
        self.assertGreaterEqual(len(names), 4, "the quickstart markers are gone from README.md")

    def test_each_marked_block_equals_its_compiled_region(self):
        for path, region, block, line in marked_blocks(readme_lines()):
            with self.subTest(snippet=f"{path}#{region}"):
                source = ROOT / path
                self.assertTrue(source.is_file(), f"README.md:{line}: {path} does not exist")
                found = regions(source)
                self.assertIn(region, found, f"README.md:{line}: {path} has no region {region}")
                self.assertEqual(
                    found[region], block,
                    f"README.md:{line}: the block differs from {path}#{region}; edit the source, compile it, and "
                    "copy the region into the README")

    def test_every_region_in_a_named_file_is_in_the_readme(self):
        used = {}
        for path, region, _, _ in marked_blocks(readme_lines()):
            used.setdefault(path, []).append(region)
        for path, names in used.items():
            with self.subTest(path=path):
                self.assertEqual(len(names), len(set(names)), f"a region of {path} is in README.md twice")
                self.assertEqual(sorted(regions(ROOT / path)), sorted(names), f"{path} has a region README.md lacks")

    def test_every_artifact_the_readme_names_is_published(self):
        known = bom_artifacts() | seed_artifacts()
        text = README.read_text(encoding="utf-8")
        named = {m["artifact"] for m in COORDINATE.finditer(text)}
        seeds = {m["artifact"] for m in SEED_JAR.finditer(text)}
        self.assertTrue(named, "README.md names no dev.revokt artifact")
        self.assertTrue(seeds, "README.md adds no seed jar beside a binding (spec §13 item 5)")
        named |= seeds
        self.assertFalse(named - known, "README.md names artifacts neither the BOM nor a seed channel has")


class HelperTest(unittest.TestCase):
    def test_regions_dedent_and_refuse_a_mismatched_end(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            ok = Path(d) / "ok.kt"
            ok.write_text("fun f() {\n    // region a\n    val x = 1\n        .inc()\n    // endregion a\n}\n")
            self.assertEqual(regions(ok), {"a": ["val x = 1", "    .inc()"]})
            bad = Path(d) / "bad.kt"
            bad.write_text("// region a\nx\n// endregion b\n")
            with self.assertRaises(AssertionError):
                regions(bad)

    def test_a_marker_needs_a_closed_fence(self):
        with self.assertRaises(AssertionError):
            marked_blocks(["<!-- snippet: a.kt#a -->", "```kotlin", "x"])
        with self.assertRaises(AssertionError):
            marked_blocks(["<!-- snippet: a.kt#a -->", "text"])
        self.assertEqual(marked_blocks(["<!-- snippet: a.kt#a -->", "```kotlin", "x", "```"]),
                         [("a.kt", "a", ["x"], 1)])


if __name__ == "__main__":
    unittest.main()
