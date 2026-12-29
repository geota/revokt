# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
"""Tests of tools/distrust_history.py: the dated roots that left certdata.txt, over a small repository made here."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[2] / "tools" / "distrust_history.py"
COMMITTED = Path(__file__).resolve().parents[2] / "data" / "denylist" / "distrust-history.json"


def tlv(tag, body):
    if len(body) < 0x80:
        return bytes([tag, len(body)]) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + body


def spki(name):
    return tlv(0x30, tlv(0x03, name.encode() * 60))


def certificate(name):
    tbs = tlv(0xA0, tlv(0x02, b"\x02")) + tlv(0x02, b"\x01") + tlv(0x30, b"") * 4 + spki(name)
    return tlv(0x30, tlv(0x30, tbs) + tlv(0x30, b"") + tlv(0x03, b"\x00"))


def octal(data):
    return "".join(f"\\{b:03o}" for b in data) + "\n"


def certdata(**roots):
    out = "# A list.\nBEGINDATA\n"
    for name, date in roots.items():
        out += (f'CKA_CLASS CK_OBJECT_CLASS CKO_CERTIFICATE\nCKA_LABEL UTF8 "{name}"\n'
                f"CKA_VALUE MULTILINE_OCTAL\n{octal(certificate(name))}END\n")
        value = f"MULTILINE_OCTAL\n{octal(date.encode())}END" if date else "CK_BBOOL CK_FALSE"
        out += f"CKA_NSS_SERVER_DISTRUST_AFTER {value}\n"
    return out


class HistoryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name) / "nss"
        (self.repo / "lib/ckfw/builtins").mkdir(parents=True)
        self.git("init", "-q")

    def git(self, *args):
        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        for who in ("AUTHOR", "COMMITTER"):
            env.update({f"GIT_{who}_NAME": "test", f"GIT_{who}_EMAIL": "test@example.invalid"})
        return subprocess.run(["git", "-C", str(self.repo), *args], check=True, capture_output=True, text=True, env=env).stdout

    def commit(self, text):
        (self.repo / "lib/ckfw/builtins/certdata.txt").write_text(text)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "a list")
        return self.git("rev-parse", "HEAD").strip()

    def run_tool(self, *args):
        return subprocess.run([sys.executable, "-I", str(TOOL), "--nss", str(self.repo), *args],
                              capture_output=True, text=True, check=False)

    def test_each_departed_root_has_its_last_date_and_the_last_commit_that_held_it(self):
        self.commit(certdata(A="", B="241130235959Z", C="250101000000Z"))
        held = self.commit(certdata(A="", B="241201000000Z", C="250101000000Z"))
        left = self.commit(certdata(A="", C="250101000000Z"))
        self.commit(certdata(A="", C="250101000000Z", D=""))
        out = self.run_tool()
        self.assertEqual(out.returncode, 0, out.stderr)
        expected = [{"spkiSha256": hashlib.sha256(spki("B")).hexdigest(), "distrustAfter": 1733011200, "nssCommit": held,
                     "reason": f"B: left certdata.txt in {left[:12]}"}]
        self.assertEqual(json.loads(out.stdout), expected)
        file = Path(self.tmp.name) / "history.json"
        file.write_text(json.dumps({"departed": expected, "corrections": []}))
        self.assertEqual(self.run_tool("--check", str(file)).returncode, 0)
        file.write_text(json.dumps({"departed": [], "corrections": []}))
        out = self.run_tool("--check", str(file))
        self.assertEqual(out.returncode, 1)
        self.assertIn("missing in", out.stderr)

    def test_a_date_nss_withdrew_before_the_root_left_is_not_brought_back(self):
        self.commit(certdata(A="", B="241130235959Z"))
        self.commit(certdata(A="", B=""))
        self.commit(certdata(A=""))
        self.commit(certdata(A="", C=""))
        out = self.run_tool()
        self.assertEqual((out.returncode, json.loads(out.stdout)), (0, []), out.stderr)

    def test_a_date_of_another_form_fails(self):
        self.commit(certdata(A="20241130235959Z"))
        self.commit(certdata(A=""))
        self.assertIn("is not YYMMDDHHMMSSZ", self.run_tool().stderr)

    def test_each_entry_of_the_committed_history_is_whole_and_in_order(self):
        departed = json.loads(COMMITTED.read_text())["departed"]
        keys = [e["spkiSha256"] for e in departed]
        self.assertEqual(keys, sorted(set(keys)))
        for entry in departed:
            self.assertEqual(sorted(entry), ["distrustAfter", "nssCommit", "reason", "spkiSha256"])


if __name__ == "__main__":
    unittest.main()
