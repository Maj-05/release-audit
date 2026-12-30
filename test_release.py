import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import warnings
import zipfile

import release_audit as app


def make(*names, method=0, content=b"sample"):
    stream = io.BytesIO()
    with warnings.catch_warnings(), zipfile.ZipFile(stream, "w", method) as archive:
        warnings.simplefilter("ignore", UserWarning)
        for name in names:
            archive.writestr(name, content)
    return stream.getvalue()


class Audit(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name, "test.zip")

    def run_cli(self, data, error=None, *args):
        if data is not None:
            self.path.write_bytes(data)
        proc = subprocess.run([sys.executable, app.__file__, "--json", self.path, *args],
                              capture_output=True, timeout=10)
        self.assertEqual(proc.returncode, int(bool(error)), proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["error"], error)
        self.assertEqual(report["ok"], not error)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        return report

    def test_hash(self):
        data = make("说明.txt", "site/index.html", method=8, content=b"x"*200000)
        digest = hashlib.sha256(data).hexdigest()
        r = self.run_cli(data, None, "--sha256", digest.upper())
        self.assertEqual(r["crc_checked"], 2)
        self.assertTrue(r["match"])
        self.assertFalse(self.run_cli(data, "hash_mismatch", "--sha256", "0"*64)["match"])

    def test_paths(self):
        for name, code in [("../x", "traversal"), ("/a", "absolute"), ("D:a", "drive"),
                           ("con.txt", "device"),
                           ("x//y", "unsafe_name"), ("a/"*65, "depth_limit")]:
            with self.subTest(name=name):
                self.run_cli(make(name), code)
        # ZipInfo converts backslashes on Windows. Patch only the two names.
        for byte in (0, 92):
            data = bytearray(make("a?b"))
            data[31] = data[data.index(b"PK\x01\x02")+47] = byte
            self.run_cli(data, "unsafe_name")

    def test_collisions(self):
        self.run_cli(make("a", "a"), "duplicate")
        self.run_cli(make("A/x", "a/y"), "case_collision")
        self.run_cli(make("a/b", "a"), "type_collision")

    def test_special(self):
        for mode in (0o120777, 0o010600):
            info = zipfile.ZipInfo("special")
            info.external_attr = mode << 16
            self.run_cli(make(info), "special_file")

    def test_damage(self):
        self.run_cli(b"broken", "invalid_zip")
        self.run_cli(make(), "empty_zip")
        r = self.run_cli(make("a", "b").replace(b"sample", b"broken", 1), "bad_crc")
        self.assertEqual((r["entry"], r["crc_checked"]), (1, 0))
        self.run_cli(make("a", method=12), "unsupported_zip")

    def test_limits(self):
        with self.path.open("wb") as stream:
            stream.truncate(app.ARCHIVE+1)
        self.assertIsNone(self.run_cli(None, "archive_limit")["sha256"])
        self.run_cli(make(*map(str, range(10001))), "directory_limit")
        for n, code in [(1, "size_mismatch"), (app.MEMBER+1, "size_limit")]:
            data = bytearray(make("a", method=8, content=b"a"*1000000))
            for pos in (22, data.index(b"PK\x01\x02")+24):
                struct.pack_into("<I", data, pos, n)
            self.run_cli(data, code)

    def test_total(self):
        data = bytearray(make("a", "b", "c", "d", "e", method=8))
        for sig, delta in [(b"PK\x03\x04", 22), (b"PK\x01\x02", 24)]:
            start = 0
            for _ in range(5):
                start = data.index(sig, start)+delta
                struct.pack_into("<I", data, start, app.MEMBER)
        self.run_cli(data, "size_limit")

    def test_extra(self):
        item = zipfile.ZipInfo("file")
        item.extra = struct.pack("<HH", 0x7075, 0)
        self.run_cli(make(item), "unsupported_extra")

    def test_streamed_zip(self):
        class Pipe(io.BytesIO):
            def seek(self, *args):
                raise io.UnsupportedOperation

        pipe = Pipe()
        with zipfile.ZipFile(pipe, "w", 8) as archive:
            archive.writestr("x/", b"")
            archive.writestr("x/a", b"data")
        self.run_cli(pipe.getvalue())

    def test_report(self):
        subprocess.run([sys.executable, Path(app.__file__).with_name("example.py")],
                       cwd=self.path.parent, check=True, timeout=10)
        proc = subprocess.run([sys.executable, app.__file__, "demo.zip"],
                              cwd=self.path.parent, capture_output=True, timeout=10,
                              env=dict(os.environ, PYTHONIOENCODING="cp1252"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("CRC 已通过 2/2", proc.stdout.decode("utf-8"))

    def test_default_schema(self):
        r = self.run_cli(make("private.txt"))
        self.assertEqual(set(r), set("schema version sha256 match entries directory "
                                     "crc_checked entry error ok".split()))
        self.assertEqual(r["schema"], 1)

    def test_exact_members(self):
        data = make("project-1/index.html", "project-1/说明.txt")
        self.run_cli(data, None, "--require", "project-1/index.html",
                     "--require", "project-1/说明.txt", "--require", "project-1/说明.txt",
                     "--forbid", "index.html", "--forbid", "project-1/INDEX.html")
        for name in ("index.html", "project-1/Index.html", "project-1/"):
            self.run_cli(data, "missing_required", "--require", name)
        self.run_cli(make("é"), "missing_required", "--require", "e\u0301")

    def test_directories(self):
        data = make("root/", "root/inner/", content=b"")
        self.run_cli(data, None, "--require", "root/", "--forbid", "root")
        self.run_cli(data, "forbidden_member", "--forbid", "root/")
        self.run_cli(make("root/item"), None, "--forbid", "root/")

    def test_priority_and_privacy(self):
        data = make("private.txt")
        options = ("--require", "missing.txt", "--forbid", "private.txt")
        r = self.run_cli(data, "forbidden_member", *options)
        self.assertEqual(r["crc_checked"], 1)
        self.assertIsNone(r["entry"])
        self.assertNotIn("private.txt", json.dumps(r))
        self.run_cli(data, "hash_mismatch", *options, "--sha256", "0"*64)
        self.run_cli(data.replace(b"sample", b"broken"), "bad_crc", *options)
        p = subprocess.run([sys.executable, app.__file__, self.path, *options],
                           capture_output=True, timeout=10)
        self.assertEqual(p.returncode, 1)
        self.assertNotIn(b"private.txt", p.stdout+p.stderr)

    def test_invalid_rules(self):
        for args in [("--require", ""), ("--require", "../private.txt"),
                     ("--forbid", "C:/private.txt"), ("--require", "a/*.txt"),
                     ("--require", "/a"), ("--forbid", "a//b"),
                     ("--require", "x"*1025), ("--require", "a", "--forbid", "a"),
                     ("--require", "--private.txt")]:
            with self.subTest(args=args):
                p = subprocess.run([sys.executable, app.__file__, "--json", self.path, *args],
                                   capture_output=True, timeout=10)
                self.assertEqual(p.returncode, 2)
                self.assertFalse(p.stdout)
                self.assertNotIn(b"private.txt", p.stderr)

    def test_tree_boundaries(self):
        for name in ("src", "src/", "src-old/a", "src2/a", "x/src/a", "Src/a"):
            with self.subTest(name=name):
                data = make(name, content=b"")
                self.run_cli(data, None, "--forbid-tree", "src/")
                self.run_cli(data, "missing_tree", "--require-tree", "src/")
        for name in ("src/item", "src/sub/item", "src/sub/"):
            data = make(name, content=b"")
            self.run_cli(data, None, "--require-tree", "src/", "--forbid", "src/")
            self.run_cli(data, "forbidden_tree", "--forbid-tree", "src/")
        self.run_cli(make("src/", content=b""), None,
                     "--require", "src/", "--forbid-tree", "src/")

    def test_tree_combinations(self):
        data = make("repo-1/é/模型/a", "repo-1/docs/b")
        self.run_cli(data, None, "--require-tree", "repo-1/", "--require-tree", "repo-1/é/",
                     "--require-tree", "repo-1/é/", "--forbid-tree", "repo-1/e\u0301/",
                     "--forbid-tree", "repo-1/é/tmp/", "--require", "repo-1/docs/b")
        r = self.run_cli(data, "forbidden_tree", "--require-tree", "missing/",
                         "--forbid-tree", "other/", "--forbid-tree", "repo-1/docs/")
        self.assertEqual((r["entry"], r["crc_checked"]), (None, 2))
        self.assertNotIn("repo-1", json.dumps(r))

    def test_tree_priority(self):
        data = make("private/file")
        args = ("--forbid-tree", "private/")
        self.run_cli(data.replace(b"sample", b"broken"), "bad_crc", *args)
        self.run_cli(data, "hash_mismatch", "--sha256", "0"*64, *args)
        self.run_cli(make("private/../a"), "traversal", *args)
        self.path.write_bytes(data)
        p = subprocess.run([sys.executable, app.__file__, self.path, *args],
                           capture_output=True, timeout=10)
        self.assertNotIn(b"private", p.stdout+p.stderr)

    def test_invalid_trees(self):
        options = [("--require-tree", value) for value in
                   ("", "private", "../private/", "private//", "C:/", "/a/", "a\\b/",
                    "*/", "a/"*64, "x"*1023+"/")]
        options += [("--forbid-tree", "private/", "--require-tree", "private/"),
                    ("--forbid-tree", "private/", "--require-tree", "private/sub/"),
                    ("--forbid-tree", "private/", "--require", "private/sub/"),
                    ("--forbid-tree", "private/", "--require", "private/file"),
                    ("--require", "Private/file", "--require-tree", "private/"),
                    ("--require", "private", "--require-tree", "private/sub/")]
        for args in options:
            with self.subTest(args=args):
                p = subprocess.run([sys.executable, app.__file__, "--json", self.path, *args],
                                   capture_output=True, timeout=10)
                self.assertEqual(p.returncode, 2)
                self.assertFalse(p.stdout)
                self.assertNotIn(b"private", p.stderr)

    def test_many_trees(self):
        data = make(*(f"group{i}/a" for i in range(10000)))
        self.run_cli(data, None, *(f"--forbid-tree=tmp{i}/" for i in range(500)))


class Comparison(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.old = Path(tmp.name, "old.zip")
        self.new = Path(tmp.name, "new.zip")

    def cli(self, *flags):
        return subprocess.run([sys.executable, app.__file__, "--compare", self.old,
                               self.new, *flags], capture_output=True, timeout=20)

    def compare(self, old, new, ok=True):
        self.old.write_bytes(old)
        self.new.write_bytes(new)
        p = self.cli("--json")
        self.assertEqual(p.returncode, int(not ok), p.stderr)
        r = json.loads(p.stdout)
        self.assertEqual((r["mode"], r["schema"], r["ok"]), ("compare", 1, ok))
        self.assertEqual(r["diff"] is None, not ok)
        self.assertEqual(set(self.old.parent.iterdir()), {self.old, self.new})
        return r

    def test_repacked(self):
        a = make("z", "a")
        b = make("a", "z", method=8)
        for other in (a, b):
            r = self.compare(a, other)
            self.assertEqual(r["diff"], dict(added=[], removed=[], changed=[]))
            self.assertEqual(r["new"]["sha256"], hashlib.sha256(other).hexdigest())
            self.assertEqual(r["old"]["crc_checked"], 2)

    def test_changed(self):
        for content in (b"SAMPLE", b"longer sample"):
            r = self.compare(make("remove", "same"), make("same", "add", content=content))
            self.assertEqual(r["diff"], dict(added=["add"], removed=["remove"],
                                            changed=["same"]))
        p = self.cli()
        self.assertEqual(p.returncode, 0)
        for text in ("新增 1", "删除 1", "变更 1", "'same'", "CRC-32"):
            self.assertIn(text, p.stdout.decode("utf8"))

    def test_explicit_directories_and_unicode(self):
        old = make("a/", "a/x", "é", "模型/", content=b"")
        new = make("a/x", "e\u0301", "模型", "Z", content=b"")
        r = self.compare(old, new)
        self.assertEqual(r["diff"], dict(added=["Z", "e\u0301", "模型"],
                                        removed=["a/", "é", "模型/"], changed=[]))

    def test_no_partial_results(self):
        valid = make("private")
        for bad, code in [(valid.replace(b"sample", b"broken"), "bad_crc"),
                          (make("../unsafe"), "traversal"), (b"x", "invalid_zip"),
                          (make("A", "a"), "case_collision"),
                          (make(*map(str, range(10001))), "directory_limit")]:
            for side in ("old", "new"):
                r = self.compare(bad if side == "old" else valid,
                                 bad if side == "new" else valid, False)
                self.assertEqual(r[side]["error"], code)
                self.assertNotIn("private", json.dumps(r))
        self.assertNotIn(b"private", self.cli().stdout)
        r = self.compare(b"x", b"y", False)
        self.assertFalse(r["old"]["ok"] or r["new"]["ok"])

    def test_mode_exclusions(self):
        for flag in ("--require", "--forbid", "--require-tree", "--forbid-tree",
                     "--compare", "--sha256"):
            p = self.cli("--json", flag, "x/")
            self.assertEqual((p.returncode, p.stdout), (2, b""))
