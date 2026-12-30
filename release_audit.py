"""Release Audit — offline, strict classic ZIP checks."""
import argparse
import hashlib
import json
import os
import re
import stat
import struct
import sys
import unicodedata
import zlib

VERSION = "0.4.0"
MIB = 1 << 20
ARCHIVE, MEMBER, TOTAL = 128*MIB, 128*MIB, 512*MIB
COUNT, DIRECTORY, BLOCK = 10000, 8*MIB, 65536


class Issue(Exception):
    pass


def require(ok, code="invalid_zip"):
    if not ok:
        raise Issue(code)


def check_name(name, seen):
    require(not re.match("[A-Za-z]:", name), "drive")
    require(not name.startswith(("/", "\\")), "absolute")
    require(not any(unicodedata.category(c) in ("Cc", "Cf") or c in '\\:*?"<>|'
                    for c in name), "unsafe_name")
    parts = name.removesuffix("/").split("/")
    require(len(parts) <= 64, "depth_limit")
    node = seen
    for i, part in enumerate(parts):
        require(part != "..", "traversal")
        require(part and not part.endswith((" ", ".")), "unsafe_name")
        require(not re.fullmatch(r"CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³]",
                                 part.split(".")[0].rstrip().upper()), "device")
        children = {}
        key = unicodedata.normalize("NFC", part.casefold())
        explicit = i == len(parts)-1
        folder = not explicit or name.endswith("/")
        if key in node:
            old, was_dir, declared, children = node[key]
            require(old == part, "case_collision")
            require(folder == was_dir, "type_collision")
            require(not (explicit and declared), "duplicate")
            explicit |= declared
        node[key] = part, folder, explicit, children
        node = children


def check_extra(data, pos, length):
    end = pos + length
    while pos < end:
        tag, size = struct.unpack_from("<HH", data, pos)
        pos += 4 + size
        require(pos <= end)
        # Accept timestamp and UID/GID metadata only. Reject alternate names.
        require(tag in (0x5455, 0x7875, 0x000a), "unsupported_extra")


def ancestors(name):
    """Yield only strict ancestors, including their trailing slash."""
    for i, char in enumerate(name):
        if char == "/" and i + 1 < len(name):
            yield name[:i+1]


def directory(data, report, targets, trees, manifest):
    end = data.rfind(b"PK\x05\x06", max(0, len(data)-65557))
    require(end >= 0)
    disk, start, n, count, size, offset, comment = struct.unpack_from("<4H2IH", data, end+4)
    require(end+22+comment == len(data) and offset+size == end)
    require(not disk and not start and count == n, "unsupported_zip")
    require(count <= COUNT and size <= DIRECTORY, "directory_limit")
    require(count, "empty_zip")
    report["entries"] = count
    seen, items = {}, []
    total = cursor = 0
    pos = offset
    for index in range(1, count+1):
        report["entry"] = index
        fields = struct.unpack_from("<4s6H3I5H2I", data, pos)
        sig, host, ver, flags, method, _, _, crc, packed, length = fields[:10]
        names, extra, note, volume, _, attr, local = fields[10:]
        require(sig == b"PK\x01\x02" and not volume)
        require(ver <= 20 and method in (0, 8) and not flags & ~0x80e, "unsupported_zip")
        require(names <= 1024, "name_limit")
        raw = data[pos+46:pos+46+names]
        check_extra(data, pos+46+names, extra)
        pos += 46+names+extra+note
        require(pos <= end)
        name = raw.decode("utf8" if flags & 2048 else "cp437")
        check_name(name, seen)
        targets.discard(name)
        if trees:
            trees.difference_update(ancestors(name))
        kind = stat.S_IFMT(attr >> 16)
        folder = name.endswith("/")
        require(kind in (0, stat.S_IFDIR if folder else stat.S_IFREG)
                and not attr & 0x408 and (folder or not attr & 16), "special_file")
        require(not folder or not length)
        total += length
        require(length <= MEMBER and total <= TOTAL, "size_limit")
        require(method or packed == length)
        require(local == cursor, "layout")
        header = struct.unpack_from("<4s5H3I2H", data, local)
        require(header[0] == b"PK\x03\x04" and header[1:4] == fields[2:5])
        require(header[-2] == names and data[local+30:local+30+names] == raw)
        begin = local+30+names+header[-1]
        check_extra(data, local+30+names, header[-1])
        cursor = begin+packed
        values = (crc, packed, length)
        if flags & 8:
            require(header[6:9] in ((0, 0, 0), values))
            if data[cursor:cursor+4] == b"PK\x07\x08":
                cursor += 4
            require(struct.unpack_from("<3I", data, cursor) == values)
            cursor += 12
        else:
            require(header[6:9] == values)
        require(cursor <= offset)
        if manifest is not None:
            manifest[name] = (length, crc)
        items.append((begin, packed, length, method, crc))
    require(pos == end and cursor == offset, "layout")
    report.update(directory="passed", entry=None)
    return items


def verify(data, begin, packed, remaining, method, expected):
    decoder = zlib.decompressobj(-15) if method else None
    crc = 0
    stop = begin+packed
    for pos in range(begin, stop, BLOCK):
        chunk = data[pos:min(stop, pos+BLOCK)]
        while chunk:
            if decoder:
                output = decoder.decompress(chunk, min(BLOCK, remaining+1))
                require(not decoder.unused_data)
                chunk = decoder.unconsumed_tail
            else:
                output, chunk = chunk, b""
            remaining -= len(output)
            require(remaining >= 0, "size_mismatch")
            crc = zlib.crc32(output, crc)
    require(not remaining and (not decoder or decoder.eof), "size_mismatch")
    require(crc == expected, "bad_crc")


def audit(path, expected, required=(), forbidden=(), required_trees=(), forbidden_trees=(),
          *, manifest=None):
    result = dict(schema=1, version=VERSION, sha256=None, match=None, entries=None,
                  directory="incomplete", crc_checked=0, entry=None, error=None)
    try:
        info = os.lstat(path)
        require(stat.S_ISREG(info.st_mode), "regular_file_required")
        require(info.st_size <= ARCHIVE, "archive_limit")
        with open(path, "rb", opener=lambda p, f: os.open(
                p, f | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))) as stream:
            require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "regular_file_required")
            data = stream.read(ARCHIVE+1)
        require(len(data) <= ARCHIVE, "archive_limit")
        result["sha256"] = hashlib.sha256(data).hexdigest()
        if expected:
            result["match"] = result["sha256"] == expected.lower()
        # Track only requested paths. Never expose archive names in reports.
        absent = set(required).union(forbidden)
        empty = set(required_trees).union(forbidden_trees)
        for index, item in enumerate(directory(data, result, absent, empty, manifest), 1):
            result["entry"] = index
            verify(data, *item)
            result["crc_checked"] += 1
        result["entry"] = None
        require(result["match"] is not False, "hash_mismatch")
        require(absent.issuperset(forbidden), "forbidden_member")
        require(empty.issuperset(forbidden_trees), "forbidden_tree")
        require(absent.isdisjoint(required), "missing_required")
        require(empty.isdisjoint(required_trees), "missing_tree")
    except Issue as exc:
        result["error"] = str(exc)
    except (struct.error, UnicodeError, zlib.error):
        result["error"] = "invalid_zip"
    except OSError:
        result["error"] = "io_error"
    result["ok"] = result["error"] is None
    return result


def compare(old_path, new_path):
    """Keep only name, uncompressed size and CRC between sequential audits."""
    old, new = {}, {}
    before = audit(old_path, None, manifest=old)
    after = audit(new_path, None, manifest=new)
    ok = before["ok"] and after["ok"]
    diff = None
    if ok:
        diff = dict(added=sorted(new.keys() - old.keys()),
                    removed=sorted(old.keys() - new.keys()),
                    changed=sorted(k for k in old.keys() & new.keys() if old[k] != new[k]))
    return dict(mode="compare", schema=1, version=VERSION, ok=ok,
                old=before, new=after, diff=diff)


def print_comparison(report):
    if not report["ok"]:
        print("校验失败，未生成差异清单")
        for side, label in (("old", "旧包"), ("new", "新包")):
            print(label, report[side]["error"] or "通过")
        return
    print("按未压缩大小和 CRC-32 比较，仅提供变更线索，不能证明内容相同或安全")
    for key, label in (("added", "新增"), ("removed", "删除"), ("changed", "变更")):
        names = report["diff"][key]
        print(label, len(names))
        for name in names:
            print(" ", repr(name))


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse may echo an unrecognized argument, including a private path.
        if any(
                arg.startswith(("--r", "--f")) for arg in sys.argv[1:]):
            message = "invalid arguments: check ZIP, SHA-256 and member paths (--help)"
        super().error(message)


def validate_members(parser, required, forbidden, required_trees, forbidden_trees):
    trees = required_trees + forbidden_trees
    if len(required) + len(forbidden) + len(trees) > COUNT:
        parser.exit(2, "too many assertions\n")
    try:
        for name in required + forbidden + trees:
            # A legacy CP437 name may be longer when re-encoded as UTF-8.
            require(len(name) <= 1024, "name_limit")
            if len(name.encode("utf-8")) > 1024:
                name.encode("cp437")
            check_name(name, {})
        for root in trees:
            require(root.endswith("/") and root.count("/") < 64, "invalid_tree")
            # Leave room for at least one byte of descendant name.
            if len(root.encode("utf-8")) >= 1024:
                require(len(root.encode("cp437")) < 1024, "name_limit")
    except (Issue, UnicodeError):
        parser.exit(2, "invalid member path\n")
    if not set(required).isdisjoint(forbidden):
        parser.exit(2, "conflicting assertions\n")

    if trees:
        blocked = set(forbidden_trees)
        mandatory = set(required).union(required_trees)
        if blocked.intersection(required_trees) or any(
                not blocked.isdisjoint(ancestors(name)) for name in mandatory):
            parser.exit(2, "conflicting assertions\n")
        # A required tree needs a directory, even without a directory record.
        seen = {}
        try:
            for name in mandatory:
                check_name(name, seen)
        except Issue:
            parser.exit(2, "incompatible required paths\n")


def main():
    if not sys.stdout.isatty():
        sys.stdout.reconfigure(encoding="utf-8")
    parser = Parser(description="离线检查 ZIP 发布包或比较两版清单")
    parser.add_argument("zip")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--compare", metavar="OLD", action="append",
                        help="比较旧包 OLD 与位置参数指定的新包，输出变动条目名")
    parser.add_argument("--sha256", metavar="HEX")
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("--require", metavar="PATH", action="append", default=[],
                        help="必须存在的精确条目，可重复，目录以 / 结尾")
    parser.add_argument("--forbid", metavar="PATH", action="append", default=[],
                        help="禁止存在的精确条目，可重复，不递归")
    parser.add_argument("--require-tree", metavar="DIR/", action="append", default=[],
                        help="目录下必须有后代条目，可重复")
    parser.add_argument("--forbid-tree", metavar="DIR/", action="append", default=[],
                        help="目录下不得有后代条目，可重复")
    args = parser.parse_args()
    if args.compare:
        if (len(args.compare) != 1 or args.sha256 is not None or args.require
                or args.forbid or args.require_tree or args.forbid_tree):
            parser.exit(2, "usage: release_audit.py [--json] --compare OLD NEW\n")
        report = compare(args.compare[0], args.zip)
        if args.json:
            print(json.dumps(report, sort_keys=True))
        else:
            print_comparison(report)
        return int(not report["ok"])
    validate_members(parser, args.require, args.forbid, args.require_tree, args.forbid_tree)
    if args.sha256 is not None and not re.fullmatch("[0-9a-fA-F]{64}", args.sha256):
        parser.error("SHA-256 需要 64 位十六进制")
    r = audit(args.zip, args.sha256, args.require, args.forbid, args.require_tree, args.forbid_tree)
    if args.json:
        print(json.dumps(r, sort_keys=True))
    else:
        print("通过" if r["ok"] else "未通过 " + r["error"],
              f"（条目 #{r['entry']}）" if r["entry"] else "")
        print("SHA-256", r["sha256"] or "未计算",
              {None: "未比对", True: "一致", False: "不一致"}[r["match"]])
        print("目录", "通过" if r["directory"] == "passed" else "未完成",
              f"CRC 已通过 {r['crc_checked']}/{r['entries'] or '?'}，未检查恶意内容或来源")
    return int(not r["ok"])


if __name__ == "__main__":
    raise SystemExit(main())
