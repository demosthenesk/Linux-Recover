# SPDX-License-Identifier: GPL-2.0-or-later
"""Command line interface."""

import argparse
import fnmatch
import json
import os
import subprocess
import sys
import time

from . import APP_NAME, VERSION
from .device import ReadOnlyDevice, writable_mounts
from .formats import CHOICES, NAMES, open_filesystem
from .fsbase import GOOD, LOST, PARTIAL, FsError
from .partitions import find_filesystems
from .recover import RecoverError
from .session import TYPES, as_dict, save


def display(path):
    """A path that is safe to print: no control or undecodable characters."""
    text = path.decode("utf-8", "backslashreplace")
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in text)


def shown_path(item):
    if item.path is None:
        return f"(name unknown, inode {item.ino})"
    return display(item.path) if item.path_complete else "?/" + display(item.path)


def human_size(size):
    if size is None:
        return "-"
    for unit in ("B", "KiB", "MiB", "GiB"):
        if size < 1024:
            return f"{size:.0f} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TiB"


def when(stamp):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(stamp)) if stamp else "-"


def progress_line(stage, done, total):
    labels = {"inodes": "Reading deleted entries", "journal": "Reading the journal",
              "folders": "Reading folders", "saving": "Saving, bytes",
              "maps": "Looking for old block lists, block",
              "free": "Searching free space, block",
              "types": "Searching by file type, block"}
    now = time.monotonic()
    if now - progress_line.last > 0.2:
        progress_line.last = now
        print(f"\r\033[K{labels.get(stage, stage)}: {done}/{total}", end="", file=sys.stderr, flush=True)


progress_line.last = 0.0


def open_fs(args, device):
    if not args.offset and args.superblock is None:
        found = find_filesystems(device)
        if len(found) > 1:
            raise FsError("there are several partitions here; choose one with --offset:\n"
                           + "\n".join(f"  --offset {o:<14} {describe_fs(what)}"
                                       for o, what in found))
        if found:
            device.enter(found[0][0])
    return open_filesystem(device, None if args.type == "auto" else args.type,
                           args.superblock, args.block_size)


def describe_fs(what):
    kind, label, size = what
    return f"{kind}, {human_size(size)}" + (f", {display(os.fsencode(label))}" if label else "")


def cmd_info(args, device):
    fs = open_fs(args, device)
    print(f"Filesystem:  {fs.fs_type}" + (" (chosen by you)" if fs.forced else " (detected)"))
    print(f"Label:       {display(os.fsencode(fs.label)) or '-'}")
    print(f"Size:        {human_size(fs.size)} "
          f"({fs.end_block - fs.first_block} blocks of {fs.block_size} bytes)")
    for name, text in fs.info():
        print(f"{name + ':':<12} {text}")
    return fs


def with_progress(work, *args):
    if not sys.stderr.isatty():
        return work(*args)
    try:
        return work(*args, progress_line)
    finally:
        print("\r\033[K", end="", file=sys.stderr)


def cmd_list(args, device):
    fs = open_fs(args, device)
    items = with_progress(fs.scan)
    if args.json:
        print(json.dumps([as_dict(i) for i in items], indent=2))
        return fs
    print_items(items, args.all)
    return fs


def print_items(items, show_lost):
    hidden = 0
    # Most filesystems do not say when a file was deleted.
    deleted = not items or any(i.deleted_at for i in items)
    print(f"{'STATUS':<8} {'TYPE':<7} {'SIZE':>10}  {'DELETED' if deleted else 'CHANGED':<19}  PATH")
    for i in items:
        if i.status == LOST and not show_lost:
            hidden += 1
            continue
        note = f"  [{i.note}]" if i.note else ""
        size = "-" if i.is_dir else human_size(i.size)
        print(f"{i.status:<8} {TYPES[i.type]:<7} {size:>10}  {when(i.deleted_at if deleted else i.modified_at):<19}  "
              f"{shown_path(i)}{note}")
    counts = {s: sum(i.status == s for i in items) for s in (GOOD, PARTIAL, LOST)}
    print(f"\n{len(items)} deleted: {counts[GOOD]} good, {counts[PARTIAL]} partial, "
          f"{counts[LOST]} lost" + (" (use --all to show the lost ones)" if hidden else ""))


def wanted(item, args):
    if not args.match and not args.inode:
        return True
    if item.ino in args.inode:
        return True
    return matches(item, args.match)


def matches(item, patterns):
    if item.path is None:
        return False
    path = os.fsdecode(item.path)
    return any(fnmatch.fnmatchcase(path, p) or path.startswith(p.rstrip("/") + "/")
               for p in patterns)


def cmd_recover(args, device):
    fs = open_fs(args, device)
    items = with_progress(fs.scan)
    chosen = [i for i in items if wanted(i, args)]
    save_and_report(fs, args.source, items, chosen, args.destination, args.by_type)
    return fs


def save_and_report(fs, source, items, chosen, target, by_type):
    result = with_progress(save, fs, source, items, chosen, target, by_type)
    print(f"Saved {result.saved} files and folders to {result.shown}"
          + (f", {result.partial} of them partial" if result.partial else ""))
    if by_type:
        print(f"Found {result.by_type} more by file type, {result.verified} of them checked "
              "to the end")
    if result.lost:
        print(f"{result.lost} could not be located" + (
            "" if by_type else " (try again with --by-type to search by contents)"))
    for name, reason in result.failed:
        print(f"failed: {display(os.fsencode(name))}: {reason}", file=sys.stderr)


def cmd_disks():
    from .disks import list_disks
    for d in list_disks():
        name = " ".join(x for x in (d.label, f"({d.model})" if d.model else "") if x)
        print(f"{d.path:<16} {human_size(d.size):>10}  {d.fstype or '-':<6} {name}\n"
              f"{'':<16} {'can be scanned' if d.can_scan else d.problem}")
    return 0


def print_warnings(fs):
    for warning in dict.fromkeys(fs.warnings):
        print(f"warning: {warning}", file=sys.stderr)


def mounted_error(source, mounts):
    return (f"{source} is mounted read-write at {', '.join(mounts)}.\n"
            "Unmount it or remount it read-only first, because new writes can destroy "
            "deleted files.")


def build_parser():
    parser = argparse.ArgumentParser(
        prog="linux-recover",
        description=f"{APP_NAME} finds deleted files on {NAMES}. "
                    "It only ever reads the disk or image. Run it without a command to be "
                    "guided step by step.")
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {VERSION}")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("source", help="disk image, or partition such as /dev/sdb1")
    common.add_argument("--type", choices=("auto", *CHOICES), default="auto",
                        help="filesystem type; auto detects it (default)")
    common.add_argument("--offset", type=int, default=0, metavar="BYTES",
                        help="where the partition starts, if a whole disk has several")
    common.add_argument("--superblock", type=int, metavar="BLOCK",
                        help="ext only: use the backup superblock at this block")
    common.add_argument("--block-size", type=int, metavar="BYTES",
                        help="block size to use with --superblock")
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("gui", help="open the graphical app").set_defaults(run=None)
    commands.add_parser("disks", help="list disks and say which can be scanned"
                        ).set_defaults(run=None)
    commands.add_parser("info", parents=[common], help="describe the filesystem"
                        ).set_defaults(run=cmd_info)
    listing = commands.add_parser("list", parents=[common], help="list deleted files and folders")
    listing.add_argument("--all", action="store_true",
                         help="also show files whose contents cannot be located")
    listing.add_argument("--json", action="store_true", help="print everything as JSON")
    listing.set_defaults(run=cmd_list)
    saving = commands.add_parser("recover", parents=[common],
                                 help="save deleted files to a folder, disk or disk image")
    saving.add_argument("destination", help="a new or empty folder, another disk such as /dev/sdc1, or a "
                             "disk image; a new name ending in .img makes a new image")
    saving.add_argument("--match", action="append", default=[], metavar="PATTERN",
                        help="only this path, folder or pattern, such as '/home/*.txt'; "
                             "can be repeated")
    saving.add_argument("--inode", action="append", type=int, default=[], metavar="N",
                        help="only this inode; can be repeated")
    saving.add_argument("--by-type", action="store_true",
                        help="also search free space for known file types (slow on large disks)")
    saving.set_defaults(run=cmd_recover)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.command is None:
            from . import guide
            return guide.run()
        if args.command == "gui":
            try:
                from .ui.app import main as gui
            except ImportError as e:
                print(f"error: the graphical app needs PySide6 ({e})", file=sys.stderr)
                return 1
            return gui()
        if args.command == "disks":
            return cmd_disks()
        mounts = writable_mounts(args.source)
        if mounts:
            print("error: " + mounted_error(args.source, mounts), file=sys.stderr)
            return 2
        with ReadOnlyDevice(args.source, args.offset) as device:
            print_warnings(args.run(args, device))
        return 0
    except PermissionError as e:
        print(f"error: no permission to use {e.filename or 'this disk'}. Try again with sudo.",
              file=sys.stderr)
    except EOFError as e:
        print(f"error: {e or 'no answer given'}", file=sys.stderr)
    except (FsError, RecoverError, OSError, ValueError, subprocess.SubprocessError) as e:
        print(f"error: {e}", file=sys.stderr)
    except KeyboardInterrupt:
        print("\nstopped", file=sys.stderr)
        return 130
    return 1
