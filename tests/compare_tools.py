#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Score Linux Recover, extundelete and ext4magic on the ext test images.

    python3 tests/compare_tools.py IMAGE_FOLDER

A file counts if a tool saved it with exactly the original contents, and counts
as named if it also has its original path. Empty files are left out, because
any empty file would match. Tools that are not installed are skipped.
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
OURS = [sys.executable, "-m", "linux_recover", "recover"]
DAY = 86400


def commands(image, out, since):
    yield "linux-recover", [*OURS, image, out + "/r"]
    yield "linux-recover --by-type", [*OURS, image, out + "/r", "--by-type"]
    if shutil.which("extundelete"):
        yield "extundelete", ["extundelete", image, "--restore-all"]
    if shutil.which("ext4magic"):
        window = ["-a", str(since - DAY), "-b", str(since + DAY)]
        yield "ext4magic -r", ["ext4magic", image, "-r", *window, "-d", out + "/r"]
        yield "ext4magic -m", ["ext4magic", image, "-m", *window, "-d", out + "/r"]


def score(out, truth):
    sums = {}
    for folder, _, names in os.walk(out):
        for name in names:
            path = os.path.join(folder, name)
            if os.path.isfile(path) and not os.path.islink(path):
                with open(path, "rb") as f:
                    digest = hashlib.file_digest(f, "sha256").hexdigest()
                sums.setdefault(digest, []).append("/" + os.path.relpath(path, out))
    files = {p: e for p, e in truth["deleted"].items() if e["type"] == "file" and e["size"]}
    same = [p for p, e in files.items() if e["sha256"] in sums]
    tops = ("/r/recovered", "/RECOVERED_FILES", "/r")
    named = [p for p in same if any(top + p in sums[files[p]["sha256"]] for top in tops)]
    return len(same), len(named), len(files)


def one(job):
    folder, name, label = job
    with open(os.path.join(folder, name + ".json")) as f:
        truth = json.load(f)
    with tempfile.TemporaryDirectory() as work:
        image = os.path.join(work, "disk.img")      # these tools may write to it
        shutil.copyfile(os.path.join(folder, name + ".img"), image)
        out = os.path.join(work, "out")
        os.mkdir(out)
        since = int(os.path.getmtime(os.path.join(folder, name + ".img")))
        cmd = dict(commands(image, out, since))[label]
        env = dict(os.environ, PYTHONPATH=os.path.abspath(ROOT))
        try:
            done = subprocess.run(cmd, cwd=out, env=env, timeout=120, capture_output=True,
                                  stdin=subprocess.DEVNULL)
            problem = "" if done.returncode == 0 else f" (exit {done.returncode})"
            if done.returncode < 0:
                problem = " (crashed)"
        except subprocess.TimeoutExpired:
            problem = " (timed out)"
        same, named, total = score(out, truth)
        return name, label, f"{same}/{total}, {named} named{problem}"


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    folder = os.path.abspath(sys.argv[1])
    names = sorted(f[:-4] for f in os.listdir(folder)
                   if f.endswith(".img") and f.startswith(("ext2", "ext3", "ext4")))
    labels = [label for label, _ in commands("", "", 0)]
    with ThreadPoolExecutor(3) as pool:
        for name, label, result in pool.map(
                one, [(folder, n, label) for n in names for label in labels]):
            print(f"{name:<13} {label:<24} {result}", flush=True)


if __name__ == "__main__":
    main()
