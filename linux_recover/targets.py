# SPDX-License-Identifier: GPL-2.0-or-later
"""Places to save to: a folder, a disk, or a new or existing disk image.

Disks that are not mounted and images are mounted only while saving. Nothing is
ever formatted except a new image file that this module has just created.
"""

import contextlib
import os
import shutil
import stat
import subprocess
import tempfile

from .device import device_numbers, writable_mounts
from .disks import new_folder
from .recover import RecoverError, invoking_user

IMAGE_NAMES = (".img", ".dd", ".raw", ".image", ".ext4")
MIB = 1 << 20


def kind_of(path):
    """"folder", "disk", "image" (existing) or "new image"."""
    try:
        mode = os.stat(path).st_mode
    except FileNotFoundError:
        return "new image" if path.lower().endswith(IMAGE_NAMES) else "folder"
    if stat.S_ISBLK(mode):
        return "disk"
    if stat.S_ISREG(mode):
        return "image"
    return "folder"


def _run(*cmd):
    done = subprocess.run(cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if done.returncode:
        reason = (done.stderr or done.stdout).strip().splitlines()
        raise RecoverError(f"{cmd[0]} failed: {reason[0] if reason else done.returncode}")


@contextlib.contextmanager
def _mounted(path, image):
    if os.geteuid() != 0:
        raise RecoverError(f"saving to {path} needs sudo, to mount it")
    folder = tempfile.mkdtemp(prefix="linux-recover-")
    try:
        options = "rw,nosuid,nodev,noexec" + (",loop" if image else "")
        _run("mount", "-o", options, path, folder)
        try:
            yield folder
        finally:
            _run("umount", folder)
    finally:
        os.rmdir(folder)


def check_not_source(path, source):
    if not os.path.exists(path):
        return
    if os.path.samefile(path, source) or device_numbers(path) & device_numbers(source):
        raise RecoverError("the destination is the disk or image being recovered; "
                           "choose another one")


def _image_size(path, need, files, extra):
    """Room for the files, kept below what the disk holding the image has free."""
    st = os.statvfs(os.path.dirname(os.path.abspath(path)))
    free = st.f_bavail * st.f_frsize * 95 // 100
    least = need * 21 // 20 + files * 8192 + 32 * MIB
    if least > free:
        raise RecoverError(f"the new image needs {least} bytes and only {free} can be used there")
    return min(least + extra * 21 // 20, free) // MIB * MIB


@contextlib.contextmanager
def _new_image(path, need, files, extra):
    size = _image_size(path, need, files, extra)
    make = ["mke2fs", "-q", "-F", "-t", "ext4", "-m", "0", "-i", "8192", "-L", "LinuxRecover"]
    os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
    try:
        if os.geteuid() == 0:
            os.truncate(path, size)
            _run(*make, path)
            with _mounted(path, True) as folder:
                yield folder
            if owner := invoking_user():
                os.chown(path, *owner)
        else:
            # Without root, save to a folder first and build the image from it.
            stage = tempfile.mkdtemp(prefix=".linux-recover-", dir=os.path.dirname(
                os.path.abspath(path)))
            try:
                yield stage
                os.truncate(path, size)
                _run(*make, "-d", stage, path)
            finally:
                shutil.rmtree(stage, ignore_errors=True)
    except BaseException:
        os.unlink(path)
        raise


def needs_root(path):
    """True if saving here means mounting something."""
    kind = kind_of(path)
    return kind == "image" or kind == "disk" and not writable_mounts(path)


@contextlib.contextmanager
def open_target(path, source, need=0, files=0, extra=0):
    """Yield (folder to save in, how to name it to the person).

    `need` is the size of the files to save, and `extra` how much more a search
    by file type could find.
    """
    kind = kind_of(path)
    if kind == "folder":
        yield path, path
        return
    check_not_source(path, source)
    if kind == "new image":
        with _new_image(path, need, files, extra) as root:
            folder = new_folder(root)
            yield folder, f"{path}, in {os.path.basename(folder)}"
        return
    mounts = writable_mounts(path)
    if mounts and kind == "image":
        raise RecoverError(f"{path} is already mounted at {mounts[0]}; save to that folder, "
                           "or unmount it")
    if mounts:
        folder = new_folder(min(mounts, key=len))
        yield folder, folder
        return
    with _mounted(path, kind == "image") as root:
        folder = new_folder(root)
        yield folder, f"{path}, in {os.path.basename(folder)}"
