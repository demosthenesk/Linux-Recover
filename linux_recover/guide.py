# SPDX-License-Identifier: GPL-2.0-or-later
"""Step by step recovery: choose a disk, scan, choose where to save."""

import os

from .cli import (describe_fs, human_size, matches, mounted_error, print_items,
                  print_warnings, save_and_report, with_progress)
from .device import ReadOnlyDevice, writable_mounts
from .disks import destinations, list_disks, new_folder
from .formats import CHOICES, LSBLK_TYPES, open_filesystem
from .fsbase import GOOD, LOST, PARTIAL
from .partitions import find_filesystems
from .recover import RecoverError
from .targets import IMAGE_NAMES as NEW_IMAGE_NAMES
from .targets import check_not_source, kind_of

IMAGE, NEW_IMAGE, FOLDER = object(), object(), object()
IMAGE_NAMES = (".img", ".dd", ".raw", ".image", ".iso", ".bin", ".ext2", ".ext3", ".ext4")


def describe(disk):
    name = " ".join(x for x in (disk.label, f"({disk.model})" if disk.model else "") if x)
    return f"{disk.path:<16} {human_size(disk.size):>10}  {disk.fstype or '-':<6} {name}"


def ask(question):
    return input(question + " ").strip()


def yes(question):
    return ask(question + " [y/N]").lower() in ("y", "yes")


def choose(question, options):
    """A number from the list, or a path. Returns an option or a string."""
    while True:
        answer = ask(question)
        if answer.isdigit() and 1 <= int(answer) <= len(options):
            return options[int(answer) - 1]
        if "/" in answer or os.path.exists(answer):
            return os.path.expanduser(answer)
        print("Type a number from the list, or a path.")


def find_images(folder):
    """Disk images in a folder, by name."""
    names = sorted(os.listdir(folder))
    return [os.path.join(folder, n) for n in names
            if n.lower().endswith(IMAGE_NAMES) and os.path.isfile(os.path.join(folder, n))]


def choose_image():
    """Path of a disk image, or None to go back."""
    while True:
        answer = os.path.expanduser(ask("Path of the image, or of a folder of images "
                                        "(Enter to go back):"))
        if not answer:
            return None
        if os.path.isfile(answer):
            return answer
        if not os.path.isdir(answer):
            print(f"{answer} does not exist.")
            continue
        images = find_images(answer)
        for n, path in enumerate(images, 1):
            print(f"  {n}. {os.path.basename(path):<30} {human_size(os.path.getsize(path)):>10}")
        if not images:
            print(f"No disk images in {answer}.")
            continue
        choice = choose("Which image? Number, or another path:", images)
        if os.path.isfile(choice):
            return choice
        print(f"{choice} is not a file.")


def choose_source(disks):
    ready = [d for d in disks if d.can_scan]
    print("What do you want to scan?\n\nDisks:")
    for n, disk in enumerate(ready, 1):
        print(f"  {n}. {describe(disk)}")
    if not ready:
        print("     none are ready")
    for disk in disks:
        if not disk.can_scan and disk.fstype in LSBLK_TYPES:
            print(f"     {describe(disk).rstrip()}: {disk.problem}")
    print(f"\nDisk images:\n  {len(ready) + 1}. Choose an image file\n")
    while True:
        choice = choose("Number, or a path:", [*ready, IMAGE])
        if choice is IMAGE:
            choice = choose_image()
            if choice is None:
                continue
        path = choice if isinstance(choice, str) else choice.path
        if not os.path.exists(path):
            print(f"{path} does not exist.")
        elif mounts := writable_mounts(path):
            print(mounted_error(path, mounts))
        else:
            return path


def choose_partition(device):
    """Enter the partition to scan, if this is a whole disk."""
    found = find_filesystems(device)
    if len(found) > 1:
        print("\nPartitions:")
        for n, (_, what) in enumerate(found, 1):
            print(f"  {n}. {describe_fs(what)}")
        while isinstance(choice := choose("Scan which one? Number:", found), str):
            print("Type a number from the list.")
        found = [choice]
    if found:
        device.enter(found[0][0])


def choose_destination(disks, source):
    options = destinations(disks, source)
    print("\nWhere do you want to save?\n\nDisks:")
    for n, (disk, folder, same_drive) in enumerate(options, 1):
        space = f"{human_size(disk.free)} free" if folder else \
            f"{human_size(disk.size)}, not mounted; mounted only while saving"
        note = " (another partition of the same drive)" if same_drive else ""
        print(f"  {n}. {folder or disk.path:<24} {space}  "
              f"{' '.join(x for x in (disk.label, disk.model) if x)}{note}")
    if not options:
        print("     none are ready")
    n = len(options)
    print(f"\nDisk images:\n  {n + 1}. Make a new image\n  {n + 2}. Use an existing image\n"
          f"\nFolders:\n  {n + 3}. Choose a folder\n")
    while True:
        choice = choose("Number, or a path:", [*options, NEW_IMAGE, IMAGE, FOLDER])
        if choice is NEW_IMAGE:
            choice = os.path.expanduser(ask("Name of the new image, such as "
                                            "/media/usb/saved.img (Enter to go back):"))
            if choice and not choice.lower().endswith(NEW_IMAGE_NAMES):
                choice += ".img"
        elif choice is IMAGE:
            choice = choose_image()
        elif choice is FOLDER:
            choice = os.path.expanduser(ask("Path of the folder (Enter to go back):"))
        elif not isinstance(choice, str):
            choice = choice[1] or choice[0].path
        if not choice:
            continue
        try:
            check_not_source(choice, source)
        except RecoverError as e:
            print(e)
            continue
        kind = kind_of(choice)
        if kind == "folder" and not os.path.isdir(choice) and not yes(
                f"{choice} does not exist. Create it?"):
            continue
        if kind == "new image" and not os.path.isdir(os.path.dirname(os.path.abspath(choice))):
            print("The folder for the new image does not exist.")
            continue
        if kind == "image" and not yes(f"A new folder will be added inside {choice}. Go on?"):
            continue
        return new_folder(choice) if kind == "folder" else choice


def run():
    if os.geteuid() != 0:
        print("Scanning a disk needs sudo. Without it, only disk images can be scanned.\n")
    disks = list_disks()
    source = choose_source(disks)
    with ReadOnlyDevice(source) as device:
        choose_partition(device)
        fs = open_filesystem(device)
        while kind := ask(f"Detected {fs.fs_type}. Press Enter to use it, or type "
                          f"another ({', '.join(CHOICES)}):").lower():
            if kind in CHOICES:
                fs = open_filesystem(device, kind)
                break
        items = with_progress(fs.scan)
        print_warnings(fs)
        counts = {s: sum(i.status == s for i in items) for s in (GOOD, PARTIAL, LOST)}
        print(f"\nFound {len(items)} deleted files and folders: {counts[GOOD]} good, "
              f"{counts[PARTIAL]} partial, {counts[LOST]} without a known location.")
        chosen = items
        if counts[GOOD] or counts[PARTIAL]:
            if yes("Show the list?"):
                print_items(items, False)
            answer = ask("Recover everything (Enter), or only paths matching a pattern "
                         "such as '*.jpg':")
            if answer:
                chosen = [i for i in items if matches(i, [answer])]
                print(f"{len(chosen)} match.")
        by_type = yes("Also search free space by file type? Slow on large disks.")
        if not chosen and not by_type:
            print("Nothing to save.")
            return 0
        save_and_report(fs, source, items, chosen, choose_destination(disks, source), by_type)
    return 0
