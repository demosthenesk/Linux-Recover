# Linux Recover

Finds and recovers deleted files and folders on ext2, ext3, ext4,
FAT12, FAT16, FAT32, exFAT, NTFS, Btrfs, XFS and HFS+. It works on real disks
and on disk images, with a graphical app or on the command line.

**Download:** the latest AppImage is on the
[Releases](https://github.com/demosthenesk/Linux-Recover/releases/latest) page.

It has been tested on made-up disk images, not yet widely on real disks.

![The list of deleted files, as a tree of folders with check boxes](docs/screenshots/results.png)

- [If you have just lost files](#if-you-have-just-lost-files)
- [Install](#install)
- [The app](#the-app)
- [The command line](#the-command-line)
- [What can be found](#what-can-be-found)
- [Tests](#tests)

## If you have just lost files

1. Stop using the disk. Every new file can overwrite a deleted one.
2. Unmount it, or start the computer from a live USB if it is the system disk.
3. On an SSD, hurry: the system regularly tells the drive to erase deleted data
   (TRIM), often once a week.
4. Save what you recover to a different disk.

The disk or image you scan is only ever opened for reading. A disk that is
mounted read-write is refused.

## Install

The AppImage needs a 64-bit Linux desktop with Python 3.10 or newer, and FUSE 2
(`sudo apt install libfuse2t64` on Ubuntu 24.04).

    chmod +x Linux_Recover-1.1.0-x86_64.AppImage
    ./Linux_Recover-1.1.0-x86_64.AppImage

Without arguments it opens the app. With arguments it is the command line.

To run it from the source instead, with nothing but Python for the command line:

    git clone https://github.com/demosthenesk/Linux-Recover.git
    cd Linux-Recover
    python3 -m linux_recover --help

    pip install PySide6-Essentials      # only for the app
    python3 -m linux_recover gui

## The app

The window never runs as root. For a real disk, only the scanner asks for your
password.

**1. Choose what to scan**, a disk or a disk image. The filesystem is detected,
or you choose it.

![Choosing a disk or a disk image to scan](docs/screenshots/source.png)

**2. Tick the files you want.** Search by name, or show only the ones in good
condition. The search by file type finds files whose name and place are lost.

![Deleted files with their size, date and condition](docs/screenshots/results.png)

**3. Choose where to save**: a disk, a new or existing disk image, or a folder.

![Choosing a disk, disk image or folder to save to](docs/screenshots/destination.png)

**4. Check the result.** Files keep their folders and names.

![The recovery is finished](docs/screenshots/done.png)

## The command line

The examples use `linux-recover` for either of these:

    alias linux-recover=~/Downloads/Linux_Recover-1.1.0-x86_64.AppImage
    alias linux-recover='python3 -m linux_recover'      # in the source folder

Reading a real disk needs root. `sudo` does not know aliases, so write the full
command there:

    sudo python3 -m linux_recover list /dev/sdb1

If root may not open the AppImage from your folder, run it from the source.

### Step by step

With no command, the source guides you through everything: choose a disk or
image, scan it, choose where to save.

    sudo python3 -m linux_recover

### Which disks can be scanned?

    linux-recover disks

### What is on this disk or image?

    $ linux-recover info usb-stick.img
    Filesystem:  ntfs (detected)
    Label:       RECOVER
    Size:        64.0 MiB (16383 blocks of 4096 bytes)
    MFT:         85 records of 1024 bytes

### List deleted files

    $ linux-recover list usb-stick.img
    STATUS   TYPE          SIZE  CHANGED              PATH
    good     file       6.0 MiB  2026-12-28 15:38:31  /big.bin
    good     file      88.1 KiB  2026-12-28 15:38:30  /photo one.png
    good     folder           -  2026-12-28 15:38:31  /project
    good     file      26.7 KiB  2026-12-28 15:38:30  /project/backup.zip
    good     file       2.9 KiB  2026-12-28 15:38:30  /project/src/main.txt
    good     file      19.5 KiB  2026-12-28 15:38:30  /Έγγραφα/σημειώσεις.txt
    ...

    18 deleted: 18 good, 0 partial, 0 lost

    linux-recover list usb-stick.img --all       # also the lost ones
    linux-recover list usb-stick.img --json      # for scripts

### Recover

Everything, into a new folder:

    linux-recover recover usb-stick.img ~/saved

Only one folder, or only some files. `--match` can be repeated:

    $ linux-recover recover usb-stick.img ~/saved --match '/project/*'
    Saved 6 files and folders to /home/ann/saved

    linux-recover recover usb-stick.img ~/saved --match '*.jpg' --match '*.png'

Into a new disk image, or onto another disk:

    linux-recover recover usb-stick.img ~/saved.img
    sudo python3 -m linux_recover recover /dev/sdb1 /dev/sdc1

Files that have lost their name and place, by what they contain:

    linux-recover recover usb-stick.img ~/saved --by-type

The destination can be:

- a new or empty folder on another disk
- another disk, such as `/dev/sdc1`; if it is not mounted, it is mounted only
  while saving
- an existing disk image (needs `sudo`), or a new one: a name that does not exist
  yet and ends in `.img` makes a new ext4 image

Disks and images get a new folder named after the date and time, and nothing
already on them is changed. The source itself is always refused.

### What you get

    saved/
      recovered/      files with all their parts, in their original folders
      partial/        files with missing parts; the gaps are zeros
      by type/        found with --by-type, without names
      report.json     what happened to each file

### When detection needs help

The filesystem type is detected. To choose it yourself, use `--type`. That also
tries the spare copy of a damaged first sector, where the type keeps one.

    linux-recover list damaged.img --type ntfs

In an image of a whole disk the partition is found by itself. If there are
several, the tool lists them and `--offset` chooses one:

    linux-recover list whole-disk.img --offset 1048576

### Conditions

Each file is rated:

| Rating | Meaning |
| --- | --- |
| good | All of its blocks were located and none is in use now |
| partial | Some blocks were reused or could not be located |
| lost | The deletion is recorded, but not where the contents were |

"good" is not a promise. Blocks can have been overwritten by a file that was
itself deleted later, and SSDs often erase deleted blocks (TRIM).

## What can be found

- **ext3 and ext4:** the kernel wipes block locations on deletion, and since
  Linux 5.13 names too on ext4. Older copies stay in the journal until newer activity
  overwrites them, so act quickly.
- **ext2:** there is no journal. Many current distributions mount ext2 with the
  ext4 driver, which wipes locations and names, and then only the fact of the
  deletion is left in the inode. Files deleted by the older ext2 driver usually keep both.
- **FAT12, FAT16, FAT32:** names, sizes and the first cluster stay, but not where
  a file continues. Files are taken to be in one piece. If something contradicts
  that, the file is rated partial. The first letter of a short name may be lost.
- **exFAT:** as FAT, but it is known which files are in one piece, and the list
  for the others often survives.
- **NTFS:** Windows and ntfs-3g keep everything about a deleted file until its
  record is reused. The Linux driver ntfs3 erases the names, and only those.
  Compressed files can be read.
- **Btrfs:** old versions of the tables stay in free space until they are reused.
  Files packed with zlib, zstd (`libzstd`) and LZO (`liblzo2`) can be read.
- **XFS:** the list of pieces survives deletion. Sizes come from the log, or are
  worked out from the contents. All free space is searched for old tables, which
  takes long on large disks.
- **HFS+:** macOS keeps recent changes in the journal. Without one, as when Linux
  wrote the disk, only few names and locations survive.

Not supported: APFS, encrypted files, XFS version 4, Btrfs data striped over
several disks, files packed by macOS or by Windows "CompactOS", and on ext4
external journals, fast commit records and compressed files.

HFS+ was tested with disks written by Linux and a journal filled in by the test,
not with disks from a Mac. NTFS was tested with both Linux drivers, not with
disks from Windows.

### File types

Names and locations are kept by the filesystem, so when they survive, **files of
every type are recovered**, known or not. The type only matters when they are
gone. Then `--by-type` searches free space for the contents of these files:

| | |
| --- | --- |
| Pictures | JPEG, PNG, GIF, WebP, BMP, TIFF, HEIC, AVIF, JPEG 2000, JPEG XL, PSD, PSB, ICO, CUR, ANI, ICNS, OpenEXR, WMF, EMF, SVG, DjVu, OpenRaster, Krita |
| Raw photos | CR2, CR3, NEF, ARW, DNG, ORF, RW2, RAF, PEF, SRW, 3FR, DCR |
| Sound | MP3, MP2, AAC, M4A, M4B, FLAC, Ogg, Opus, Speex, WAV, AIFF, WMA, AC-3, E-AC-3, AMR, WavPack, Monkey's Audio, CAF, DSF, AU, MIDI |
| Video | MP4, M4V, MOV, 3GP, MKV, WebM, AVI, WMV, FLV, MPEG, TS, M2TS, OGV, RealMedia, SWF |
| Documents | PDF, DOCX, XLSX, PPTX, DOC, XLS, PPT, VSD, VSDX, MSG, PUB, ODT, ODS, ODP, ODG, ODF, ODB, RTF, PostScript, EPS, EPUB, MOBI, CHM, XPS, CBZ, Outlook PST and OST |
| Archives | ZIP, RAR, 7z, gzip, bzip2, xz, Zstandard, LZ4, TAR, CAB, CPIO, SquashFS, DEB, RPM, APK, JAR, CRX, XPI, WHL, MSI |
| Text | plain text in UTF-8 and UTF-16, HTML, XML, JSON, scripts (sh, py, pl, php, js), C, SQL, LaTeX, e-mail, mbox, vCard, iCalendar, subtitles (srt, vtt, ass), playlists, PEM keys, GPX, KML, KMZ, STEP, DXF, notebooks, patches |
| Programs and data | ELF, EXE, DLL, DEX, WebAssembly, SQLite, HDF5, NumPy, Parquet, TTF, OTF, TTC, WOFF, WOFF2, GLB, 3MF, STL as text, Blender, PCAP, PCAPNG, torrent, gettext MO, Windows event logs and registry |

Each file is followed from its first byte to its end, and files that carry
checksums are checked. It finds files stored in one piece. On ext2 and ext3 it
can also follow many files in several pieces, because old block lists often
survive in free space. Names are lost, so files are called `jpg_00001.jpg` and
so on. A few formats never say where a file ends, such as a JPEG XL picture
without its container, and those are not found.

About 80 of these types were tested with files written by common programs, such
as FFmpeg, ImageMagick and LibreOffice. The others follow the published
descriptions of their formats and have not been tested with real files yet:
the raw photo types, HEIC, PSB, OpenRaster, Krita, AMR, Monkey's
Audio, DSF, PPT, VSD, VSDX, MSG, PUB, MSI, MOBI, CHM, XPS, CBZ, PST, OST, XPI,
CAB, CRX, RAR before version 5, DEX, 3MF, GLB, Blender, event logs and
the registry.

## Tests

    sudo python3 tests/make_images.py /tmp/images
    LINUX_RECOVER_IMAGES=/tmp/images python3 -m unittest discover -s tests

    python3 tests/compare_tools.py /tmp/images

The tests of the window are skipped if PySide6 is not installed.
`packaging/build_appimage.sh` builds the AppImage on Ubuntu 24.04.

The first command makes the images that the running system can mount, fills them with made-up files and deletes
them. The second checks every listed file against what was really there. The third scores this tool next to extundelete
and ext4magic, if they are installed.

## Licence

GPL-2.0-or-later. See [LICENSE](LICENSE).
