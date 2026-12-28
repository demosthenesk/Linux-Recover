#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Build Linux_Recover-<version>-x86_64.AppImage on Ubuntu 24.04 (x86_64).
# The AppImage bundles Qt 6 (PySide6) and uses the system's Python 3.
# Needs: apt (for downloading .deb packages), python3-pip, gcc, curl, internet access.
set -euo pipefail
SRC="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(python3 -c "import sys; sys.path.insert(0,'$SRC'); import linux_recover; print(linux_recover.VERSION)")"
WORK="${WORK:-$SRC/build}"
OUT="${OUT:-$SRC/dist}"
PYSIDE_VERSION="${PYSIDE_VERSION:-6.8.1}"
APPDIR="$WORK/AppDir"
DEBS="$WORK/debs"
rm -rf "$APPDIR"; mkdir -p "$APPDIR" "$DEBS" "$OUT"

echo ">> downloading Ubuntu 24.04 packages (xcb helpers)"
PKGS="libxcb-cursor0 libxcb-icccm4 libxcb-image0 libxcb-keysyms1 libxcb-render-util0
      libxcb-util1 libxcb-shape0 libxkbcommon0 libxkbcommon-x11-0"
( cd "$DEBS" && apt-get download $PKGS )
X="$WORK/extract"; rm -rf "$X"; mkdir -p "$X"
for d in "$DEBS"/*.deb; do dpkg-deb -x "$d" "$X"; done
L="$X/usr/lib/x86_64-linux-gnu"

mkdir -p "$APPDIR/usr/lib"

echo ">> PySide6 $PYSIDE_VERSION"
SP="$APPDIR/usr/lib/linux-recover/site-packages"; mkdir -p "$SP"
WH="$WORK/wheels"; mkdir -p "$WH"
[ -n "$(ls "$WH"/PySide6_Essentials-$PYSIDE_VERSION-* 2>/dev/null)" ] || \
  python3 -m pip download --no-deps --only-binary=:all: --platform manylinux_2_28_x86_64 --abi abi3 -d "$WH" "PySide6-Essentials==$PYSIDE_VERSION" "shiboken6==$PYSIDE_VERSION"
python3 -m pip install --no-deps --no-index --target "$SP" "$WH"/PySide6_Essentials-$PYSIDE_VERSION-*.whl \
  "$WH"/shiboken6-$PYSIDE_VERSION-*.whl -q
Q="$SP/PySide6"
# prune Qt modules Linux Recover does not use
KEEP_LIBS="Core Gui Widgets Network Svg DBus XcbQpa OpenGL"
for f in "$Q"/Qt/lib/libQt6*.so*; do
  n="$(basename "$f" | sed -E 's/^libQt6([A-Za-z0-9]+)\.so.*/\1/')"
  case " $KEEP_LIBS " in *" $n "*) ;; *) rm -f "$f";; esac
done
for m in "$Q"/Qt*.abi3.so "$Q"/Qt*.pyi; do
  n="$(basename "$m" | sed -E 's/\..*//')"
  case "$n" in QtCore|QtGui|QtWidgets|QtNetwork|QtSvg) ;; *) rm -f "$m";; esac
done
rm -f "$Q"/*.pyi "$Q"/libpyside6qml.* "$Q"/Qt/plugins/platforminputcontexts/libqtvirtualkeyboardplugin.so
rm -rf "$Q"/Qt/qml "$Q"/Qt/translations "$Q"/Qt/libexec "$Q"/Qt/metatypes "$Q"/Qt/resources/*.pak \
       "$Q"/include "$Q"/typesystems "$Q"/glue "$Q"/scripts "$Q"/designer "$Q"/assistant "$Q"/linguist \
       "$Q"/lupdate "$Q"/lrelease "$Q"/qmllint "$Q"/qmlformat "$Q"/qmlls "$Q"/qmlcachegen "$Q"/uic "$Q"/rcc \
       "$Q"/Qt/plugins/{designer,qmltooling,sqldrivers,printsupport,egldeviceintegrations,tls,networkinformation,generic} \
       "$Q"/Qt/plugins/wayland-* \
       "$SP"/shiboken6/include "$SP"/*.dist-info/RECORD
find "$Q/Qt/plugins/platforms" -type f ! -name 'libqxcb.so' ! -name 'libqoffscreen.so' -delete
find "$Q/Qt/plugins/imageformats" -type f ! -name 'libqsvg.so' ! -name 'libqico.so' -delete
# Qt's 31 MB ICU data table is replaced by an empty ICU "stubdata" library (see packaging/icustub)
gcc -shared -fPIC -O2 -Wl,-soname,libicudata.so.73 -o "$Q/Qt/lib/libicudata.so.73" "$SRC/packaging/icustub/icudata_stub.c"
find "$SP" -name '__pycache__' -prune -exec rm -rf {} +

echo ">> xcb helper libs for Qt"
mkdir -p "$APPDIR/usr/lib/extra"
for lib in libxcb-cursor.so.0* libxcb-icccm.so.4* libxcb-image.so.0* libxcb-keysyms.so.1* \
           libxcb-render-util.so.0* libxcb-util.so.1* libxcb-shape.so.0*; do
  cp -a "$L"/$lib "$APPDIR/usr/lib/extra/"
done
# These two must always be of the same version (see AppRun).
mkdir -p "$APPDIR/usr/lib/extra-xkb"
cp -a "$L"/libxkbcommon.so.0* "$L"/libxkbcommon-x11.so.0* "$APPDIR/usr/lib/extra-xkb/"

echo ">> application"
mkdir -p "$APPDIR/usr/lib/linux-recover/app"
cp -a "$SRC/linux_recover" "$APPDIR/usr/lib/linux-recover/app/"
find "$APPDIR/usr/lib/linux-recover/app" -name '__pycache__' -prune -exec rm -rf {} +
cp "$SRC/packaging/launch.py" "$APPDIR/usr/lib/linux-recover/launch.py"
install -m755 "$SRC/packaging/AppRun" "$APPDIR/AppRun"
cp "$SRC/packaging/linux-recover.desktop" "$APPDIR/linux-recover.desktop"
mkdir -p "$APPDIR/usr/share/applications" "$APPDIR/usr/share/icons/hicolor/scalable/apps" "$APPDIR/usr/share/icons/hicolor/256x256/apps"
cp "$SRC/packaging/linux-recover.desktop" "$APPDIR/usr/share/applications/"
cp "$SRC/packaging/linux-recover.png" "$APPDIR/linux-recover.png"
cp "$SRC/packaging/linux-recover.svg" "$APPDIR/usr/share/icons/hicolor/scalable/apps/"
cp "$SRC/packaging/linux-recover.png" "$APPDIR/usr/share/icons/hicolor/256x256/apps/"
ln -sf linux-recover.png "$APPDIR/.DirIcon"
cp "$SRC/LICENSE" "$SRC/README.md" "$APPDIR/usr/lib/linux-recover/"

echo ">> packing"
TOOL="$WORK/appimagetool-x86_64.AppImage"
[ -x "$TOOL" ] || { curl -fsSL -o "$TOOL" https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-x86_64.AppImage; chmod +x "$TOOL"; }
ARCH=x86_64 "$TOOL" --appimage-extract-and-run --no-appstream \
  --mksquashfs-opt -b --mksquashfs-opt 1M --mksquashfs-opt -Xcompression-level --mksquashfs-opt 22 \
  "$APPDIR" "$OUT/Linux_Recover-$VERSION-x86_64.AppImage"
echo ">> done: $OUT/Linux_Recover-$VERSION-x86_64.AppImage"
