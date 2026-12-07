#!/bin/sh
# Isolated Linux ARM64 builder only. The caller pins the image, denies network,
# bounds resources and retains /work on any failure; never repeat in place.
set -eu
umask 077
export LC_ALL=C PATH=/usr/bin:/bin HOME=/tmp CC=gcc CXX=g++
unset MAKEFLAGS MFLAGS CFLAGS CXXFLAGS CPPFLAGS LDFLAGS NODE_OPTIONS PYTHONPATH

refuse() { printf '%s\n' "build refused: $*" >&2; exit 1; }
check_bytes() { printf '%s  %s\n' "$1" "$2" | sha256sum --check --strict; }

uid=$(id -u)
[ "$uid" != 0 ] && [ -d /work ] && [ ! -L /work ] && [ -w /work ] ||
    refuse "expected non-root and writable /work"
first=$(find /work -mindepth 1 -maxdepth 1 -print -quit)
[ -z "$first" ] || refuse "/work is not fresh"
[ "$(uname -s)" = Linux ] && [ "$(uname -m)" = aarch64 ] || refuse "expected Linux ARM64"
grep -qx 'ID=debian' /etc/os-release && grep -qx 'VERSION_ID="12"' /etc/os-release ||
    refuse "expected Debian 12"
[ "$(getconf GNU_LIBC_VERSION)" = 'glibc 2.36' ] || refuse "unexpected build libc"
[ "$(gcc -dumpfullversion)" = 12.2.0 ] && [ "$(g++ -dumpfullversion)" = 12.2.0 ] &&
    [ "$(gcc -dumpmachine)" = aarch64-linux-gnu ] &&
    [ "$(g++ -dumpmachine)" = aarch64-linux-gnu ] || refuse "unexpected compiler"
[ "$(make --version | sed -n '1p')" = 'GNU Make 4.3' ] || refuse "unexpected make"
[ "$(python3 --version)" = 'Python 3.11.2' ] || refuse "unexpected Python"

source=/inputs/node-v24.22.2.tar.xz
patch_file=/inputs/linux-arm64.patch
check_bytes 8fe2ec1723bb9f8d0b683907c82708debbeda64af21cb2aa214c4241eed0a061 "$source"
check_bytes 77c7ab57cafd615bb4d63ec8265dbd130c6f82b32108be40ae6a3475c1be3118 "$patch_file"
cd /work
mkdir -m 700 source
cd source
# The pinned bookworm image has Python's liblzma, but no xz executable.
python3 -I -c 'import lzma, shutil, sys
with lzma.open(sys.argv[1]) as src, open("upstream.tar", "xb") as dst:
    shutil.copyfileobj(src, dst)' "$source"
tar --extract --no-same-owner --file=upstream.tar
rm upstream.tar
cd node-v24.22.2
check_bytes 215185d94697e05cd75ba9466bb9ea93076769a7767218d4183eaf0723ccf2d2 deps/uv/src/unix/linux.c
/usr/bin/git apply "$patch_file"
check_bytes c07b25805294981f3e0bb51498c5d9b4548193848f57a8177b7cba9514fd3940 deps/uv/src/unix/linux.c
./configure --prefix=/usr/local > /work/configure.log 2>&1
make -j4 node > /work/build.log 2>&1
out=out/Release/node
[ -f "$out" ] && [ ! -L "$out" ] && [ -x "$out" ] || refuse "missing linked Node"
sha256sum "$out"
