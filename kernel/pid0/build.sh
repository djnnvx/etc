#!/bin/sh
# builds a tiny x86_64 kernel with debug info, for poking at pid 0 with gdb
set -eu

VERSION=${VERSION:-7.2}
WORK=${WORK:-$PWD/work}
SRC=$WORK/linux-$VERSION

mkdir -p "$WORK"
if [ ! -d "$SRC" ]; then
    curl -fL "https://cdn.kernel.org/pub/linux/kernel/v${VERSION%%.*}.x/linux-$VERSION.tar.xz" | tar -xJ -C "$WORK"
fi

cd "$SRC"
make tinyconfig
./scripts/config \
    -e 64BIT -e PRINTK -e TTY -e SERIAL_8250 -e SERIAL_8250_CONSOLE \
    -e DEBUG_KERNEL -e DEBUG_INFO_DWARF5 -e GDB_SCRIPTS \
    -d RANDOMIZE_BASE -e SMP
make olddefconfig
make -j"$(nproc)" bzImage scripts_gdb
echo "built: $SRC/arch/x86/boot/bzImage and $SRC/vmlinux"
