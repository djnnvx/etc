#!/bin/sh
# boots the kernel paused, then lets gdb walk pid 0
set -eu

SRC=${WORK:-$PWD/work}/linux-${VERSION:-7.2}

qemu-system-x86_64 -kernel "$SRC/arch/x86/boot/bzImage" -smp 2 -m 256M \
    -append "console=ttyS0 nokaslr" -nographic -no-reboot -s -S \
    >"${WORK:-$PWD/work}/console.log" 2>&1 &
QEMU=$!
trap 'kill $QEMU 2>/dev/null' EXIT

cd "$SRC"
gdb -q -batch -iex "add-auto-load-safe-path $SRC" -x "$OLDPWD/pid0.gdb" vmlinux
