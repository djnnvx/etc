# pid0

boots a tiny linux kernel in qemu, paused, and uses gdb to show pid 0.
companion to https://djnn.sh/posts/pid-0/

needs: qemu-system-x86_64, gdb, a kernel build toolchain (gcc, make, flex, bison, bc, libelf, libssl headers).

```
./build.sh    # downloads linux 7.2 into ./work and builds it (VERSION=, WORK= to change)
./run.sh      # boots it and runs pid0.gdb
```

no root needed. the kernel never reaches userspace, gdb kills it at kernel_init.
