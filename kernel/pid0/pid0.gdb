target remote :1234

break start_kernel
continue
printf "\n== start_kernel: the boot task is init_task ==\n"
printf "current == &init_task : %d\n", $lx_current() == &init_task
printf "pid %d, comm %s\n", $lx_current()->pid, $lx_current()->comm

break kernel_init
continue
printf "\n== kernel_init: pid 1 runs, pid 0 and pid 2 exist ==\n"
lx-ps

kill
