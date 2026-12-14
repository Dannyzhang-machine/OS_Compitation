.global _start
_start:
    li.d $t0, 0x9000000000000001
    csrwr $t0, 0x180
    li.d $t0, 1
    csrwr $t0, 0x183
    li.d $t0, 0xb0
    csrwr $t0, 0
    li.d $t0, 12
    csrwr $t0, 0x1e
    csrwr $t0, 0x8e
    li.d $t0, 0xc000000
    csrwr $t0, 0x10
    li.d $sp, 0x1ff000
    bl platform_init
    li.d $t0, KERNEL_ENTRY
    jirl $zero, $t0, 0
