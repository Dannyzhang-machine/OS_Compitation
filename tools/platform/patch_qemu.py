"""Add the legacy classroom MMIO PS/2 device to an isolated QEMU 11 source tree."""
import sys
from pathlib import Path

source=Path(sys.argv[1])
p=source/'hw/loongarch/virt.c'
s=p.read_text()
marker='    gpex_dev = qdev_new(TYPE_GPEX_HOST);'
block='''    /* MaQueOS classroom compatibility: legacy LS7A PS/2 address and IRQ. */
    DeviceState *maque_kbd = qdev_new("i8042-mmio");
    qdev_prop_set_uint64(maque_kbd, "mask", 4);
    qdev_prop_set_uint32(maque_kbd, "size", 8);
    sysbus_realize_and_unref(SYS_BUS_DEVICE(maque_kbd), &error_fatal);
    sysbus_mmio_map(SYS_BUS_DEVICE(maque_kbd), 0, 0x1fe00060);
    qdev_connect_gpio_out(maque_kbd, 0, qdev_get_gpio_in(pch_pic, 3));

'''
if 'MaQueOS classroom compatibility' not in s:
    assert s.count(marker)==1
    p.write_text(s.replace(marker,block+marker))
p=source/'hw/loongarch/Kconfig';s=p.read_text()
if '    select PCKBD\n' not in s:
    p.write_text(s.replace('    select SERIAL_MM\n','    select SERIAL_MM\n    select PCKBD\n'))
s=p.read_text()
if '    select ISA_BUS\n' not in s:
    p.write_text(s.replace('    select PCKBD\n','    select ISA_BUS\n    select PCKBD\n'))
