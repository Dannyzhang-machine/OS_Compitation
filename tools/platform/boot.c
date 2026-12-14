/* Minimal classroom platform setup for QEMU 11 virt.
 * This is firmware infrastructure, not a completed student experiment.
 * Fixed PCI slots are part of the launcher contract: VGA=2, AHCI=3.
 */
typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;
#define R32(a) (*(volatile u32 *)(u64)(a))
#define R16(a) (*(volatile u16 *)(u64)(a))
#define R8(a) (*(volatile u8 *)(u64)(a))
static void io32(u32 value, u32 reg) { asm volatile("iocsrwr.w %0,%1"::"r"(value),"r"(reg)); }
void platform_init(void)
{
    /* Standard VGA framebuffer and Bochs MMIO configuration. */
    const u64 vga=0x20010000;
    R32(vga+0x10)=0x40000000;
    R32(vga+0x18)=0x41000000;
    R16(vga+4)=3;
    R16(0x41000508)=0;
    R16(0x41000502)=1280;
    R16(0x41000504)=800;
    R16(0x41000506)=32;
    R16(0x4100050c)=1280;
    R16(0x41000508)=0x41;
    (void)R8(0x4100041a); /* Reset attribute-controller flip-flop. */
    R8(0x41000400)=0x20; /* Unblank display (VBE alone does not set this). */
    /* Route external interrupts to core 0, HWI0; kernel selects vectors. */
    io32(0x01010101,0x14c0);
    io32(0x01010101,0x14c4);
    for(u32 i=0;i<256;i+=4)io32(0x01010101,0x1c00+i);
    /* PS/2 set 2, keyboard interrupt enabled, no set-1 translation. */
    R8(0x1fe00064)=0x60;
    R8(0x1fe00060)=1;
    /* AHCI command structures match the course driver's contract. */
    const u64 pci=0x20018000, hba=0x41044000;
    if(R32(pci)!=0xffffffffU) {
        R32(pci+0x24)=hba;
        R16(pci+4)=6;
        R32(hba+4)=0x80000000U;
        for(u32 i=0;i<4096;i+=4)R32(0x2e0000+i)=0;
        R32(hba+0x118)=0;
        R32(hba+0x100)=0x2e0000;
        R32(hba+0x108)=0x2e0400;
        R32(0x2e0000)=0x00010005;
        R32(0x2e0008)=0x2e0800;
        R8(0x2e0800)=0x27;
        R8(0x2e0801)=0x80;
        R8(0x2e0807)=0x40;
        R8(0x2e080c)=1;
        R32(0x2e088c)=0x800001ffU;
        R32(hba+0x110)=0xffffffffU;
        R32(hba+0x118)=0x11;
    }
}
