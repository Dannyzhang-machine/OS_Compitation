"""Build fresh chapter disks without touching reference sources or saved disks."""
import struct
import subprocess
import time


def build_disk(root, project):
    if not (project/'xtfs').exists():
        return None
    directory=root/'.runtime/disks'/project.name/str(time.time_ns())
    directory.mkdir(parents=True,exist_ok=True)
    image=bytearray(4096*512)
    programs=sorted((project/'xtfs/bin').glob('*.S'))
    if not programs:
        image[:6]=b'xtsh# '
    else:
        image[512]=3
        next_block=2
        def block(data):
            nonlocal next_block
            if next_block>=4096: raise ValueError('xtfs disk full')
            number=next_block;next_block+=1
            image[512+number//8] |= 1 << (number%8)
            image[number*512:number*512+len(data)]=data
            return number
        prefix=str(root/'cross-tool/bin/loongarch64-unknown-linux-gnu-')
        def run(tool,*args): subprocess.run([prefix+tool,*map(str,args)],check=True)
        for index, source in enumerate(programs):
            if index>=32: raise ValueError('Too many xtfs programs')
            name=source.stem
            if len(name.encode())>8: raise ValueError('xtfs name too long')
            obj=directory/(name+'.o'); elf=directory/(name+'.elf'); raw=directory/(name+'.bin')
            run('gcc','-nostdinc','-I'+str(source.parent),'-c',source,'-o',obj)
            run('ld','-z','max-page-size=4096','-N','-e','start','-Ttext','0','-o',elf,obj)
            run('objcopy','-S','-O','binary',elf,raw)
            data=raw.read_bytes(); rounded=(len(data)+4095)//4096*4096
            executable=bytearray(512+rounded)
            executable[:6]=struct.pack('<HI',0x7478,rounded)
            executable[512:512+len(data)]=data
            blocks=[block(executable[i:i+512]) for i in range(0,len(executable),512)]
            if len(blocks)>256: raise ValueError('xtfs file too large')
            table=block(struct.pack('<'+'H'*len(blocks),*blocks))
            struct.pack_into('<ihb9s',image,index*16,len(executable),table,1,name.encode())
    path=directory/'xtfs.img';path.write_bytes(image)
    return path
