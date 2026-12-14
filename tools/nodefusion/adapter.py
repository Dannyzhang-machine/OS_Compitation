"""Derive observation layout from the kernel being built, not fixed offsets."""
import configparser
import re
import struct
import subprocess
from pathlib import Path


def _extract_struct_def(path, struct_name):
    if not path.is_file():
        return ''
    text = path.read_text(encoding='utf-8', errors='replace')
    m = re.search(rf'struct\s+{struct_name}\s*\{{.*?\}};', text, re.S)
    return m.group(0) if m else ''


def prepare(root, project, output, stage=None):
    cross = root / 'cross-tool/bin/loongarch64-unknown-linux-gnu-'

    def run(tool, *args):
        return subprocess.run(
            [str(cross) + tool, *map(str, args)],
            check=True,
            capture_output=True,
            text=True,
        ).stdout

    symbols, sizes, functions = {}, {}, {}
    for line in run('nm', '-S', '--defined-only', project / 'kernel/kernel').splitlines():
        f = line.split()
        if len(f) not in (3, 4):
            continue
        address = int(f[0], 16)
        name = f[-1]
        kind = f[-2]
        symbols[name] = address
        if len(f) == 4:
            sizes[name] = int(f[1], 16)
        if kind in ('t', 'T') and (address not in functions or len(f) == 4):
            functions[address] = name

    cfg = configparser.ConfigParser()
    cfg.optionxform = str
    cfg['kernel'] = {
        key: str(symbols.get(key, 0))
        for key in [
            'current', 'process', 'mem_map', 'inode_table', 'block_map',
            'buffer_table', 'disk_lock', 'shmem_table', 'timer_table', 'jiffies',
        ]
    }
    cfg['kernel']['kernel_entry'] = str(symbols.get('_start', symbols.get('main', 0)))
    cfg['kernel']['process_count'] = str(sizes.get('process', 0) // 8)
    cfg['kernel']['mem_size'] = str(sizes.get('mem_map', 0))
    cfg['kernel']['inode_bytes'] = str(sizes.get('inode_table', 0))
    cfg['kernel']['block_bytes'] = str(sizes.get('block_map', 0))
    cfg['kernel']['buffer_bytes'] = str(sizes.get('buffer_table', 0))
    cfg['kernel']['shmem_bytes'] = str(sizes.get('shmem_table', 0))
    cfg['kernel']['timer_bytes'] = str(sizes.get('timer_table', 0))
    cfg['layout'] = {}

    header_path = project / 'kernel/include/xtos.h'
    header = header_path.read_text(encoding='utf-8', errors='replace')
    # Preprocess header with the exact LAB_STAGE macro when available so #if guards match.
    gcc_stage = [f'-DLAB_STAGE={stage}'] if stage is not None else []
    try:
        preprocessed = run('gcc', '-E', '-P', '-I' + str(project / 'kernel/include'), *gcc_stage, header_path)
    except subprocess.CalledProcessError:
        preprocessed = header

    extra_defs = []
    values, names = [], []

    body = re.search(r'struct\s+process\s*\{(.*?)\};', preprocessed, re.S)
    if body and symbols.get('process'):
        proc_fields = [
            k for k in [
                'pid', 'state', 'counter', 'signal_exit', 'exe_end', 'shmem_end',
                'page_directory', 'executable', 'father', 'file_table',
            ]
            if re.search(r'\b' + k + r'\b', body.group(1))
        ]
        values.append('sizeof(struct process)')
        names.append('size')
        for f_name in proc_fields:
            values.append(f'__builtin_offsetof(struct process, {f_name})')
            names.append(f_name)

        if re.search(r'struct\s+inode\s*\{.*?\bfilename\b.*?\};', preprocessed, re.S):
            values.append('sizeof(struct inode)')
            names.append('inode_size')
            for member in ['filename', 'size', 'type', 'index_table_blocknr']:
                values.append(f'__builtin_offsetof(struct inode, {member})')
                names.append('inode_' + member if member != 'size' else 'inode_length')

        if 'file_table' in proc_fields:
            values.extend([
                'sizeof(struct file)',
                'sizeof(((struct process *)0)->file_table)/sizeof(struct file)',
            ])
            names.extend(['file_size', 'file_count'])
            for member in ['inode', 'pos_r', 'pos_w']:
                values.append(f'__builtin_offsetof(struct file, {member})')
                names.append('file_' + member)

    if symbols.get('shmem_table') and re.search(r'struct\s+shmem\s*\{.*?\};', preprocessed, re.S):
        values.append('sizeof(struct shmem)')
        names.append('shmem_size')
        for member in ['name', 'mem', 'count']:
            values.append(f'__builtin_offsetof(struct shmem, {member})')
            names.append('shmem_' + member)

    if symbols.get('buffer_table'):
        buf_def = _extract_struct_def(project / 'kernel/drv/disk.c', 'buffer')
        if buf_def and 'blocknr' in buf_def and 'data' in buf_def:
            extra_defs.append(buf_def)
            values.extend([
                'sizeof(struct buffer)',
                '__builtin_offsetof(struct buffer, data)',
                '__builtin_offsetof(struct buffer, blocknr)',
            ])
            names.extend(['buffer_size', 'buffer_data', 'buffer_blocknr'])

    if symbols.get('timer_table'):
        tmr_def = _extract_struct_def(project / 'kernel/excp/exception.c', 'timer')
        if tmr_def and 'alarm' in tmr_def and 'wait' in tmr_def:
            extra_defs.append(tmr_def)
            values.extend([
                'sizeof(struct timer)',
                '__builtin_offsetof(struct timer, alarm)',
                '__builtin_offsetof(struct timer, wait)',
            ])
            names.extend(['timer_size', 'timer_alarm', 'timer_wait'])

    if values:
        source = output / 'layout.c'
        source.write_text(
            '#include <xtos.h>\n'
            + '\n'.join(extra_defs)
            + '\nconst unsigned long nf_layout[] = {'
            + ','.join(values)
            + '};\n',
            encoding='utf-8',
        )
        run(
            'gcc', '-c', '-ffreestanding', '-I' + str(project / 'kernel/include'),
            *gcc_stage, source, '-o', output / 'layout.o',
        )
        run('objcopy', '-O', 'binary', '--only-section=.rodata', output / 'layout.o', output / 'layout.bin')
        raw = (output / 'layout.bin').read_bytes()
        cfg['layout'] = {
            k: str(v) for k, v in zip(names, struct.unpack('<' + 'Q' * (len(raw) // 8), raw))
        }

    # Ignore per-character VGA rendering loops: they overwhelm semantic events.
    important = {
        '_start', 'main', 'kernel_idle', 'con_init', 'mem_init', 'excp_init',
        'process_init', 'disk_init', 'shmem_init', 'mm_stage_demo',
        'panic', 'schedule', 'swtch', 'sleep_on', 'wake_up', 'fork_ret',
        'tell_father', 'do_signal',
        'get_page', 'free_page', 'share_page', 'put_page',
        'copy_page_table', 'free_page_table', 'do_no_page', 'do_wp_page', 'tlb_handler',
        'do_exception', 'timer_interrupt', 'keyboard_interrupt', 'disk_interrupt',
        'rw_disk', 'rw_disk_block', 'read_block', 'write_block', 'find_buffer', 'get_buffer',
        'find_inode', 'read_inode_block', 'get_exe_page', 'free_process', 'int_on',
    }
    watches = {pc: name for pc, name in functions.items() if name in important or name.startswith('sys_')}

    # Observe post-call boundaries in the compiled kernel without modifying guest code.
    in_dispatch = False
    for line in run('objdump', '-d', project / 'kernel/kernel').splitlines():
        if re.search(r'\bbl\s+.*<mem_init>', line):
            watches[int(line.split(':', 1)[0].strip(), 16) + 4] = 'nf_mem_initialized'
        completed = re.search(r'\bbl\s+.*<(do_wp_page|do_no_page|free_process)>', line)
        if completed:
            watches[int(line.split(':', 1)[0].strip(), 16) + 4] = 'nf_after_' + completed.group(1)
        label = re.match(r'^([0-9a-f]+) <([^>]+)>:', line)
        if label:
            in_dispatch = label.group(2) == 'syscall'
        if in_dispatch and re.search(r'\bjirl\s+\$ra,', line):
            address = int(line.split(':', 1)[0].strip(), 16)
            watches[address + 4] = 'nf_syscall_return'

    cfg['watch'] = {hex(pc): name for pc, name in watches.items()}
    with (output / 'observer.ini').open('w', encoding='utf-8') as f:
        cfg.write(f)
    return watches


def firmware(root, project):
    """Load the unchanged guest ELF at physical addresses, then run platform ROM."""
    build = root / '.runtime/platform' / project.name
    build.mkdir(parents=True, exist_ok=True)
    kernel = bytearray((project / 'kernel/kernel').read_bytes())
    if kernel[:6] != b'\x7fELF\x02\x01':
        raise ValueError('Expected little-endian ELF64')
    entry = struct.unpack_from('<Q', kernel, 24)[0]
    phoff = struct.unpack_from('<Q', kernel, 32)[0]
    phsize, phnum = struct.unpack_from('<HH', kernel, 54)
    for i in range(phnum):
        offset = phoff + i * phsize
        address = struct.unpack_from('<Q', kernel, offset + 24)[0]
        physical_address = address & 0x0fffffffffffffff
        segment_type = struct.unpack_from('<I', kernel, offset)[0]
        memory_size = struct.unpack_from('<Q', kernel, offset + 40)[0]
        if segment_type == 1 and physical_address < 0x2e1000 and physical_address + memory_size > 0x2e0000:
            raise ValueError('Kernel overlaps platform AHCI scratch region 0x2e0000; relocate it before running')
        struct.pack_into('<Q', kernel, offset + 24, physical_address)
    physical = build / 'kernel-physical.elf'
    physical.write_bytes(kernel)
    cc = str(root / 'cross-tool/bin/loongarch64-unknown-linux-gnu-')

    def run(tool, *args):
        subprocess.run([cc + tool, *map(str, args)], check=True)

    run('gcc', '-c', '-O2', '-ffreestanding', '-fno-pic', '-fno-stack-protector',
        root / 'tools/platform/boot.c', '-o', build / 'boot.o')
    run('gcc', '-c', '-DKERNEL_ENTRY=' + hex(entry),
        root / 'tools/platform/head.S', '-o', build / 'head.o')
    run('ld', '-Ttext', '0x1c000000', '-e', '_start', '-o', build / 'boot.elf',
        build / 'head.o', build / 'boot.o')
    run('objcopy', '-O', 'binary', build / 'boot.elf', build / 'boot.bin')
    return build / 'boot.bin', physical
