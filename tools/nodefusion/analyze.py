"""Enrich MaQueOS TCG traces with DWARF source lines, boot milestones,
PLV0/PLV3 privilege summaries, per-syscall CPU instruction costs, and buffer cache stats.
"""
from __future__ import annotations

import base64
from collections import defaultdict
from pathlib import Path
from typing import Any

from nodefusion.dwarf import LineTable, load_source_bundle

BOOT_ORDER = [
    ('_start', '内核入口 _start', '引导栈初始化与跳转'),
    ('main', '内核主函数 main', '按阶段初始化各子系统'),
    ('mem_init', '物理内存与页表 mem_init', '初始化 128 MiB mem_map 与 DMW/PWCL'),
    ('shmem_init', '共享内存表 shmem_init', '预分配 16 个共享内存物理页'),
    ('con_init', '控制台显存 con_init', '初始化 VGA 显存与键盘队列'),
    ('mm_stage_demo', '内存页表演示 mm_stage_demo', '验证物理页分配与二级页表映射'),
    ('disk_init', '磁盘驱动与缓冲 disk_init', '初始化 16 槽缓冲块与 AHCI DMA'),
    ('excp_init', '中断异常初始化 excp_init', '配置定时器、例外入口与外设 IRQ'),
    ('process_init', '初始进程构建 process_init', '创建 PID 0 页表并装载 proc0'),
    ('int_on', '开启全局中断 int_on', '使能 CRMD.IE，进入中断驱动态'),
    ('sys_mount', '挂载文件系统 sys_mount', '读入 xtfs inode 表与磁盘位图'),
    ('sys_exe', '装载 Shell / 应用 sys_exe', '切换至用户态程序执行'),
]


def _count_used_pages(snap: dict | None) -> int | None:
    if not snap or snap.get('memory_ready') is False or not snap.get('page_refs_b64'):
        return None
    raw = base64.b64decode(snap['page_refs_b64'])
    return sum(1 for b in raw if b > 0)


def _snapshot_at_insn(snapshots: list[dict], insn: int) -> dict | None:
    lo, hi = 0, len(snapshots)
    while lo < hi:
        mid = (lo + hi) >> 1
        if snapshots[mid].get('insn', 0) <= insn:
            lo = mid + 1
        else:
            hi = mid
    return snapshots[lo - 1] if lo > 0 else None


def _compact_segments(segments: list[dict], limit: int = 8000) -> list[dict]:
    if not segments:
        return []
    # Merge directly adjacent segments that share (mode, pid, category, label).
    merged: list[dict] = []
    for seg in segments:
        if (
            merged
            and merged[-1]['mode'] == seg['mode']
            and merged[-1]['pid'] == seg['pid']
            and merged[-1]['category'] == seg['category']
            and merged[-1]['label'] == seg['label']
            and abs(seg['start'] - merged[-1]['end']) <= 4
        ):
            merged[-1]['end'] = max(merged[-1]['end'], seg['end'])
            merged[-1]['insns'] = merged[-1]['end'] - merged[-1]['start']
        else:
            merged.append(dict(seg))
    if len(merged) <= limit:
        return merged
    # Prioritize boot, syscall, exception, schedule, user segments and downsample repetitive timer ticks.
    important = [s for s in merged if s.get('category') != 'interrupt' or s.get('label') != 'timer_interrupt']
    if len(important) <= limit:
        step = max(1, (len(merged) - len(important)) // max(1, limit - len(important)))
        irqs = [s for s in merged if s.get('category') == 'interrupt' and s.get('label') == 'timer_interrupt'][::step]
        combined = sorted(important + irqs, key=lambda s: s['start'])
        return combined[:limit]
    stride = max(1, len(merged) // limit)
    return merged[::stride][:limit]


def enrich(
    events: list[dict[str, Any]],
    manifest: dict[str, Any],
    kernel_path: Path | None = None,
    project_dir: Path | None = None,
) -> dict[str, Any]:
    """Attach DWARF source locations to events and compute high-level OS analytics."""
    line_table = LineTable(kernel_path)
    referenced_files: set[str] = set()

    if line_table.ok:
        for ev in events:
            pc_s = ev.get('pc')
            if not pc_s:
                continue
            try:
                pc = int(pc_s, 16)
            except (ValueError, TypeError):
                continue
            loc = line_table.resolve(pc)
            if loc and loc.file:
                ev['src'] = str(loc)
                ev['src_file'] = loc.file
                ev['src_line'] = loc.line
                referenced_files.add(loc.file)

    snapshots: list[dict] = manifest.get('snapshots') or []
    segments: list[dict] = manifest.get('segments') or []

    # Map PID -> program name from snapshots and sys_exe events
    pid_programs: dict[int, str] = {}
    for snap in snapshots:
        for proc in snap.get('processes') or []:
            if proc.get('program') and proc.get('pid') is not None:
                pid_programs[int(proc['pid'])] = proc['program']
    if 0 not in pid_programs and any(e.get('pid') == 0 for e in events):
        pid_programs[0] = 'proc0'

    # 1. Boot phases
    first_seen: dict[str, dict] = {}
    for ev in events:
        sym = ev.get('symbol') or ev.get('call_name') or ''
        if sym and sym not in first_seen:
            first_seen[sym] = ev
    boot_phases = []
    for sym, title, desc in BOOT_ORDER:
        ev = first_seen.get(sym)
        if not ev:
            continue
        insn = ev.get('insn', 0)
        snap = _snapshot_at_insn(snapshots, insn)
        boot_phases.append({
            'symbol': sym,
            'title': title,
            'desc': desc,
            'seq': ev.get('seq'),
            'insn': insn,
            'pages_used': _count_used_pages(snap),
            'src': ev.get('src'),
        })
    for idx in range(len(boot_phases)):
        if idx + 1 < len(boot_phases):
            boot_phases[idx]['delta_insns'] = max(0, boot_phases[idx + 1]['insn'] - boot_phases[idx]['insn'])
        else:
            boot_phases[idx]['delta_insns'] = 0

    # 2. Privilege breakdown (Firmware vs Kernel PLV0 vs User PLV3)
    mode_insns = manifest.get('mode_insns') or {}
    fw_insns = int(mode_insns.get('firmware', 0))
    kern_insns = int(mode_insns.get('kernel', 0))
    user_insns = int(mode_insns.get('user', 0))
    if not (fw_insns or kern_insns or user_insns) and segments:
        for seg in segments:
            ins = int(seg.get('insns', 0))
            if seg.get('mode') == 'firmware':
                fw_insns += ins
            elif seg.get('mode') == 'user':
                user_insns += ins
            else:
                kern_insns += ins
    total_mode = max(1, fw_insns + kern_insns + user_insns)

    cat_insns: dict[str, int] = defaultdict(int)
    irq_stats: dict[str, dict[str, int]] = defaultdict(lambda: {'count': 0, 'insns': 0})
    for seg in segments:
        cat = seg.get('category', 'kernel')
        ins = int(seg.get('insns', 0))
        cat_insns[cat] += ins
        if cat in ('interrupt', 'exception'):
            lbl = seg.get('label') or cat
            irq_stats[lbl]['count'] += 1
            irq_stats[lbl]['insns'] += ins

    # Also count exact event hits for interrupts / page faults / TLB
    event_counts: dict[str, int] = defaultdict(int)
    for ev in events:
        sym = ev.get('symbol') or ''
        if sym in ('timer_interrupt', 'keyboard_interrupt', 'disk_interrupt', 'do_no_page', 'do_wp_page', 'tlb_handler', 'swtch', 'panic'):
            event_counts[sym] += 1

    pid_mode_raw = manifest.get('pid_mode_insns') or {}
    pid_breakdown = []
    for k, vals in sorted(pid_mode_raw.items(), key=lambda kv: int(kv[0])):
        pid_i = int(k)
        ku = int(vals.get('kernel', 0))
        uu = int(vals.get('user', 0))
        pid_breakdown.append({
            'pid': pid_i,
            'program': pid_programs.get(pid_i, 'proc0' if pid_i == 0 else ''),
            'kernel_insns': ku,
            'user_insns': uu,
            'total_insns': ku + uu,
        })

    # 3. Per-syscall CPU instruction cost invocations & summary
    syscalls_map = manifest.get('syscalls') or {}
    invocations = []
    by_name: dict[str, list[dict]] = defaultdict(list)
    for ev in events:
        if ev.get('kind') != 'syscall.return':
            continue
        name = ev.get('call_name') or ev.get('symbol') or ''
        if not name and ev.get('syscall_number') is not None:
            name = syscalls_map.get(str(ev['syscall_number'])) or syscalls_map.get(ev['syscall_number']) or f"syscall#{ev['syscall_number']}"
        if not name:
            name = 'syscall'
        cpu_i = int(ev.get('cpu_insns', 0))
        wall_i = int(ev.get('wall_insns', cpu_i))
        blk_i = int(ev.get('blocked_insns', max(0, wall_i - cpu_i)))
        irq_i = int(ev.get('irq_insns', 0))
        pid_v = ev.get('pid')
        res_raw = ev.get('result')
        res_signed = None
        if res_raw is not None:
            try:
                v = int(res_raw, 16)
                res_signed = v - (1 << 64) if v >= (1 << 63) else v
            except (ValueError, TypeError):
                res_signed = None
        item = {
            'seq': ev.get('seq'),
            'enter_insn': ev.get('enter_insn', ev.get('insn', 0)),
            'return_insn': ev.get('insn', 0),
            'pid': pid_v,
            'program': pid_programs.get(pid_v, '') if pid_v is not None else '',
            'name': name,
            'cpu_insns': cpu_i,
            'blocked_insns': blk_i,
            'wall_insns': wall_i,
            'irq_insns': irq_i,
            'text': ev.get('call_text') or '',
            'args': (ev.get('call_args') or [])[:3],
            'result': res_signed,
            'src': ev.get('src') or '',
        }
        invocations.append(item)
        by_name[name].append(item)

    syscalls_summary = []
    for name, items in by_name.items():
        cpus = [x['cpu_insns'] for x in items]
        blks = [x['blocked_insns'] for x in items]
        walls = [x['wall_insns'] for x in items]
        syscalls_summary.append({
            'name': name,
            'count': len(items),
            'total_cpu_insns': sum(cpus),
            'avg_cpu_insns': round(sum(cpus) / len(cpus), 1),
            'min_cpu_insns': min(cpus),
            'max_cpu_insns': max(cpus),
            'avg_blocked_insns': round(sum(blks) / len(blks), 1),
            'total_wall_insns': sum(walls),
        })
    syscalls_summary.sort(key=lambda x: (-x['avg_cpu_insns'], -x['count']))

    # 4. Buffer cache hit-rate & disk I/O summary
    read_block_calls = sum(1 for e in events if e.get('symbol') == 'read_block')
    write_block_calls = sum(1 for e in events if e.get('symbol') == 'write_block')
    disk_reads = 0
    disk_writes = 0
    for e in events:
        if e.get('symbol') == 'rw_disk':
            args = e.get('args') or []
            if len(args) >= 3 and args[2]:
                try:
                    op = int(args[2], 16)
                    if op == 0x25:
                        disk_reads += 1
                    elif op == 0x35:
                        disk_writes += 1
                except ValueError:
                    pass
    cache_hits = max(0, read_block_calls - disk_reads)
    hit_rate = round((cache_hits / read_block_calls) * 100.0, 1) if read_block_calls else None

    compact_segs = _compact_segments(segments)
    sources = load_source_bundle(project_dir, referenced_files)

    manifest['segments'] = compact_segs
    manifest['dwarf_ok'] = line_table.ok
    manifest['dwarf_files'] = line_table.files
    manifest['sources'] = sources
    manifest['analytics'] = {
        'boot_phases': boot_phases,
        'privilege': {
            'firmware_insns': fw_insns,
            'kernel_insns': kern_insns,
            'user_insns': user_insns,
            'total_insns': fw_insns + kern_insns + user_insns,
            'firmware_pct': round(fw_insns * 100.0 / total_mode, 2),
            'kernel_pct': round(kern_insns * 100.0 / total_mode, 2),
            'user_pct': round(user_insns * 100.0 / total_mode, 2),
            'by_category': dict(cat_insns),
            'by_pid': pid_breakdown,
        },
        'syscalls_summary': syscalls_summary,
        'syscall_invocations': invocations[:2000],
        'syscall_invocations_total': len(invocations),
        'interrupts': {
            'by_segment': dict(irq_stats),
            'event_counts': dict(event_counts),
        },
        'buffer_cache': {
            'read_block_calls': read_block_calls,
            'write_block_calls': write_block_calls,
            'disk_reads': disk_reads,
            'disk_writes': disk_writes,
            'cache_hits': cache_hits,
            'hit_rate': hit_rate,
        },
    }
    return manifest
