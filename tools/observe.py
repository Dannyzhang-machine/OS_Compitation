#!/usr/bin/env python3
"""Build, launch and externally observe any MaQueOS chapter or staged code_all."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import webbrowser

from nodefusion.adapter import firmware, prepare
from nodefusion.analyze import enrich
from nodefusion.disk import build_disk
from nodefusion.dwarf import LineTable, load_source_bundle
from nodefusion.live import Live, QMP
from nodefusion.report import render
from nodefusion.tcg import decode

ROOT = Path(__file__).resolve().parents[1]
CROSS = ROOT / 'cross-tool'
QEMU = ROOT / '.runtime/qemu11/bin/qemu-system-loongarch64'


def environment():
    return os.environ.copy()


def checked(argv, **kwargs):
    return subprocess.run([str(x) for x in argv], check=True, env=environment(), **kwargs)


def project_path(name):
    project = (ROOT / name).resolve()
    if project.parent != ROOT or not (project / 'kernel/Makefile').is_file():
        raise ValueError('Use an existing top-level project, e.g. code_all or code12')
    return project


def build(project, stage=None):
    cmd = ['make', '-B', '-C', project / 'kernel']
    if project.name == 'code_all' and stage is not None:
        cmd.append(f'LAB_STAGE={stage}')
    checked(cmd)


def needs_disk(project, stage=None):
    if project.name == 'code_all' and stage is not None and stage < 4:
        return False
    return (project / 'xtfs').exists()


def qemu_command(project, display, disk, stage=None):
    if not disk and needs_disk(project, stage):
        disk = build_disk(ROOT, project)
    rom, physical_kernel = firmware(ROOT, project)
    command = [
        str(QEMU), '-machine', 'virt,v-eiointc=off,dmsi=off',
        '-device', 'VGA,addr=2,romfile=', '-net', 'none', '-m', '2G', '-smp', '1',
        '-bios', str(rom),
        '-device', f'loader,file={physical_kernel}',
    ]
    if not display:
        command += ['-display', 'none']
    if disk:
        image = Path(disk).resolve()
        if not image.is_file():
            raise ValueError(f'Disk image does not exist: {image}')
        command += [
            '-snapshot', '-drive', f'format=raw,id=xtfs,file={image},if=none',
            '-device', 'ahci,id=ahci,addr=3', '-device', 'ide-hd,drive=xtfs,bus=ahci.0',
        ]
    elif needs_disk(project, stage):
        raise ValueError('This project needs a disk: prepare xtfs.img and pass --disk PATH')
    return command


def stop(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def extract_syscalls(project, stage=None):
    exceptions = project / 'kernel/excp/exception.c'
    if not exceptions.exists():
        return {}
    text = exceptions.read_text(encoding='utf-8', errors='replace')
    if project.name == 'code_all' and stage is not None:
        cross = ROOT / 'cross-tool/bin/loongarch64-unknown-linux-gnu-gcc'
        if cross.is_file():
            try:
                text = subprocess.run(
                    [str(cross), '-E', '-P', f'-DLAB_STAGE={stage}',
                     '-I' + str(project / 'kernel/include'), str(exceptions)],
                    check=True, capture_output=True, text=True,
                ).stdout
            except subprocess.CalledProcessError:
                pass
    table = re.search(r'syscalls\[\]\)\(\)\s*=\s*\{(.*?)\}', text, re.S)
    return {str(i): name for i, name in enumerate(re.findall(r'\bsys_\w+', table.group(1)))} if table else {}


def capture(args, project):
    stage = args.stage if project.name == 'code_all' else None
    build(project, stage=stage)
    checked(['make', '-C', ROOT / 'tools/tcg'])
    kernel = project / 'kernel/kernel'
    output = Path(args.output).resolve() if args.output else ROOT / 'runs' / time.strftime('%Y%m%d-%H%M%S')
    if ',' in str(output) or ',' in str(ROOT):
        raise ValueError('TCG capture paths must not contain commas')
    command = qemu_command(project, args.display, args.disk, stage=stage)
    output.mkdir(parents=True, exist_ok=False)
    symbols = prepare(ROOT, project, output, stage=stage)
    line_table = LineTable(kernel)

    trace = output / 'trace.jsonl'
    window_insns = args.window_insns
    plugin = (
        f"{ROOT / 'tools/tcg/libnf_maque.so'},out={trace},config={output / 'observer.ini'},"
        f"mode={args.mode},start={args.start_insn},window={window_insns},"
        f"sample={args.sample_insns},max={args.max_events}"
    )
    if args.pid is not None:
        plugin += f',pid={args.pid}'
    if args.program:
        plugin += f',program={args.program}'

    qmp_path = Path(tempfile.gettempdir()) / f'nf-maque-{os.getpid()}.sock'
    command += ['-plugin', plugin, '-qmp', f'unix:{qmp_path},server=on,wait=off']

    manifest = {
        'schema': 'nodefusion.maqueos.tcg/2',
        'project': project.name,
        'stage': stage,
        'backend': 'qemu-11.0.3-tcg-api-v6',
        'probes': {hex(k): v for k, v in symbols.items()},
        'missing_probes': [],
        'mode': args.mode,
        'recording_mode': 'targeted' if args.mode == 'targeted' else 'general',
        'kernel_sha256': hashlib.sha256(kernel.read_bytes()).hexdigest(),
        'command': command,
        'max_events': args.max_events,
        'seconds': args.seconds,
        'start_insn': args.start_insn,
        'window_insns': window_insns,
        'target_pid': args.pid,
        'target_program': args.program,
        'time_axis': 'instruction-dispatch',
        'outcome': 'starting',
        'syscalls': extract_syscalls(project, stage=stage),
        'dwarf_ok': line_table.ok,
        'sources': load_source_bundle(project, set(line_table.files)) if line_table.ok else {},
        'capabilities': {
            'pid': False, 'registers': False, 'guest_memory': False,
            'syscall_number': False, 'segments': True, 'syscall_costs': True,
        },
    }

    qemu = qmp = viewer = None
    events = []
    render([], manifest, output / 'report.html')
    try:
        with (output / 'qemu.log').open('w', encoding='utf-8') as qlog:
            qemu = subprocess.Popen(
                command, stdin=subprocess.DEVNULL, stdout=qlog,
                stderr=subprocess.STDOUT, env=environment(),
            )
            try:
                qmp = QMP(qmp_path)
                if args.live:
                    manifest['outcome'] = 'recording'
                    viewer = Live(output, qmp, manifest, line_table=line_table)
                    print(f'LIVE {viewer.url}', flush=True)
                    if not args.no_open:
                        if shutil.which('powershell.exe'):
                            subprocess.Popen(
                                ['powershell.exe', '-NoProfile', '-WindowStyle', 'Hidden',
                                 '-Command', 'Start-Process', viewer.url],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            )
                        else:
                            webbrowser.open(viewer.url)
                started = time.monotonic()
                sent = False
                panic_saved = False
                panic_detected = False
                trace_offset = 0
                trace_tail = b''
                while qemu.poll() is None:
                    elapsed = time.monotonic() - started
                    if not panic_saved and trace.exists():
                        with trace.open('rb') as stream:
                            stream.seek(trace_offset)
                            chunk = stream.read()
                            trace_offset = stream.tell()
                        trace_tail += chunk
                        panic_detected = panic_detected or b'"kind":"kernel.panic"' in trace_tail
                        if panic_detected:
                            saved, integrity = decode(trace, symbols)
                            if (
                                saved
                                and saved[-1].get('kind') == 'kernel.panic'
                                and integrity.get('snapshots')
                                and integrity['snapshots'][-1].get('anchor_seq') == saved[-1]['seq']
                            ):
                                manifest['panic_seen'] = True
                                checkpoint = {**manifest, **integrity, 'outcome': 'kernel-panic', 'event_count': len(saved)}
                                enrich(saved, checkpoint, kernel_path=kernel, project_dir=project)
                                try:
                                    qmp.screenshot(output)
                                except (OSError, ValueError, RuntimeError):
                                    pass
                                (output / 'manifest.json').write_text(
                                    json.dumps(checkpoint, indent=2, ensure_ascii=False), encoding='utf-8'
                                )
                                (output / 'events.jsonl').write_text(
                                    ''.join(json.dumps(e, ensure_ascii=False) + '\n' for e in saved), encoding='utf-8'
                                )
                                render(saved, checkpoint, output / 'report.html')
                                panic_saved = True
                                print(f'PANIC SAVED {output / "report.html"}', flush=True)
                        trace_tail = trace_tail[-128:]
                    if args.send_text and not sent and elapsed >= args.input_delay:
                        qmp.type_text(args.send_text + '\n')
                        sent = True
                    if viewer and viewer.stopped.is_set():
                        manifest['outcome'] = 'user-stop'
                        break
                    if args.seconds and elapsed >= args.seconds:
                        manifest['outcome'] = 'time-limit'
                        break
                    time.sleep(0.1)
                else:
                    manifest['outcome'] = 'qemu-exit' if qemu.returncode == 0 else 'qemu-error'
            except KeyboardInterrupt:
                manifest['outcome'] = 'user-stop'
            finally:
                if qmp and qemu.poll() is None:
                    try:
                        qmp.screenshot(output)
                    except (OSError, ValueError, RuntimeError):
                        pass
                if viewer:
                    viewer.close()
                if qmp:
                    qmp.close()
                stop(qemu)
    except (OSError, RuntimeError, ValueError) as exc:
        manifest['outcome'] = 'launch-error'
        manifest['error'] = str(exc)
    finally:
        stop(qemu)
        qmp_path.unlink(missing_ok=True)
        if trace.exists():
            try:
                events, integrity = decode(trace, symbols)
                manifest.update(integrity)
            except ValueError as exc:
                manifest['outcome'] = 'trace-error'
                manifest['error'] = str(exc)
        manifest['kernel_entered'] = any(e.get('symbol') == 'main' for e in events)
        manifest['panic_seen'] = any(e.get('symbol') == 'panic' for e in events)
        manifest['capabilities']['pid'] = any(e.get('pid') is not None for e in events)
        manifest['capabilities']['syscall_number'] = any('syscall_number' in e for e in events)
        manifest['event_count'] = len(events)
        manifest['scope_instruction_count'] = sum('scope_insn' in e for e in events)
        manifest['target_observed'] = (
            not (args.pid is not None or args.program) or manifest['scope_instruction_count'] > 0
        )
        manifest['instruction_bytes_observed'] = any(e.get('opcode') is not None for e in events)
        manifest['record_limit_reached'] = len(events) >= args.max_events
        enrich(events, manifest, kernel_path=kernel, project_dir=project)
        (output / 'manifest.json').write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False), encoding='utf-8'
        )
        (output / 'events.jsonl').write_text(
            ''.join(json.dumps(e, ensure_ascii=False) + '\n' for e in events), encoding='utf-8'
        )
        render(events, manifest, output / 'report.html')
        print(f"{manifest['outcome']}: {len(events)} events; {output / 'report.html'}")
    ok = (
        events
        and manifest.get('trace_complete')
        and manifest.get('kernel_entered')
        and manifest.get('target_observed')
        and not manifest.get('panic_seen')
        and manifest['outcome'] in ('time-limit', 'qemu-exit', 'user-stop')
    )
    return 0 if ok else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['doctor', 'build', 'run', 'capture', 'render'])
    parser.add_argument('--project', default='code_all')
    parser.add_argument('--stage', type=int, choices=[0, 1, 2, 3, 4, 5], default=5,
                        help='LAB_STAGE for code_all (0..5, default 5)')
    parser.add_argument('--display', action='store_true', help='Show QEMU window during capture/run')
    parser.add_argument('--disk', help='Existing xtfs disk image, run with temporary writes')
    parser.add_argument('--seconds', type=float, default=None)
    parser.add_argument('--live', action='store_true')
    parser.add_argument('--no-open', action='store_true')
    parser.add_argument('--send-text', help='Type this command in the guest after startup')
    parser.add_argument('--input-delay', type=float, default=1.2)
    parser.add_argument('--max-events', type=int, default=1000000)
    parser.add_argument('--mode', choices=['general', 'targeted', 'processes', 'overview', 'instructions'],
                        default='general')
    parser.add_argument('--start-insn', type=int, default=1)
    parser.add_argument('--window-insns', type=int, default=50000)
    parser.add_argument('--pid', type=int, help='Targeted PID for targeted/instructions mode')
    parser.add_argument('--program', help='Targeted xtfs program name (<=8 ASCII chars)')
    parser.add_argument('--sample-insns', type=int, default=2000000)
    parser.add_argument('--output', help='New capture directory; existing directory for render')
    args = parser.parse_args()

    if args.seconds is None:
        args.seconds = 0 if args.action == 'run' else 15
    if args.action == 'run':
        args.live = True
    if args.pid is not None and args.pid < 0:
        parser.error('--pid must be nonnegative')
    if args.program and not re.fullmatch(r'[A-Za-z0-9_.-]{1,8}', args.program):
        parser.error('--program must be an ASCII xtfs name, at most 8 characters')
    if args.mode == 'targeted' and args.pid is None and not args.program:
        parser.error('--mode targeted requires --program NAME or --pid PID')
    if (args.pid is not None or args.program) and args.mode not in ('targeted', 'instructions'):
        args.mode = 'targeted'

    if args.action == 'render':
        if not args.output:
            parser.error('render requires --output RUN_DIRECTORY')
        output = Path(args.output)
        events = [json.loads(x) for x in (output / 'events.jsonl').read_text(encoding='utf-8').splitlines() if x.strip()]
        manifest = json.loads((output / 'manifest.json').read_text(encoding='utf-8'))
        proj_name = manifest.get('project')
        proj_dir = (ROOT / proj_name) if proj_name and (ROOT / proj_name).is_dir() else None
        kpath = (proj_dir / 'kernel/kernel') if proj_dir and (proj_dir / 'kernel/kernel').is_file() else None
        if proj_dir and kpath:
            enrich(events, manifest, kernel_path=kpath, project_dir=proj_dir)
            (output / 'manifest.json').write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding='utf-8')
        elif not manifest.get('analytics'):
            enrich(events, manifest)
        render(events, manifest, output / 'report.html')
        return 0

    if args.seconds < 0 or min(args.max_events, args.start_insn, args.window_insns, args.sample_insns) < 1:
        parser.error('Capture limits and intervals must be positive')
    if os.name == 'nt':
        parser.error('Run build/run/capture/doctor inside Ubuntu WSL; Windows supports render only')
    if args.action == 'doctor':
        for binary in [CROSS / 'bin/loongarch64-unknown-linux-gnu-gcc', QEMU]:
            checked([binary, '--version'])
        return 0

    project = project_path(args.project)
    if args.action in ('capture', 'run'):
        return capture(args, project)
    build(project, stage=args.stage if project.name == 'code_all' else None)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(f'Error: {exc}', file=sys.stderr)
        sys.exit(1)
