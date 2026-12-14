"""Run a program absent from the course examples through the default observer."""
import json
import subprocess
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
source=ROOT/'code12/xtfs/bin/zzcheck.S'
if source.exists(): raise RuntimeError('Validation filename already exists')
program=r'''#include "asm.h"
.globl start
start:
    syscall1_a NR_create, filename
    syscall1_a NR_open, filename
    or $s0, $a0, $r0
    syscall2_ra NR_write, $s0, content
    syscall1_r NR_close, $s0
    syscall0 NR_sync
    syscall1_a NR_output, message
    syscall0 NR_exit
filename:
    .string "zzdata"
message:
    .string "custom program completed\n"
content:
    .ascii "custom resource trace\n\0"
    .fill 489,1,0
'''
output=ROOT/'runs/arbitrary-program'
try:
    source.write_text(program)
    subprocess.run([sys.executable,str(ROOT/'tools/observe.py'),'capture','--project','code12','--seconds','12','--send-text','zzcheck\nzzcheck','--output',str(output)],cwd=ROOT,check=True)
finally:
    source.unlink()
events=[json.loads(s) for s in (output/'events.jsonl').read_text().splitlines()]
meta=json.loads((output/'manifest.json').read_text())
pids={p['pid'] for s in meta['snapshots'] for p in s['processes'] if p.get('program')=='zzcheck'}
assert pids
assert sum(e['kind']=='syscall.handler' and e.get('symbol')=='sys_exit' and e.get('pid') in pids for e in events)==2
for pid in pids:
    instructions=[e for e in events if e.get('pid')==pid and e['kind']=='cpu.instruction']
    assert instructions and all(e.get('opcode') and e.get('asm') for e in instructions)
    calls={e.get('symbol') for e in events if e.get('pid')==pid and e['kind']=='syscall.handler'}
    assert {'sys_create','sys_open','sys_write','sys_close','sys_sync','sys_exit'}<=calls,calls
assert any(f['name']=='zzdata' and f['size']==1024 for s in meta['snapshots'] for f in s.get('files',[]))
assert any(p.get('mappings') for s in meta['snapshots'] for p in s['processes'] if p['pid'] in pids)
assert not meta['record_limit_reached']
print('Custom program validated:',sorted(pids),'instructions, syscalls, mappings, file writes')
