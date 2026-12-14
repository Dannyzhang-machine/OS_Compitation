"""Panic acceptance: original kernel panic path, live inspection, durable replay."""
import json
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
source=ROOT/'code12/xtfs/bin/zzpanic.S'
assert not source.exists()
program=r'''#include "asm.h"
.globl start
start:
    syscall1_a NR_create, datafile
    syscall1_a NR_open, datafile
    or $s0, $a0, $r0
    syscall2_ra NR_write, $s0, content
    syscall1_r NR_close, $s0
    syscall1_a NR_destroy, selfname
    syscall0 NR_exit
selfname: .string "zzpanic"
datafile: .string "zzproof"
content:
    .ascii "before panic\0"
    .fill 499,1,0
'''
results=[]
try:
    source.write_text(program)
    for name,limit in [('panic-live',1000000),('panic-limit',100)]:
        output=ROOT/'runs'/(name+('-'+sys.argv[1] if len(sys.argv)>1 else ''))
        process=subprocess.Popen([sys.executable,'-u',str(ROOT/'tools/observe.py'),'capture','--project','code12','--live','--no-open','--seconds','30','--send-text','zzpanic','--max-events',str(limit),'--output',str(output)],cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        url=None
        try:
            for line in process.stdout:
                print(line.rstrip(),flush=True)
                if line.startswith('LIVE '):url=line.strip()[5:].split('/?')[0]
                if line.startswith('PANIC SAVED '):break
            assert url and process.poll() is None,'Capture must remain running after panic'
            def fetch(path):
                with urllib.request.urlopen(url+path,timeout=10) as response:return response.read()
            state=json.loads(fetch('/api/state'))
            assert state['meta']['panic_seen']
            panic=[e for e in state['events'] if e['kind']=='kernel.panic']
            assert len(panic)==1
            assert 'can not destroy opened executable' in panic[0]['panic_message']
            assert state['snapshots'][-1]['anchor_seq']==panic[0]['seq']
            size=(output/'trace.jsonl').stat().st_size
            time.sleep(1)
            assert (output/'trace.jsonl').stat().st_size==size,'Panic loop must not overwrite/flood evidence'
            assert b'NodeFusion' in fetch('/')
            assert fetch('/screen.png').startswith(b'\x89PNG'.decode('unicode_escape').encode('latin1'))
            assert (output/'report.html').stat().st_size>1000
            if limit>100:
                assert any(e['kind']=='syscall.return' and e.get('call_name')=='sys_write' for e in state['events'])
                assert any(f['name']=='zzproof' and f['size']==512 for s in state['snapshots'] for f in s.get('files',[]))
            request=urllib.request.Request(url+'/api/stop',data=b'{}',headers={'Content-Type':'application/json'})
            urllib.request.urlopen(request,timeout=10).close()
            assert process.wait(timeout=30)==1 # guest panic, not a successful guest run
            manifest=json.loads((output/'manifest.json').read_text())
            assert manifest['panic_seen'] and manifest['trace_complete']
            events=[json.loads(line) for line in (output/'events.jsonl').read_text().splitlines()]
            assert events[-1]['kind']=='kernel.panic'
            results.append({'case':name,'panic':True,'live_after_panic':True,'replay_saved':True,'trace_complete':True,'events':len(events)})
        finally:
            if process.poll() is None:process.terminate();process.wait(timeout=15)
finally:
    source.unlink()
(ROOT/'runs/panic-acceptance.json').write_text(json.dumps(results,indent=2))
print(json.dumps(results),flush=True)
