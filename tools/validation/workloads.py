"""Exercise actual user programs, not only kernel entry points."""
import json
from pathlib import Path
import subprocess
import sys

root=Path(__file__).resolve().parents[2]
folder=root/'runs'/sys.argv[1];folder.mkdir(parents=True,exist_ok=False)
cases=[('code5','',7,{'sys_fork','swtch'}),
       ('code10','share',6,{'sys_exe','do_wp_page','sys_exit'}),
       ('code11','shmem',6,{'sys_shmem','sys_fork','sys_exit'}),
       ('code12','create\nwrite\nread\nsync\ndestroy',14,{'sys_create','sys_write','sys_read','sys_sync','sys_destroy'})]
rows=[]
for project,command,seconds,expected in cases:
    output=folder/project
    args=[sys.executable,str(root/'tools/observe.py'),'capture','--project',project,
          '--seconds',str(seconds),'--output',str(output)]
    if command:args+=['--send-text',command]
    with (folder/(project+'.log')).open('w') as log:
        result=subprocess.run(args,stdout=log,stderr=subprocess.STDOUT)
    events=[json.loads(x) for x in (output/'events.jsonl').read_text().splitlines()]
    observed={e.get('symbol') for e in events}
    row={'project':project,'command':command,'exit':result.returncode,
         'expected':sorted(expected),'missing':sorted(expected-observed),
         'pids':sorted({e['pid'] for e in events if e.get('pid') is not None})}
    rows.append(row);print(json.dumps(row),flush=True)
    (folder/'summary.json').write_text(json.dumps(rows,indent=2))
sys.exit(0 if all(r['exit']==0 and not r['missing'] for r in rows) else 1)
