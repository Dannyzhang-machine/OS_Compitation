"""Run every chapter and preserve evidence; exit nonzero on missing kernel entry."""
import collections
import json
from pathlib import Path
import subprocess
import sys

root=Path(__file__).resolve().parents[2]
folder=root/'runs'/sys.argv[1]
folder.mkdir(parents=True,exist_ok=False)
rows=[]
for chapter in range(1,13):
    project=f'code{chapter}';output=folder/project
    with (folder/(project+'.log')).open('w') as log:
        result=subprocess.run([sys.executable,str(root/'tools/observe.py'),'capture',
            '--project',project,'--seconds','4','--sample-insns','2000000','--output',str(output)],
            stdout=log,stderr=subprocess.STDOUT)
    events=[json.loads(s) for s in (output/'events.jsonl').read_text().splitlines()] if (output/'events.jsonl').exists() else []
    manifest=json.loads((output/'manifest.json').read_text()) if (output/'manifest.json').exists() else {}
    functions=sorted({e.get('symbol','') for e in events} - {''})
    row={'project':project,'exit':result.returncode,'main_seen':'main' in functions,
         'panic':'panic' in functions,'functions':functions,
         'kinds':dict(collections.Counter(e['kind'] for e in events)),
         'pids':sorted({e['pid'] for e in events if e.get('pid') is not None}),
         'snapshots':len(manifest.get('snapshots',[])), 'last_pc':events[-1]['pc'] if events else None}
    rows.append(row);print(json.dumps(row),flush=True)
    (folder/'summary.json').write_text(json.dumps(rows,indent=2))
sys.exit(0 if all(r['exit']==0 and r['main_seen'] and not r['panic'] for r in rows) else 1)
