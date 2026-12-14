"""Offline & Live self-contained HTML report renderer."""
import base64
import json
from pathlib import Path
import zlib


def render(events, manifest, destination):
    raw = json.dumps({'events': events, 'meta': manifest}, ensure_ascii=False).encode('utf-8')
    payload = base64.b64encode(zlib.compress(raw, 6)).decode('ascii')
    directory = Path(__file__).parent
    template = (directory / 'report.html').read_text(encoding='utf-8')
    style = (directory / 'report.css').read_text(encoding='utf-8')
    parts = [
        (directory / 'trace.mjs').read_text(encoding='utf-8'),
        (directory / 'intro.js').read_text(encoding='utf-8') if (directory / 'intro.js').is_file() else '',
        (directory / 'report.js').read_text(encoding='utf-8'),
    ]
    script = '\n'.join(parts)
    template = template.replace('__STYLE__', style).replace('__SCRIPT__', script)
    screen = Path(destination).parent / 'screen.png'
    if screen.exists():
        b64 = base64.b64encode(screen.read_bytes()).decode('ascii')
        template = template.replace('src="screen.png"', 'src="data:image/png;base64,' + b64 + '"')
    Path(destination).write_text(template.replace('__PAYLOAD__', payload), encoding='utf-8')
