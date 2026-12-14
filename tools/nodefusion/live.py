"""Loopback-only live viewer and QMP keyboard/screen bridge."""
import collections
import http.server
import json
from pathlib import Path
import socket
import struct
import threading
import time
import urllib.parse
import zlib


class QMP:
    def __init__(self, path):
        self.lock = threading.Lock()
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.settimeout(5)
        deadline = time.monotonic() + 5
        while True:
            try:
                self.socket.connect(str(path))
                break
            except (FileNotFoundError, ConnectionRefusedError):
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.05)
        self.file = self.socket.makefile('rwb')
        json.loads(self.file.readline())
        self.execute('qmp_capabilities')

    def execute(self, command, arguments=None):
        with self.lock:
            self.file.write((json.dumps({'execute': command, 'arguments': arguments or {}}) + '\n').encode())
            self.file.flush()
            while True:
                reply = json.loads(self.file.readline())
                if 'error' in reply:
                    raise RuntimeError(str(reply['error']))
                if 'return' in reply:
                    return reply['return']

    def type_text(self, text):
        mapping = {' ': 'spc', '\n': 'ret', '.': 'dot', '-': 'minus', '/': 'slash', '_': 'minus', ':': 'semicolon'}
        for character in text:
            shift = character.isupper() or character in '_:'
            key = mapping.get(character, character.lower())
            if key not in mapping.values() and not (len(key) == 1 and key.isascii() and key.isalnum()):
                raise ValueError('Only ASCII letters, digits, space, . - / _ : and newline are supported')
            keys = ([{'type': 'qcode', 'data': 'shift'}] if shift else []) + [{'type': 'qcode', 'data': key}]
            self.execute('send-key', {'keys': keys, 'hold-time': 20})
            time.sleep(0.25)

    def screenshot(self, directory):
        raw = directory / 'screen.ppm'
        self.execute('screendump', {'filename': str(raw)})
        data = raw.read_bytes()
        magic, dimensions, depth, pixels = data.split(b'\n', 3)
        if magic != b'P6' or depth != b'255':
            raise ValueError('Unsupported QMP screen format')
        width, height = map(int, dimensions.split())

        def chunk(tag, payload):
            return (
                struct.pack('>I', len(payload))
                + tag
                + payload
                + struct.pack('>I', zlib.crc32(tag + payload) & 0xFFFFFFFF)
            )

        rows = b''.join(b'\0' + pixels[i * width * 3:(i + 1) * width * 3] for i in range(height))
        png = (
            b'\x89PNG\r\n\x1a\n'
            + chunk(b'IHDR', struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(rows))
            + chunk(b'IEND', b'')
        )
        (directory / 'screen.png').write_bytes(png)
        return png

    def close(self):
        self.file.close()
        self.socket.close()


class Live:
    def __init__(self, directory, qmp, manifest, line_table=None):
        self.directory = directory
        self.qmp = qmp
        self.manifest = manifest
        self.line_table = line_table
        self.stopped = threading.Event()
        self.lock = threading.Lock()
        self.events = []
        self.snapshots = []
        self.segments = []
        self.offset = 0
        self.pending = b''
        self.counts = collections.Counter()
        self.pids = set()
        self.mode_insns = {'firmware': 0, 'kernel': 0, 'user': 0}
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, data, kind='application/json', code=200):
                self.send_response(code)
                self.send_header('Content-Type', kind)
                self.send_header('Content-Length', str(len(data)))
                self.send_header('Cache-Control', 'no-store')
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                path = urllib.parse.urlsplit(self.path)
                try:
                    if path.path == '/':
                        self.reply((directory / 'report.html').read_bytes(), 'text/html; charset=utf-8')
                    elif path.path == '/api/state':
                        query = urllib.parse.parse_qs(path.query)
                        after = int(query.get('after', ['0'])[0])
                        after_snapshot = int(query.get('after_snapshot', ['0'])[0])
                        after_segment = int(query.get('after_segment', ['0'])[0])
                        self.reply(
                            json.dumps(
                                owner.state(after, after_snapshot, after_segment),
                                ensure_ascii=False,
                            ).encode()
                        )
                    elif path.path == '/screen.png':
                        self.reply(qmp.screenshot(directory), 'image/png')
                    else:
                        self.reply(b'{}', code=404)
                except (OSError, ValueError, RuntimeError) as exc:
                    self.reply(json.dumps({'error': str(exc)}).encode(), code=500)

            def do_POST(self):
                origin = self.headers.get('Origin')
                if origin and origin != f'http://{self.headers.get("Host")}':
                    self.reply(b'{}', code=403)
                    return
                size = int(self.headers.get('Content-Length', '0'))
                if not 0 <= size <= 4096:
                    self.reply(b'{}', code=413)
                    return
                try:
                    data = json.loads(self.rfile.read(size))
                    if self.path == '/api/input':
                        qmp.type_text(str(data.get('text', ''))[:256])
                    elif self.path == '/api/stop':
                        owner.stopped.set()
                    else:
                        self.reply(b'{}', code=404)
                        return
                    self.reply(b'{"ok":true}')
                except (ValueError, RuntimeError, OSError) as exc:
                    self.reply(json.dumps({'error': str(exc)}).encode(), code=400)

        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f'http://localhost:{self.server.server_port}/?live=1'

    def state(self, after, after_snapshot=0, after_segment=0):
        with self.lock:
            path = self.directory / 'trace.jsonl'
            if path.exists():
                with path.open('rb') as f:
                    f.seek(self.offset)
                    data = f.read()
                    self.offset = f.tell()
                lines = (self.pending + data).split(b'\n')
                self.pending = lines.pop()
                for line in lines:
                    if not line:
                        continue
                    try:
                        row = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    rtype = row.get('type')
                    if rtype == 'snapshot':
                        self.snapshots.append(row)
                    elif rtype == 'segment':
                        self.segments.append(row)
                        m = row.get('mode')
                        if m in self.mode_insns:
                            self.mode_insns[m] += int(row.get('insns', 0))
                    elif 'seq' in row:
                        if self.line_table and self.line_table.ok and row.get('pc'):
                            try:
                                loc = self.line_table.resolve(int(row['pc'], 16))
                                if loc and loc.file:
                                    row['src'] = str(loc)
                                    row['src_file'] = loc.file
                                    row['src_line'] = loc.line
                            except (ValueError, TypeError):
                                pass
                        self.events.append(row)
                        self.counts[row.get('kind', '')] += 1
                        if row.get('pid') is not None:
                            self.pids.add(row['pid'])
            pending = [e for e in self.events if e['seq'] > after]
            if len(pending) > 10000:
                step = max(1, len(pending) // 2000)
                kept = {e['seq']: e for e in pending[::step]}
                kept.update({e['seq']: e for e in pending if e.get('pid') not in (None, 0)})
                kept.update({e['seq']: e for e in pending[-3000:]})
                rows = sorted(kept.values(), key=lambda e: e['seq'])[-9500:]
                if after == 0:
                    first = {e['seq']: e for e in pending[:500]}
                    first.update({e['seq']: e for e in rows})
                    rows = sorted(first.values(), key=lambda e: e['seq'])
            else:
                rows = pending
            new_segs = self.segments[max(0, after_segment):]
            if len(new_segs) > 2000:
                step = max(1, len(new_segs) // 1500)
                new_segs = new_segs[::step][-2000:]
            meta = {
                **self.manifest,
                'captured_count': len(self.events),
                'captured_pids': len(self.pids),
                'captured_syscalls': self.counts['syscall.return'] or self.counts['syscall.enter'],
                'mode_insns': dict(self.mode_insns),
                'record_limit_reached': len(self.events) >= self.manifest['max_events'],
            }
            return {
                'events': rows,
                'snapshots': self.snapshots[max(0, after_snapshot):],
                'segments': new_segs,
                'snapshot_count': len(self.snapshots),
                'segment_count': len(self.segments),
                'meta': meta,
                'display_skipped': len(pending) - len(rows),
            }

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
