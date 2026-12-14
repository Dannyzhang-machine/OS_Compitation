import struct
import json

RECORD = struct.Struct('<QQII')


def decode(path, symbols):
    data = path.read_bytes()
    if data.startswith(b'{'):
        events, snapshots, segments, caps, end = [], [], [], {}, {}
        complete = data.endswith(b'\n')
        for line in data.splitlines():
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                complete = False
                continue
            kind = item.get('type')
            if kind == 'snapshot':
                snapshots.append(item)
            elif kind == 'segment':
                segments.append(item)
            elif kind == 'capabilities':
                caps.update(item)
            elif kind == 'end':
                end = item
            else:
                events.append(item)
        for event in events:
            if event.get('kind') == 'syscall.enter' and len(event.get('args', [])) == 8 and event['args'][7] is not None:
                event['syscall_number'] = int(event['args'][7], 16)
        return events, {
            'trace_complete': complete and bool(end),
            'total_dispatches': end.get('total_dispatches'),
            'snapshots': snapshots,
            'segments': segments,
            'mode_insns': end.get('mode_insns'),
            'pid_mode_insns': end.get('pid_mode_insns'),
            'capabilities': caps,
            'record_limit_reached': end.get('record_limit_reached', False),
            'boundary_limit_reached': end.get('boundary_limit_reached', False),
            'segment_limit_reached': end.get('segment_limit_reached', False),
        }
    if data[:8] != b'NFMAQUE1':
        raise ValueError('Missing or invalid TCG trace header')
    complete = (len(data) - 8) % RECORD.size == 0
    events, ended, total = [], False, 0
    for offset in range(8, len(data) - RECORD.size + 1, RECORD.size):
        insn, pc, opcode, kind = RECORD.unpack_from(data, offset)
        missing_bytes = bool(kind & 0x80000000)
        kind &= 0x7fffffff
        total = insn
        if kind == 5:
            ended = True
            continue
        name = symbols.get(pc, '')
        label = {1: 'cpu.sample', 2: 'kernel.symbol', 3: 'syscall.instruction', 4: 'cpu.instruction'}.get(kind)
        if label is None:
            raise ValueError(f'Unknown TCG record kind {kind}')
        events.append({
            'seq': len(events) + 1,
            'insn': insn,
            'pid': None,
            'cpu': 0,
            'kind': label,
            'symbol': name,
            'pc': hex(pc),
            'opcode': None if kind == 1 or missing_bytes else f'{opcode:08x}',
        })
    return events, {'trace_complete': complete and ended, 'total_dispatches': total}
