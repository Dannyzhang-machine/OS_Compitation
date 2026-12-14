import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from nodefusion.tcg import decode, RECORD
from nodefusion.report import render
from nodefusion.live import Live


class CaptureTests(unittest.TestCase):
    def trace(self, data):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / 'trace.nfb'
        path.write_bytes(data)
        return path

    def test_instruction_symbols_and_unknown_pid(self):
        path = self.trace(b'NFMAQUE1' + RECORD.pack(7, 0x200000, 0x1234, 2) + RECORD.pack(10, 0, 0, 5))
        events, meta = decode(path, {0x200000: 'main'})
        self.assertEqual(events[0]['symbol'], 'main')
        self.assertIsNone(events[0]['pid'])
        self.assertEqual(events[0]['insn'], 7)
        self.assertTrue(meta['trace_complete'])

    def test_partial_crash_trace_keeps_complete_records(self):
        path = self.trace(b'NFMAQUE1' + RECORD.pack(3, 4, 0xabc, 4) + b'partial')
        events, meta = decode(path, {})
        self.assertEqual(len(events), 1)
        self.assertFalse(meta['trace_complete'])

    def test_bad_header_rejected(self):
        with self.assertRaises(ValueError):
            decode(self.trace(b'not a trace'), {})

    def test_missing_instruction_bytes_are_not_zero(self):
        path = self.trace(b'NFMAQUE1' + RECORD.pack(1, 4, 0, 0x80000004))
        events, _ = decode(path, {})
        self.assertIsNone(events[0]['opcode'])

    def test_report_cannot_inject_script_via_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'report.html'
            render([], {'project': '</script><script>alert(1)</script>'}, output)
            result = output.read_text(encoding='utf-8')
            self.assertNotIn('</script><script>alert(1)', result)
            self.assertNotIn('__PAYLOAD__', result)

    def test_modern_trace_keeps_syscall_number_and_snapshots(self):
        rows=[{'type':'capabilities','registers':True},
              {'seq':1,'kind':'syscall.enter','args':['0x0']*7+['0xc'],'pid':2},
              {'type':'snapshot','insn':8,'processes':[{'pid':2}]},
              {'type':'end','total_dispatches':9}]
        path=self.trace(('\n'.join(json.dumps(r) for r in rows)+'\n').encode())
        events,meta=decode(path,{})
        self.assertEqual(events[0]['syscall_number'],12)
        self.assertEqual(meta['snapshots'][0]['processes'][0]['pid'],2)
        self.assertTrue(meta['trace_complete'])

    def test_live_rendering_catches_up_without_changing_raw_trace(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'trace.jsonl'
            original=''.join(json.dumps({'seq':i,'kind':'syscall.enter','pid':0})+'\n' for i in range(1,20001))
            path.write_text(original)
            viewer=Live(Path(directory),None,{'max_events':30000})
            try:
                state=viewer.state(0)
                self.assertEqual(state['events'][-1]['seq'],20000)
                self.assertGreater(state['display_skipped'],0)
                self.assertEqual(state['meta']['captured_count'],20000)
                self.assertEqual(path.read_text(),original)
                self.assertEqual(viewer.state(20000)['events'],[])
            finally:viewer.close()

    def test_segments_and_analytics_enrichment(self):
        from nodefusion.analyze import enrich
        rows = [
            {'type': 'capabilities', 'registers': True, 'segments': True, 'syscall_costs': True},
            {'seq': 1, 'insn': 10, 'mode': 'kernel', 'pid': None, 'kind': 'boot.phase', 'symbol': 'main', 'pc': '0x9000000000200040'},
            {'seq': 2, 'insn': 120, 'mode': 'user', 'pid': 2, 'kind': 'syscall.enter', 'args': ['0x0'] * 7 + ['0xe'], 'pc': '0x100'},
            {'seq': 3, 'insn': 1850, 'mode': 'kernel', 'pid': 2, 'kind': 'syscall.return', 'call_name': 'sys_write', 'enter_insn': 120, 'cpu_insns': 1400, 'wall_insns': 1730, 'blocked_insns': 330, 'result': '0x0', 'pc': '0x9000000000200300'},
            {'type': 'segment', 'start': 1, 'end': 10, 'insns': 9, 'mode': 'firmware', 'pid': None, 'category': 'boot', 'label': 'firmware', 'pc': '0x1c000000'},
            {'type': 'segment', 'start': 10, 'end': 120, 'insns': 110, 'mode': 'kernel', 'pid': None, 'category': 'boot', 'label': 'main', 'pc': '0x9000000000200040'},
            {'type': 'segment', 'start': 120, 'end': 1520, 'insns': 1400, 'mode': 'kernel', 'pid': 2, 'category': 'syscall', 'label': 'sys_write', 'pc': '0x9000000000200300'},
            {'type': 'segment', 'start': 1520, 'end': 2520, 'insns': 1000, 'mode': 'user', 'pid': 2, 'category': 'user', 'label': 'user', 'pc': '0x104'},
            {'type': 'snapshot', 'insn': 1850, 'anchor_seq': 3, 'processes': [{'pid': 2, 'father_pid': 1, 'program': 'write'}], 'buffers': [{'slot': 0, 'blocknr': 5, 'data': '0x9000000007ff0000'}]},
            {'type': 'end', 'total_dispatches': 2520, 'mode_insns': {'firmware': 9, 'kernel': 1510, 'user': 1000}, 'pid_mode_insns': {'2': {'kernel': 1400, 'user': 1000}}},
        ]
        path = self.trace(('\n'.join(json.dumps(r) for r in rows) + '\n').encode())
        events, integrity = decode(path, {})
        manifest = {'project': 'code_all', 'stage': 5, 'syscalls': {'14': 'sys_write'}, **integrity}
        enrich(events, manifest)
        an = manifest['analytics']
        self.assertEqual(an['privilege']['user_insns'], 1000)
        self.assertEqual(an['privilege']['kernel_insns'], 1510)
        self.assertEqual(an['syscalls_summary'][0]['name'], 'sys_write')
        self.assertEqual(an['syscalls_summary'][0]['avg_cpu_insns'], 1400.0)
        self.assertEqual(an['syscall_invocations'][0]['blocked_insns'], 330)
        self.assertEqual(an['boot_phases'][0]['symbol'], 'main')

    def test_report_embeds_droplet_intro(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'report.html'
            render([], {'project': 'code_all', 'stage': 5}, output)
            html = output.read_text(encoding='utf-8')
            self.assertIn('dropletIntro', html)
            self.assertIn('mountDropletIntro', html)
            self.assertIn('prismSpectrum', html)


if __name__ == '__main__':
    unittest.main()
