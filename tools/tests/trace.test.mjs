import assert from 'node:assert/strict';
import {buildSteps,describeEvent,resourceDiff,snapshotAt,diskStats,pageStats,bufferStats,decodePteFlags,formatInsns} from '../nodefusion/trace.mjs';
const encoded=values=>Buffer.from(values).toString('base64');
const before={memory_ready:true,filesystem_ready:true,page_refs_b64:encoded([0,1,2]),block_map_b64:encoded([3]),files:[],processes:[],buffers:[{slot:0,blocknr:-1},{slot:1,blocknr:2}]};
const after={memory_ready:true,filesystem_ready:true,page_refs_b64:encoded([1,0,1]),block_map_b64:encoded([7]),files:[{name:'hello_xt',size:512}],processes:[{pid:2,address:'0x123'}],buffers:[{slot:0,blocknr:7},{slot:1,blocknr:2}]};
const diff=resourceDiff(before,after);
assert.deepEqual(diff.allocated,[0]);assert.deepEqual(diff.released,[1]);
assert.deepEqual(diff.references,[{page:2,from:2,to:1}]);assert.deepEqual(diff.diskAllocated,[2]);
assert.equal(diff.buffersChanged.length,1);assert.equal(diff.buffersChanged[0].to,7);
assert.equal(diff.newFiles[0].name,'hello_xt');assert.equal(diff.newProcesses[0].pid,2);
assert.equal(diskStats({...after,filesystem_ready:false}),null);
assert.equal(pageStats({...after,memory_ready:false}).ready,false);
assert.equal(bufferStats(after).occupied,2);
assert.equal(bufferStats({buffers:[{slot:0,blocknr:0,data:'0x0'},{slot:1,blocknr:0,data:'0x0'}]}),null);
assert.equal(decodePteFlags(0x0d).isCow,true);
assert.equal(decodePteFlags(0x0f).isCow,false);
assert.equal(formatInsns(1250000),'1.25M');
assert.equal(snapshotAt([{insn:10,anchor_seq:2},{insn:10,anchor_seq:4}],{insn:10,seq:3}),0);
assert.match(describeEvent({kind:'syscall.return',call_name:'sys_open',result:'0xffffffffffffffff'}).title,/-1/);
const events=[
  {kind:'syscall.handler',symbol:'sys_pause',pid:0},
  {kind:'exception.enter',pid:0},
  {kind:'kernel.function',symbol:'do_signal',pid:0},
  {kind:'syscall.return',call_name:'sys_pause',symbol:'sys_pause',pid:0},
  {kind:'syscall.handler',symbol:'sys_write',pid:2},
  {kind:'syscall.return',call_name:'sys_write',symbol:'sys_write',pid:2},
];
assert.equal(buildSteps(events,'2').length,2);
assert.equal(buildSteps(events).length,3);
assert.equal(buildSteps(events)[0].count,2);
console.log('Trace data, resource deltas, buffer cache, PTE COW decoding and PID filtering: passed');