/* NodeFusion · 60fps Living OS Animation Engine & Click-to-Inspect Drawers */
const $ = id => document.getElementById(id);

const packed = Uint8Array.from(atob($('data').textContent), c => c.charCodeAt(0));
const payload = JSON.parse(await new Response(new Blob([packed]).stream().pipeThrough(new DecompressionStream('deflate'))).text());

let events = payload.events || [];
let meta = payload.meta || {};
let snapshots = meta.snapshots || [];
let segments = meta.segments || [];

const urlParams = new URLSearchParams(location.search);
const isLive = urlParams.has('live');
const isEmbed = urlParams.has('embed');
if (isEmbed) document.body.classList.add('embed-mode');

/* ====== Core State ====== */
let steps = [];
let stepCache = [];
let stepStacks = [];
let chapters = [];
let position = 0;
let playDepth = 1; // 1 = L1 主干 (default), 2 = L2 子调用, 3 = L3 明细
let following = isLive;
let playing = false;
let playSpeed = 1;
let playTimer = null;
let playStopAt = null;
let customStepMs = null;
let snapshotCount = snapshots.length;
let segmentCount = segments.length;
let pidPrograms = new Map();
let diskEvents = [];
let consoleOutputs = [];
let conInitInsn = Infinity;
let syscallFilter = '';
let selectedVaPid = null;
let activeInspector = null;
let lastRegValues = {};
let userBrowsingReel = false;
let reelTargetScroll = 0;
const summaryCache = new WeakMap();

/* 60fps Smooth Animation State */
const MEM_BUCKETS = 384; // 48 x 8 landscape
const anim = {
  insn: 0,
  targetInsn: 0,
  stepDeltaInsns: 0,
  targetStepDelta: 0,
  stepMode: 'kernel',
  playFrac: 0,
  targetPlayFrac: 0,
  pulse: 0,
  memUsedRatio: new Float32Array(MEM_BUCKETS),
  memSharedRatio: new Float32Array(MEM_BUCKETS),
  memTargetUsed: new Float32Array(MEM_BUCKETS),
  memTargetShared: new Float32Array(MEM_BUCKETS),
  memGlow: new Float32Array(MEM_BUCKETS),
  memGlowKind: new Uint8Array(MEM_BUCKETS), // 1=alloc, 2=cow, 3=free
  lastMemBytes: null,
  lastDiskBytes: null,
  lastFullMemMeta: null,
  lastHotTimers: new Map(),
};

const PROC_STATE = {
  0: ['就绪', 'ready'],
  1: ['不可中断等待', 'wait'],
  2: ['等待/睡眠', 'wait'],
  3: ['已退出', 'exit'],
};

const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function showTip(x, y, html) {
  const el = $('floatingTip');
  el.innerHTML = html;
  el.style.display = 'block';
  const r = el.getBoundingClientRect();
  el.style.left = Math.max(8, Math.min(window.innerWidth - r.width - 12, x + 14)) + 'px';
  el.style.top = Math.max(8, Math.min(window.innerHeight - r.height - 12, y + 14)) + 'px';
}
function hideTip() { $('floatingTip').style.display = 'none'; }

function setupCanvas(canvas, cssHeight, cssWidth = null) {
  const w = Math.max(32, cssWidth || canvas.clientWidth || canvas.parentElement?.clientWidth || 320);
  const h = Math.max(16, cssHeight || canvas.clientHeight || 100);
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const tw = Math.round(w * dpr);
  const th = Math.round(h * dpr);
  if (canvas.width !== tw || canvas.height !== th) {
    canvas.width = tw;
    canvas.height = th;
  }
  const ctx = canvas.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  return { ctx, w, h };
}

function roundRect(ctx, x, y, w, h, r) {
  const k = Math.max(0, Math.min(r, w / 2, h / 2));
  ctx.beginPath();
  ctx.moveTo(x + k, y);
  ctx.arcTo(x + w, y, x + w, y + h, k);
  ctx.arcTo(x + w, y + h, x, y + h, k);
  ctx.arcTo(x, y + h, x, y, k);
  ctx.arcTo(x, y, x + w, y, k);
  ctx.closePath();
}

function snapSummary(s) {
  if (!s) return { pages: null, disk: null, buffers: null };
  if (!summaryCache.has(s)) {
    summaryCache.set(s, { pages: pageStats(s), disk: diskStats(s), buffers: bufferStats(s) });
  }
  return summaryCache.get(s);
}

/* ====== Data Indexing & Analytics ====== */
function rebuildIndexes() {
  pidPrograms = new Map([[0, 'proc0']]);
  diskEvents = [];
  consoleOutputs = [];
  conInitInsn = Infinity;
  for (let i = 0; i < events.length; i++) {
    const e = events[i];
    if (e.symbol === 'con_init' && Number(e.insn || 0) < conInitInsn) {
      conInitInsn = Number(e.insn || 0);
    }
    if (e.pid !== null && e.pid !== undefined && e.call_name === 'sys_exe' && e.call_text) {
      const name = e.call_text.trim().split(/\s+/)[0];
      if (name) pidPrograms.set(e.pid, name);
    }
    if (e.call_name === 'sys_output' && e.kind === 'syscall.return' && e.call_text) {
      consoleOutputs.push({ insn: Number(e.insn || 0), text: String(e.call_text) });
    }
    if (e.kind === 'kernel.panic' && e.panic_message) {
      consoleOutputs.push({ insn: Number(e.insn || 0), text: '\n' + String(e.panic_message) + '\n' });
    }
    if (e.kind?.startsWith('disk.') || e.symbol === 'rw_disk' || e.symbol === 'write_block' || e.symbol === 'read_block' || e.call_name === 'sys_sync') {
      diskEvents.push({ index: i, event: e });
    }
  }
  const bootCon = (meta.analytics?.boot_phases || []).find(b => b.symbol === 'con_init');
  if (bootCon && Number(bootCon.insn || 0) < conInitInsn) conInitInsn = Number(bootCon.insn || 0);
  if (!Number.isFinite(conInitInsn) && consoleOutputs.length) conInitInsn = 0;
  for (const s of snapshots) {
    for (const p of s.processes || []) {
      if (p.program) pidPrograms.set(p.pid, p.program);
    }
  }
  populatePidSelect();
}

function populatePidSelect() {
  const sel = $('pidSelect');
  const prev = sel.value;
  const pids = new Set();
  for (const e of events) if (e.pid !== null && e.pid !== undefined) pids.add(e.pid);
  for (const s of snapshots) for (const p of s.processes || []) pids.add(p.pid);
  const sorted = [...pids].sort((a, b) => a - b);
  sel.innerHTML = '<option value="">全部进程</option>' + sorted.map(pid => {
    const prog = pidPrograms.get(pid);
    return `<option value="${pid}">PID ${pid}${prog ? ' · ' + esc(prog) : ''}</option>`;
  }).join('');
  if ([...sel.options].some(o => o.value === prev)) sel.value = prev;
}

function computeAnalytics() {
  if (!isLive && meta.analytics) return meta.analytics;
  const priv = { firmware_insns: 0, kernel_insns: 0, user_insns: 0, total_insns: 0, by_pid: [] };
  const mi = meta.mode_insns;
  if (mi) {
    priv.firmware_insns = Number(mi.firmware || 0);
    priv.kernel_insns = Number(mi.kernel || 0);
    priv.user_insns = Number(mi.user || 0);
  }
  const pidMap = new Map();
  for (const s of segments) {
    const ins = Number(s.insns || 0);
    if (!mi) {
      if (s.mode === 'firmware') priv.firmware_insns += ins;
      else if (s.mode === 'user') priv.user_insns += ins;
      else priv.kernel_insns += ins;
    }
    if (s.pid !== null && s.pid !== undefined) {
      if (!pidMap.has(s.pid)) pidMap.set(s.pid, { pid: s.pid, program: pidPrograms.get(s.pid) || '', kernel_insns: 0, user_insns: 0 });
      const row = pidMap.get(s.pid);
      if (s.mode === 'user') row.user_insns += ins;
      else row.kernel_insns += ins;
    }
  }
  priv.total_insns = priv.firmware_insns + priv.kernel_insns + priv.user_insns;
  priv.by_pid = [...pidMap.values()].sort((a, b) => a.pid - b.pid);

  const scMap = new Map();
  const invocations = [];
  const interrupts = new Map();
  for (const e of events) {
    if (e.kind === 'syscall.return') {
      const name = callName(e, meta);
      const cpu = Number(e.cpu_insns || 0);
      const blk = Number(e.blocked_insns || 0);
      invocations.push({ seq: e.seq, insn: e.insn, pid: e.pid, name, cpu_insns: cpu, blocked_insns: blk, result: e.result, call_text: e.call_text || '' });
      if (!scMap.has(name)) scMap.set(name, { name, count: 0, total_cpu_insns: 0, max_cpu_insns: 0, total_blocked_insns: 0 });
      const rec = scMap.get(name);
      rec.count++;
      rec.total_cpu_insns += cpu;
      rec.max_cpu_insns = Math.max(rec.max_cpu_insns, cpu);
      rec.total_blocked_insns += blk;
    } else if (e.kind?.startsWith('interrupt.') || e.symbol?.endsWith('_interrupt') || e.symbol === 'do_no_page' || e.symbol === 'do_wp_page') {
      const k = e.symbol || e.kind;
      interrupts.set(k, (interrupts.get(k) || 0) + 1);
    }
  }
  const syscalls_summary = [...scMap.values()].map(r => ({
    ...r,
    avg_cpu_insns: r.count ? r.total_cpu_insns / r.count : 0,
  })).sort((a, b) => b.total_cpu_insns - a.total_cpu_insns);
  return {
    privilege: priv,
    syscalls_summary,
    syscall_invocations: invocations,
    interrupts: [...interrupts.entries()].map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count),
    boot_phases: meta.analytics?.boot_phases || [],
  };
}

/* ====== Step Classification, Diffs & Chapters ====== */
function classifyStep(e, diff) {
  if (!e) return { domain: 'cpu', phase: '系统就绪', isMilestone: false };
  const sym = e.symbol || '';
  const cname = callName(e, meta);
  if (e.kind === 'kernel.panic' || sym === 'panic') return { domain: 'panic', phase: 'Kernel Panic', isMilestone: true };
  if (sym === 'do_wp_page' || sym === 'do_no_page' || sym === 'mem_init' || sym === 'shmem_init' || sym === 'mm_stage_demo' || cname === 'sys_shmem' || e.kind === 'boot.memory_ready') {
    return { domain: 'mem', phase: sym === 'mem_init' ? '内存初始化' : '内存与页表', isMilestone: true };
  }
  if (sym === 'disk_init' || sym === 'write_block' || sym === 'read_block' || sym === 'rw_disk' || sym === 'disk_interrupt' || ['sys_mount', 'sys_create', 'sys_open', 'sys_read', 'sys_write', 'sys_sync', 'sys_destroy', 'sys_close'].includes(cname) || e.kind?.startsWith('disk.')) {
    return { domain: 'storage', phase: '缓冲与文件系统', isMilestone: ['sys_mount', 'sys_create', 'sys_sync', 'rw_disk', 'write_block'].includes(cname || sym) };
  }
  if (sym === 'process_init' || sym === 'swtch' || sym === 'schedule' || sym === 'sleep_on' || sym === 'wake_up' || sym === 'fork_ret' || ['sys_fork', 'sys_exe', 'sys_exit', 'sys_pause', 'sys_timer'].includes(cname)) {
    return { domain: 'proc', phase: '进程与调度', isMilestone: ['process_init', 'sys_fork', 'sys_exe', 'sys_exit'].includes(cname || sym) };
  }
  if (diff) {
    if (diff.remapped.length || diff.allocated.length >= 2 || diff.references.length) return { domain: 'mem', phase: '内存与页表', isMilestone: diff.remapped.length > 0 };
    if (diff.newProcesses.length || diff.goneProcesses.length || diff.states.length) return { domain: 'proc', phase: '进程与调度', isMilestone: diff.newProcesses.length > 0 };
    if (diff.buffersChanged.length || diff.diskAllocated.length || diff.newFiles.length || diff.changedFiles.length) return { domain: 'storage', phase: '缓冲与文件系统', isMilestone: diff.newFiles.length > 0 || diff.diskAllocated.length > 0 };
  }
  if (e.kind?.startsWith('boot.') || ['_start', 'main', 'con_init', 'excp_init', 'int_on'].includes(sym)) {
    return { domain: 'cpu', phase: '开机启动', isMilestone: ['_start', 'con_init', 'excp_init', 'int_on'].includes(sym) };
  }
  return { domain: 'cpu', phase: e.mode === 'user' ? '用户态执行' : 'CPU 与系统调用', isMilestone: e.kind === 'syscall.return' && Number(e.cpu_insns || 0) > 20000 };
}

let lastMemSnap = null;
let lastDiskSnap = null;
let lastScrubKey = '';
let cachedStageRects = null;
const EMPTY_DIFF = Object.freeze({
  allocated: [], released: [], references: [],
  newProcesses: [], goneProcesses: [],
  newFiles: [], goneFiles: [], changedFiles: [],
  diskAllocated: [], diskReleased: [],
  mapped: [], unmapped: [], remapped: [],
  fdsAdded: [], fdsRemoved: [], states: [],
  buffersChanged: [],
});
const diffPairCache = new Map();

function getDiffForStepIndex(stepIdx) {
  const step = steps[stepIdx];
  if (!step) return null;
  const e = events[step.last];
  const sIdx = snapshotAt(snapshots, e);
  const cur = sIdx >= 0 ? snapshots[sIdx] : null;
  const prevStep = stepIdx > 0 ? steps[stepIdx - 1] : null;
  const prevSnapIdx = prevStep ? snapshotAt(snapshots, events[prevStep.last]) : -1;
  // In L2/L3, consecutive sub-calls often share the same snapshot: no diff work needed!
  if (prevSnapIdx === sIdx && prevStep) {
    return { cur, prev: cur, sIdx, diff: EMPTY_DIFF };
  }
  const actualPrevIdx = prevSnapIdx >= 0 && prevSnapIdx !== sIdx ? prevSnapIdx : (sIdx > 0 ? sIdx - 1 : -1);
  const prev = actualPrevIdx >= 0 ? snapshots[actualPrevIdx] : null;
  if (!prev || !cur || prev === cur) return { cur, prev, sIdx, diff: EMPTY_DIFF };
  const cacheKey = `${actualPrevIdx}:${sIdx}`;
  let diff = diffPairCache.get(cacheKey);
  if (!diff) {
    diff = resourceDiff(prev, cur);
    diffPairCache.set(cacheKey, diff);
  }
  return { cur, prev, sIdx, diff };
}

function buildStepTags(e, diff) {
  const tags = [];
  if (diff.newProcesses.length) tags.push({ txt: `+${diff.newProcesses.length} 进程`, cls: '' });
  if (diff.goneProcesses.length) tags.push({ txt: `-${diff.goneProcesses.length} 退出`, cls: 't-err' });
  if (diff.remapped.length) tags.push({ txt: `COW 页分裂`, cls: 't-cow' });
  if (diff.references.some(r => r.to > r.from)) tags.push({ txt: `共享 ref↑`, cls: 't-cow' });
  if (diff.allocated.length) tags.push({ txt: `+${diff.allocated.length} 物理页`, cls: 't-mem' });
  if (diff.released.length) tags.push({ txt: `-${diff.released.length} 页回收`, cls: 't-mem' });
  if (diff.buffersChanged.length) tags.push({ txt: `缓冲槽 #${diff.buffersChanged[0].slot}`, cls: 't-io' });
  if (diff.diskAllocated.length) tags.push({ txt: `+${diff.diskAllocated.length} 磁盘块`, cls: 't-io' });
  if (diff.newFiles.length) tags.push({ txt: `新建 ${diff.newFiles[0].name}`, cls: 't-io' });
  if (e.kind === 'syscall.return' && e.cpu_insns) tags.push({ txt: `${formatInsns(e.cpu_insns)} 指令`, cls: '' });
  if (e.kind === 'kernel.panic') tags.push({ txt: 'PANIC 冻结', cls: 't-err' });
  return tags.slice(0, 3);
}

function extractChapters() {
  const found = [];
  const addOnce = (id, label, color, stepIdx) => {
    if (stepIdx < 0 || found.some(c => c.id === id)) return;
    found.push({ id, label, color, stepIdx });
  };
  for (let i = 0; i < steps.length; i++) {
    const e = events[steps[i].last];
    if (!e) continue;
    const sym = e.symbol || '';
    const cname = callName(e, meta);
    if (i === 0) addOnce('boot', '开机', '#3b82f6', i);
    if (sym === 'mem_init' || e.kind === 'boot.memory_ready') addOnce('mem', '内存就绪', '#10b981', i);
    if (cname === 'sys_mount') addOnce('mount', '挂载 xtfs', '#f59e0b', i);
    if (e.mode === 'user' || sym === 'process_init') addOnce('user', '进入用户态', '#0ea5e9', i);
    if (meta.target_program && cname === 'sys_exe' && (e.call_text || '').includes(meta.target_program)) {
      addOnce('target', `启动 ${meta.target_program}`, '#7c5dfa', i);
    }
    if (cname === 'sys_fork') addOnce('fork', 'fork 建进程', '#0ea5e9', i);
    if (sym === 'do_no_page') addOnce('fault', '按需缺页', '#10b981', i);
    if (sym === 'do_wp_page') addOnce('cow', 'COW 分裂', '#7c5dfa', i);
    if (cname === 'sys_shmem') addOnce('shmem', '共享内存', '#6366f1', i);
    if (cname === 'sys_create') addOnce('create', '建文件', '#f59e0b', i);
    if (sym === 'write_block' || cname === 'sys_write') addOnce('write', '缓存写', '#ea8c2e', i);
    if (cname === 'sys_sync' || sym === 'rw_disk') addOnce('sync', 'AHCI 落盘', '#d97706', i);
    if (e.kind === 'kernel.panic') addOnce('panic', 'Kernel Panic', '#e14965', i);
  }
  chapters = found;
  renderChaptersAndMarkers();
}

function renderChaptersAndMarkers() {
  const strip = $('chapterStrip');
  strip.innerHTML = chapters.map(c => `<button class="chap-pill" data-step="${c.stepIdx}" data-id="${c.id}">${esc(c.label)}</button>`).join('');
  strip.querySelectorAll('.chap-pill').forEach(btn => {
    btn.addEventListener('click', () => {
      userBrowsingReel = false;
      $('btnRecenter').style.display = 'none';
      goToStep(Number(btn.dataset.step), true);
    });
  });

  const markers = $('scrubberMarkers');
  const maxIdx = Math.max(1, steps.length - 1);
  markers.innerHTML = chapters.map(c => {
    const pct = (c.stepIdx / maxIdx) * 100;
    return `<div class="scrubber-rivet" style="left:${pct.toFixed(2)}%;background:${c.color}" data-step="${c.stepIdx}" data-label="${esc(c.label)}"></div>`;
  }).join('');
  markers.querySelectorAll('.scrubber-rivet').forEach(rv => {
    rv.addEventListener('mouseenter', ev => showTip(ev.clientX, ev.clientY, `<strong>${esc(rv.dataset.label)}</strong> · 第 ${Number(rv.dataset.step) + 1} 步`));
    rv.addEventListener('mouseleave', hideTip);
    rv.addEventListener('click', ev => {
      ev.stopPropagation();
      userBrowsingReel = false;
      goToStep(Number(rv.dataset.step));
    });
  });
}

/* ====== Call-Stack Nesting Inference (Who Called Whom & Return to Mainline) ====== */
const BOOT_TOP_SYMS = new Set(['mem_init', 'con_init', 'disk_init', 'excp_init', 'process_init', 'int_on', 'mm_stage_demo']);
const IRQ_TRAP_SYMS = new Set(['timer_interrupt', 'keyboard_interrupt', 'disk_interrupt', 'tlb_handler', 'do_no_page', 'do_wp_page']);

function computeCallStacks() {
  stepStacks = new Array(steps.length);
  let bootRoot = null;          // 'main' once entered
  let bootSub = null;           // e.g. 'mem_init', 'con_init', 'process_init'
  let bootSub2 = null;          // e.g. 'shmem_init', 'put_page'
  const activeSyscallByPid = new Map(); // pid -> sys_xxx

  for (let i = 0; i < steps.length; i++) {
    const e = events[steps[i].last];
    const sym = e?.symbol || '';
    const cname = callName(e, meta);
    const pid = e?.pid;
    let frames = [];
    let callerLabel = '';
    let returnLabel = '';
    let isIrq = false;

    if (e?.kind === 'kernel.panic' || sym === 'panic') {
      const base = pid !== null && pid !== undefined && activeSyscallByPid.has(pid)
        ? [`PID ${pid}`, activeSyscallByPid.get(pid)]
        : (bootSub ? ['main', bootSub] : ['内核']);
      frames = [...base, 'panic()'];
      callerLabel = base.length ? `在 ${base[base.length - 1]} 中触发崩溃` : '';
    } else if (pid === null || pid === undefined || sym === 'int_on') {
      // Boot phase call tree inside _start -> main()
      if (sym === '_start') {
        bootRoot = null; bootSub = null; bootSub2 = null;
        frames = ['_start'];
      } else if (sym === 'main') {
        bootRoot = 'main'; bootSub = null; bootSub2 = null;
        frames = ['_start', 'main'];
        callerLabel = '由 _start 跳转进入主线';
      } else if (BOOT_TOP_SYMS.has(sym)) {
        if (bootSub && bootSub !== sym) returnLabel = `↩ 回到 main`;
        bootRoot = 'main'; bootSub = sym; bootSub2 = null;
        frames = ['main', sym];
        callerLabel = 'main() 主线调用';
      } else if (sym === 'shmem_init') {
        bootRoot = 'main';
        if (!bootSub) bootSub = 'mem_init';
        bootSub2 = 'shmem_init';
        frames = ['main', bootSub, 'shmem_init'];
        callerLabel = `${bootSub}() 内部调用`;
      } else if (sym === 'put_page') {
        bootSub2 = 'put_page';
        frames = bootSub ? ['main', bootSub, 'put_page'] : ['main', 'put_page'];
        callerLabel = `${bootSub || 'main'}() 内部调用`;
      } else if (sym === 'get_page' || sym === 'free_page') {
        if (bootSub2) {
          frames = ['main', bootSub || 'mem_init', bootSub2, sym];
          callerLabel = `${bootSub2}() 内部调用`;
        } else if (bootSub) {
          frames = ['main', bootSub, sym];
          callerLabel = `${bootSub}() 内部调用`;
        } else {
          frames = ['main', sym];
          callerLabel = 'main() 内部调用';
        }
      } else if (e?.kind === 'boot.memory_ready') {
        frames = ['main', 'mem_init'];
        returnLabel = '↩ mem_init 结束 · 返回 main';
        bootSub = null;
        bootSub2 = null;
      } else {
        frames = bootSub ? ['main', bootSub, sym || e?.kind || 'kernel'] : [sym || e?.kind || 'boot'];
      }
    } else {
      // Runtime user/kernel process call tree
      const prog = pidPrograms.get(pid) || (pid === 0 ? 'proc0' : 'user');
      const rootLabel = `PID ${pid} (${prog})`;
      const curSys = activeSyscallByPid.get(pid) || '';

      if (e.kind === 'syscall.handler' || e.kind === 'syscall.enter') {
        const sc = cname || sym || 'syscall';
        activeSyscallByPid.set(pid, sc);
        frames = [rootLabel, sc];
        callerLabel = `${rootLabel} 陷入内核`;
      } else if (e.kind === 'syscall.return') {
        const sc = cname || curSys || 'syscall';
        frames = [rootLabel, sc];
        returnLabel = `↩ 返回 PID ${pid} 用户态`;
        activeSyscallByPid.delete(pid);
      } else if (IRQ_TRAP_SYMS.has(sym) || e.kind?.startsWith('interrupt')) {
        isIrq = true;
        frames = curSys ? [rootLabel, curSys, sym || 'interrupt'] : [rootLabel, sym || 'interrupt'];
        callerLabel = curSys ? `⚡ 在 ${curSys} 中触发` : `⚡ 硬件中断 / 异常陷入`;
      } else if (sym === 'rw_disk') {
        frames = curSys ? [rootLabel, curSys, '缓冲层', 'rw_disk'] : [rootLabel, '缓冲层', 'rw_disk'];
        callerLabel = 'read/write_block 内部下发 AHCI';
      } else if (sym === 'read_block' || sym === 'write_block' || sym === 'get_page' || sym === 'put_page' || sym === 'free_page' || sym === 'sleep_on' || sym === 'wake_up' || sym === 'swtch') {
        frames = curSys ? [rootLabel, curSys, sym] : [rootLabel, sym];
        callerLabel = curSys ? `${curSys}() 内部调用` : '内核调度/内存操作';
      } else if (sym === 'fork_ret') {
        frames = [rootLabel, 'fork_ret'];
        returnLabel = `↩ 首次返回 PID ${pid} 用户态`;
      } else {
        frames = curSys ? [rootLabel, curSys, sym || e.kind] : [rootLabel, sym || e.kind];
      }
    }

    const depth = Math.max(0, Math.min(3, frames.length - 1));
    stepStacks[i] = { frames, depth, callerLabel, returnLabel, isIrq };
  }
}

const L1_MAINLINE_SYMS = new Set([
  '_start', 'main', 'mem_init', 'shmem_init', 'con_init', 'disk_init', 'excp_init', 'process_init', 'int_on', 'mm_stage_demo',
  'do_no_page', 'do_wp_page', 'panic',
]);
const L2_NOISY_MICRO_SYMS = new Set([
  'find_buffer', 'get_buffer', 'rw_disk_block', 'read_inode_block', 'find_inode',
  'tlb_handler', 'do_signal', 'do_exception', 'schedule',
]);

function filterStepsByDepth(rawSteps, depth) {
  const out = [];
  for (const st of rawSteps) {
    const e = events[st.last];
    if (!e) continue;
    const sym = e.symbol || '';
    const cname = callName(e, meta);
    // Always skip idle PID 0 sys_pause spin-wait across L1, L2, and L3 so playback stays crisp and meaningful!
    const isIdlePause = e.pid === 0 && (sym === 'sys_pause' || cname === 'sys_pause');
    if (isIdlePause) continue;

    if (depth === 1) {
      // L1 主干: Boot phases, major syscalls (return), page faults/COW, panic
      const keep = e.kind === 'kernel.panic'
        || e.kind === 'boot.memory_ready'
        || L1_MAINLINE_SYMS.has(sym)
        || (e.kind === 'syscall.return' && cname !== 'sys_pause');
      if (!keep) continue;
    } else if (depth === 2) {
      // L2 子调用: L1 + key kernel sub-calls (read_block, write_block, rw_disk, swtch, disk_interrupt, get_page, put_page, fork_ret...)
      if (L2_NOISY_MICRO_SYMS.has(sym)) continue;
      if (e.kind === 'resource.boundary') continue;
    }
    // L3 明细: keeps ALL meaningful low-level kernel/hardware calls (find_buffer, get_buffer, rw_disk_block, tlb_handler, etc.)
    out.push(st);
  }
  return out.length ? out : rawSteps;
}

/* ====== Virtualized Sliding-Window Flowing Step Reel (O(1) DOM regardless of step count!) ====== */
const REEL_WIN_BEFORE = 20;
const REEL_WIN_AFTER = 28;
const REEL_EST_CARD_H = 88;
let reelWinStart = -1;
let reelWinEnd = -1;

function rebuildSteps(keepEventIndex = -1) {
  const pid = $('pidSelect').value;
  // Always use structured buildSteps (no 60k raw cpu.instruction / exception.enter DOM blowup);
  // L1 / L2 / L3 progressively reveal finer meaningful kernel/hardware operations!
  const baseSteps = buildSteps(events, pid, false);
  steps = filterStepsByDepth(baseSteps, playDepth);
  if (!steps.length && events.length) {
    steps = [{ index: 0, last: events.length - 1, count: events.length, key: 'fallback' }];
  }
  stepCache = new Array(steps.length);
  reelWinStart = -1;
  reelWinEnd = -1;
  computeCallStacks();
  if (keepEventIndex >= 0) {
    let best = 0;
    for (let i = 0; i < steps.length; i++) {
      if (steps[i].index <= keepEventIndex) best = i;
      else break;
    }
    position = best;
  } else {
    position = Math.min(position, Math.max(0, steps.length - 1));
  }
  extractChapters();
  renderReelWindow(position, true);
  goToStep(position, true);
}

function getStepInfo(i) {
  if (stepCache[i]) return stepCache[i];
  const st = steps[i];
  const e = events[st.last];
  const desc = describeEvent(e, meta);
  const pack = getDiffForStepIndex(i);
  const cls = classifyStep(e, pack?.diff);
  const tags = pack ? buildStepTags(e, pack.diff) : [];
  const info = { step: st, event: e, desc, cls, tags };
  stepCache[i] = info;
  return info;
}

function buildStepCardEl(i) {
  const st = steps[i];
  const e = events[st.last];
  const info = getStepInfo(i);
  const desc = info.desc;
  const stk = stepStacks[i] || { depth: 0, callerLabel: '', returnLabel: '', frames: [] };
  const card = document.createElement('div');
  card.className = `step-card k-${info.cls.domain} depth-${stk.depth}`;
  card.dataset.idx = String(i);
  const pidLabel = e.pid !== null && e.pid !== undefined ? `PID ${e.pid}${pidPrograms.get(e.pid) ? ' · ' + pidPrograms.get(e.pid) : ''}` : (e.mode === 'firmware' ? '固件' : '内核启动');
  const batchTxt = st.count > 1 ? ` ×${st.count}` : '';
  const tagsHtml = info.tags.map(t => `<span class="sc-tag ${t.cls}">${esc(t.txt)}</span>`).join('');
  const bodyClean = (desc.body || '').replace(/。，/g, '，');
  const callerHtml = stk.callerLabel || stk.returnLabel
    ? `<div class="sc-caller">${stk.callerLabel ? `<span>↳ ${esc(stk.callerLabel)}</span>` : ''}${stk.returnLabel ? `<span class="sc-return-pill">${esc(stk.returnLabel)}</span>` : ''}</div>`
    : '';
  const depthBadge = `<span class="sc-depth-badge d${stk.depth}">L${stk.depth}</span>`;
  card.innerHTML = `
    <div class="sc-top">
      <span class="sc-seq mono">${depthBadge}#${i + 1}${batchTxt}</span>
      <span class="sc-pid">${esc(pidLabel)}</span>
    </div>
    ${callerHtml}
    <div class="sc-title">${esc(desc.title)}</div>
    ${bodyClean ? `<div class="sc-sub">${esc(bodyClean)}</div>` : ''}
    ${tagsHtml ? `<div class="sc-tags">${tagsHtml}</div>` : ''}
  `;
  card.addEventListener('click', () => {
    if (i === position) {
      openInspector('source');
    } else {
      userBrowsingReel = false;
      $('btnRecenter').style.display = 'none';
      goToStep(i);
    }
  });
  return card;
}

function renderReelWindow(centerIdx, force = false) {
  const total = steps.length;
  if (!total) {
    $('reelTrack').innerHTML = '';
    reelWinStart = -1;
    reelWinEnd = -1;
    return;
  }
  const start = Math.max(0, centerIdx - REEL_WIN_BEFORE);
  const end = Math.min(total - 1, centerIdx + REEL_WIN_AFTER);
  // Skip re-rendering DOM if centerIdx is comfortably inside the current mounted window!
  if (!force && reelWinStart >= 0 && centerIdx >= reelWinStart + 6 && centerIdx <= reelWinEnd - 8) {
    return;
  }
  // If entire trace is small (e.g. L1 <= 80 steps), mount all once with zero spacers
  const s = total <= 80 ? 0 : start;
  const eIdx = total <= 80 ? total - 1 : end;
  if (!force && s === reelWinStart && eIdx === reelWinEnd) return;

  reelWinStart = s;
  reelWinEnd = eIdx;
  const track = $('reelTrack');
  const frag = document.createDocumentFragment();

  if (s > 0) {
    const topSp = document.createElement('div');
    topSp.className = 'reel-spacer';
    topSp.style.height = (s * REEL_EST_CARD_H) + 'px';
    frag.appendChild(topSp);
  }
  for (let i = s; i <= eIdx; i++) {
    frag.appendChild(buildStepCardEl(i));
  }
  if (eIdx < total - 1) {
    const botSp = document.createElement('div');
    botSp.className = 'reel-spacer';
    botSp.style.height = ((total - 1 - eIdx) * REEL_EST_CARD_H) + 'px';
    frag.appendChild(botSp);
  }
  track.innerHTML = '';
  track.appendChild(frag);
}

function updateReelVisualState(instant = false) {
  if (!userBrowsingReel) renderReelWindow(position, false);
  const track = $('reelTrack');
  const vp = $('reelViewport');
  let activeCard = null;
  const children = track.children;
  for (let k = 0; k < children.length; k++) {
    const c = children[k];
    if (!c.dataset.idx) continue;
    const i = Number(c.dataset.idx);
    const d = i - position;
    c.classList.remove('is-active', 'is-past', 'is-past-far', 'is-next', 'is-future');
    if (d === 0) { c.classList.add('is-active'); activeCard = c; }
    else if (d === -1 || d === -2) c.classList.add('is-past');
    else if (d <= -3) c.classList.add('is-past-far');
    else if (d === 1 || d === 2) c.classList.add('is-next');
    else c.classList.add('is-future');
  }
  if (activeCard && !userBrowsingReel) {
    const target = Math.max(0, activeCard.offsetTop - vp.clientHeight * 0.28);
    reelTargetScroll = target;
    const dist = Math.abs(target - vp.scrollTop);
    if (instant || dist > 900) {
      vp.scrollTop = instant ? target : target + (vp.scrollTop > target ? 180 : -180);
    }
  }
  let activeChapId = null;
  for (const c of chapters) if (c.stepIdx <= position) activeChapId = c.id;
  $('chapterStrip').querySelectorAll('.chap-pill').forEach(p => {
    p.classList.toggle('active', p.dataset.id === activeChapId);
  });
}

/* ====== Persistent 16-Slot Buffer Cache Grid ====== */
function initBufferGrid() {
  const grid = $('bufGrid');
  grid.innerHTML = '';
  for (let i = 0; i < 16; i++) {
    const tile = document.createElement('div');
    tile.className = 'buf-tile';
    tile.id = `bufTile_${i}`;
    tile.innerHTML = `<span class="bt-idx mono">#${i}</span><span class="bt-blk mono">—</span>`;
    grid.appendChild(tile);
  }
}

/* ====== Persistent Gliding Process Capsules ====== */
const procCapsules = new Map();

function updateProcessLanes(snap, e, diff) {
  const stage = $('procStage');
  const layer = $('procLayer');
  const procs = snap?.processes || [];
  const mod = $('nodeProc');
  mod.classList.toggle('is-dormant', procs.length === 0);

  if (!procs.length) {
    $('procSub').textContent = '等待 process_init() 建立 PID 0';
    for (const el of procCapsules.values()) el.style.opacity = '0';
    return;
  }

  const runningPid = snap.current_pid ?? e.pid;
  const activeCount = procs.filter(p => p.state !== 3).length;
  $('procSub').textContent = `活跃 ${activeCount}/${procs.length} · 运行 PID ${runningPid ?? '—'}`;

  const stageRect = stage.getBoundingClientRect();
  if (stageRect.width < 40) return;

  const laneEls = {
    cpu: stage.querySelector('.lane-cpu'),
    ready: stage.querySelector('.lane-ready'),
    wait: stage.querySelector('.lane-wait'),
    exit: stage.querySelector('.lane-exit'),
  };
  const laneBuckets = { cpu: [], ready: [], wait: [], exit: [] };
  const newPids = new Set((diff?.newProcesses || []).map(p => p.pid));

  for (const p of procs) {
    if (p.state === 3) laneBuckets.exit.push(p);
    else if (p.pid === runningPid && p.state === 0) laneBuckets.cpu.push(p);
    else if (p.state === 0) laneBuckets.ready.push(p);
    else laneBuckets.wait.push(p);
  }
  if (!laneBuckets.cpu.length && runningPid !== null && runningPid !== undefined) {
    const idx = laneBuckets.wait.findIndex(p => p.pid === runningPid);
    if (idx >= 0) laneBuckets.cpu.push(laneBuckets.wait.splice(idx, 1)[0]);
  }

  const alivePids = new Set();
  for (const [laneKey, list] of Object.entries(laneBuckets)) {
    const lr = laneEls[laneKey].getBoundingClientRect();
    const ox = lr.left - stageRect.left + 6;
    const oy = lr.top - stageRect.top + 19;
    const availW = Math.max(76, lr.width - 12);
    const cols = availW >= 186 ? 2 : 1;
    const cardW = Math.min(156, Math.max(72, Math.floor((availW - (cols - 1) * 4) / cols)));

    list.forEach((p, idx) => {
      alivePids.add(p.pid);
      let el = procCapsules.get(p.pid);
      const isNew = !el;
      if (!el) {
        el = document.createElement('div');
        el.className = 'proc-capsule';
        const parentEl = p.father_pid !== null && p.father_pid !== undefined ? procCapsules.get(p.father_pid) : null;
        if (parentEl && parentEl.dataset.tx) {
          el.style.transform = `translate3d(${parentEl.dataset.tx}px, ${parentEl.dataset.ty}px, 0) scale(0.84)`;
          el.style.opacity = '0.15';
        }
        layer.appendChild(el);
        procCapsules.set(p.pid, el);
      }
      const prog = p.program || pidPrograms.get(p.pid) || (p.pid === 0 ? 'proc0' : 'user');
      const qPct = Math.min(100, Math.max(8, (Number(p.counter ?? 1) / 15) * 100));
      el.style.width = cardW + 'px';
      el.classList.toggle('is-running', laneKey === 'cpu');
      el.classList.toggle('is-wait', laneKey === 'wait');
      el.classList.toggle('is-exit', laneKey === 'exit');
      const isBorn = newPids.has(p.pid);
      const isSwitched = (diff?.states || []).some(st => st.pid === p.pid);
      if (isBorn) {
        el.classList.remove('is-born');
        void el.offsetWidth;
        el.classList.add('is-born');
      }
      const badgeHtml = isBorn ? '<span class="pc-badge">NEW</span>' : (isSwitched ? '<span class="pc-badge">切</span>' : '');
      el.innerHTML = `
        <div class="pc-row">
          <span class="pc-pid mono">P${p.pid}${badgeHtml}</span>
          <span class="pc-ppid mono">${p.father_pid !== null && p.father_pid !== undefined ? '←P' + p.father_pid : 'ROOT'}</span>
        </div>
        <div class="pc-prog">${esc(prog)}</div>
        <div class="pc-qbar"><div class="pc-qfill" style="width:${qPct.toFixed(0)}%"></div></div>
      `;

      const col = idx % cols;
      const row = Math.floor(idx / cols);
      const tx = Math.round(ox + col * (cardW + 4));
      const ty = Math.round(oy + row * 38);
      el.dataset.tx = String(tx);
      el.dataset.ty = String(ty);
      if (isNew) {
        requestAnimationFrame(() => {
          el.style.opacity = laneKey === 'exit' ? '0.68' : '1';
          el.style.transform = `translate3d(${tx}px, ${ty}px, 0) scale(1)`;
        });
      } else {
        el.style.opacity = laneKey === 'exit' ? '0.68' : '1';
        el.style.transform = `translate3d(${tx}px, ${ty}px, 0) scale(1)`;
      }
    });
  }
  for (const [pid, el] of procCapsules.entries()) {
    if (!alivePids.has(pid)) {
      el.style.opacity = '0';
      el.style.transform = `translate3d(${el.dataset.tx || 0}px, ${Number(el.dataset.ty || 0) + 10}px, 0) scale(0.85)`;
    }
  }
}

/* ====== Memory Landscape & MMU Gateway Update ====== */
function updateMemoryStage(snap, e, diff) {
  const ramNode = $('nodeRam');
  const mmuNode = $('nodeMmu');
  const bytes = bytesFromBase64(snap?.page_refs_b64);
  const ready = snap && snap.memory_ready !== false && bytes;
  ramNode.classList.toggle('is-dormant', !ready);
  mmuNode.classList.toggle('is-dormant', !ready && e?.symbol !== 'mem_init');

  const mmuPill = $('mmuStatePill');
  const sym = e?.symbol || '';
  const cname = callName(e, meta);

  if (!ready) {
    $('memSub').textContent = '等待 mem_init() 初始化';
    $('memUsedVal').textContent = '0';
    $('memSharedVal').textContent = '0';
    $('mmuSub').textContent = sym === 'mem_init' ? 'CSR_DMW0 内核直接映射扫描中' : '等待物理页表就绪';
    mmuPill.textContent = 'DMW0 直映';
    mmuPill.className = 'mmu-state-pill';
    anim.memTargetUsed.fill(0);
    anim.memTargetShared.fill(0);
    $('memVaStrip').innerHTML = '<div class="va-placeholder">内核引导阶段使用 CSR_DMW0 直接映射窗口</div>';
    return;
  }

  const st = snapSummary(snap).pages;
  $('memUsedVal').textContent = st.used.toLocaleString();
  $('memSharedVal').textContent = st.shared.toLocaleString();
  const usedMb = ((st.used * 4) / 1024).toFixed(2);
  $('memSub').textContent = `${st.used.toLocaleString()} 页 (${usedMb}M)${st.shared ? ' · 共享 ' + st.shared : ''}`;
  const stepChip = $('memStepChip');
  if (diff.remapped.length) {
    stepChip.textContent = `COW 分裂 +${diff.allocated.length}`;
    stepChip.className = 'mem-stat-chip mem-step-chip is-cow';
    stepChip.style.display = 'inline-flex';
  } else if (diff.allocated.length || diff.released.length) {
    const net = diff.allocated.length - diff.released.length;
    stepChip.textContent = `本步 ${net >= 0 ? '+' : ''}${net} 页`;
    stepChip.className = 'mem-stat-chip mem-step-chip';
    stepChip.style.display = 'inline-flex';
  } else if (diff.references.length) {
    stepChip.textContent = `引用变动 ${diff.references.length}`;
    stepChip.className = 'mem-stat-chip mem-step-chip is-cow';
    stepChip.style.display = 'inline-flex';
  } else {
    stepChip.style.display = 'none';
  }

  // Only re-decode & bucket the 32,768-byte physical page bitmap when the snapshot actually changed!
  if (snap !== lastMemSnap) {
    lastMemSnap = snap;
    const pagesPerBucket = bytes.length / MEM_BUCKETS;
    for (let b = 0; b < MEM_BUCKETS; b++) {
      const start = Math.floor(b * pagesPerBucket);
      const end = Math.min(bytes.length, Math.floor((b + 1) * pagesPerBucket));
      let u = 0, sh = 0;
      for (let p = start; p < end; p++) {
        if (bytes[p] > 0) u++;
        if (bytes[p] > 1) sh++;
      }
      const span = Math.max(1, end - start);
      anim.memTargetUsed[b] = u > 0 ? Math.max(0.24, u / span) : 0;
      anim.memTargetShared[b] = sh > 0 ? Math.max(0.45, sh / span) : 0;
    }
    anim.lastMemBytes = bytes;
  }

  const pagesPerBucket = bytes.length / MEM_BUCKETS;
  const pulsePage = (pIdx, kind) => {
    const b = Math.min(MEM_BUCKETS - 1, Math.floor(pIdx / pagesPerBucket));
    anim.memGlow[b] = 1.0;
    anim.memGlowKind[b] = kind;
  };
  for (const p of diff.allocated) pulsePage(p, 1);
  for (const r of diff.references) pulsePage(r.page, 2);
  for (const p of diff.released) pulsePage(p, 3);

  // MMU Gateway state pill & VA -> PTE -> PA mappings
  const targetPid = e.pid ?? snap.current_pid;
  const proc = (snap.processes || []).find(p => p.pid === targetPid) || (snap.processes || []).find(p => p.mappings?.length);
  const strip = $('memVaStrip');
  if (sym === 'do_no_page') {
    mmuPill.textContent = '缺页异常 → 建映射';
    mmuPill.className = 'mmu-state-pill is-miss';
    $('mmuSub').textContent = '按需缺页：分配物理页后回填二级页表 PTE';
  } else if (sym === 'do_wp_page' || diff.remapped.length) {
    mmuPill.textContent = 'COW 写保护分裂';
    mmuPill.className = 'mmu-state-pill is-cow';
    $('mmuSub').textContent = '写保护异常：复制 4KiB 副本并重映射 RW';
  } else if (cname === 'sys_shmem' || diff.references.some(r => r.to > r.from)) {
    mmuPill.textContent = '共享页映射 ref↑';
    mmuPill.className = 'mmu-state-pill is-cow';
    $('mmuSub').textContent = '多进程虚拟地址指向同一物理页帧';
  } else if (!proc || !proc.mappings?.length) {
    mmuPill.textContent = 'DMW0 直接映射';
    mmuPill.className = 'mmu-state-pill';
    $('mmuSub').textContent = '内核态直通映射 · 无需二级页表翻译';
  } else {
    mmuPill.textContent = `PID ${proc.pid} · ${proc.mappings.length} 页映射`;
    mmuPill.className = 'mmu-state-pill is-hit';
    $('mmuSub').textContent = '二级页表在线翻译 VA → PTE → PA';
  }

  if (!proc || !proc.mappings?.length) {
    strip.innerHTML = '<div class="va-placeholder">当前处于内核空间（CSR_DMW0 直接映射窗口），进入用户态后实时显示 VA → PTE → PA 映射</div>';
    return;
  }
  const remappedVas = new Set(diff.remapped.filter(m => m.pid === proc.pid).map(m => m.va));
  const mappedVas = new Set(diff.mapped.filter(m => m.pid === proc.pid).map(m => m.va));
  const list = [...proc.mappings].sort((a, b) => {
    const ac = remappedVas.has(a.va) || mappedVas.has(a.va) ? 1 : 0;
    const bc = remappedVas.has(b.va) || mappedVas.has(b.va) ? 1 : 0;
    return bc - ac;
  }).slice(0, 4);

  strip.innerHTML = list.map(m => {
    const f = decodePteFlags(m.flags || 0);
    const changed = remappedVas.has(m.va) || mappedVas.has(m.va);
    const pteTxt = f.isCow ? 'COW' : (f.writable ? 'RW' : 'RO');
    return `
      <div class="va-pill-card ${f.isCow ? 'is-cow' : ''} ${changed ? 'is-changed' : ''}">
        <span class="mono">P${proc.pid} ${esc(m.va)}</span>
        <span class="va-arrow">→</span>
        <span class="pte-tag ${f.isCow ? 'cow' : 'rw'}">${pteTxt}</span>
        <span class="va-arrow">→</span>
        <span class="mono">${esc(m.pa)}</span>
      </div>
    `;
  }).join('');
}

/* ====== Storage, 16-Slot Buffer Cache, Disk & VGA ====== */
let pendingVgaEvent = null;

function updateStorageStage(snap, e, diff, deferVga = false) {
  const bufNode = $('nodeBuf');
  const diskNode = $('nodeDisk');
  const vgaNode = $('nodeVga');
  const bufSt = snapSummary(snap).buffers;
  const diskSt = snapSummary(snap).disk;
  bufNode.classList.toggle('is-dormant', !bufSt);
  diskNode.classList.toggle('is-dormant', !bufSt && !diskSt);
  vgaNode.classList.toggle('is-dormant', Number(e?.insn || 0) < conInitInsn && !isLive);

  $('bufCountVal').textContent = bufSt ? `${bufSt.occupied} / ${bufSt.total}` : '未初始化';
  $('bufSub').textContent = bufSt
    ? (bufSt.locked ? 'AHCI 通道锁忙 · DMA 传输中' : `已缓存 ${bufSt.occupied} 个 512B 磁盘块`)
    : '等待 disk_init() 分配 16 槽';
  $('diskCountVal').textContent = diskSt ? `${diskSt.used}/${diskSt.total} 块 · ${diskSt.files} 文件` : '未挂载';
  $('storageSub').textContent = diskSt
    ? `xtfs · ${diskSt.used}/${diskSt.total} 块 · ${diskSt.files} 文件`
    : (bufSt ? 'AHCI 在线 · 等待 sys_mount' : '等待 AHCI 初始化');

  const changedSlots = new Set((diff?.buffersChanged || []).map(b => b.slot));
  const cname = callName(e, meta);
  const isCacheHit = (e?.symbol === 'read_block' || e?.symbol === 'find_buffer') && changedSlots.size === 0 && bufSt && bufSt.occupied > 0;
  const list = snap?.buffers || [];
  for (let i = 0; i < 16; i++) {
    const tile = $(`bufTile_${i}`);
    if (!tile) continue;
    const b = list[i];
    const valid = bufSt && b && b.blocknr >= 0;
    tile.classList.toggle('occupied', Boolean(valid));
    tile.querySelector('.bt-blk').textContent = valid ? `B${b.blocknr}` : '—';
    if (changedSlots.has(i)) {
      tile.classList.remove('hit-ok');
      tile.classList.add('hot');
      clearTimeout(anim.lastHotTimers.get(i));
      anim.lastHotTimers.set(i, setTimeout(() => tile.classList.remove('hot'), 1200));
    } else if (isCacheHit && valid && i === 0) {
      tile.classList.add('hit-ok');
      clearTimeout(anim.lastHotTimers.get(i));
      anim.lastHotTimers.set(i, setTimeout(() => tile.classList.remove('hit-ok'), 1000));
    }
  }

  if (e.symbol === 'rw_disk' || cname === 'sys_sync' || diff.diskAllocated.length || e.kind?.startsWith('disk.')) {
    const beam = $('flushBeam');
    beam.classList.remove('active');
    void beam.offsetWidth;
    beam.classList.add('active');
  }

  if (snap !== lastDiskSnap || diff.diskAllocated.length) {
    lastDiskSnap = snap;
    const diskBytes = bytesFromBase64(snap?.block_map_b64);
    anim.lastDiskBytes = diskSt ? diskBytes : null;
    drawDiskStrip(diskSt ? diskBytes : null, diff.diskAllocated);
  }

  const files = snap?.filesystem_ready !== false ? (snap?.files || []) : [];
  const newFileNames = new Set((diff?.newFiles || []).map(f => f.name));
  const sortedFiles = [...files].sort((a, b) => (newFileNames.has(b.name) ? 1 : 0) - (newFileNames.has(a.name) ? 1 : 0));
  const fmtSz = b => b >= 1024 ? (b / 1024).toFixed(1) + 'K' : `${b}B`;
  $('filePills').innerHTML = sortedFiles.length
    ? sortedFiles.slice(0, 12).map(f => `<span class="file-pill ${newFileNames.has(f.name) ? 'is-new' : ''}"><span>${esc(f.name)}</span><span class="fp-sz mono">${fmtSz(Number(f.size || 0))}</span></span>`).join('')
    : '<span class="va-placeholder">挂载 xtfs 后显示磁盘文件</span>';

  if (deferVga && cname === 'sys_output' && !isLive) {
    // Show state right BEFORE this step's character; drop new character right when packet arrives at VGA!
    pendingVgaEvent = e;
    const prevInsn = Number(e?.insn || 0) - 1;
    updateVgaSyncScreen({ insn: prevInsn });
  } else {
    pendingVgaEvent = null;
    updateVgaSyncScreen(e);
  }
}

function updateVgaSyncScreen(e, highlightLatest = false) {
  const term = $('vgaLiveTerm');
  const img = $('vgaMiniImg');
  if (isLive) {
    term.style.display = 'none';
    img.style.display = 'block';
    $('screenStatus').textContent = '实时显存';
    return;
  }
  term.style.display = 'flex';
  img.style.display = 'none';
  const curInsn = Number(e?.insn || 0);
  if (curInsn < conInitInsn) {
    $('screenStatus').textContent = '未初始化';
    term.classList.add('dormant');
    term.innerHTML = '<div class="vga-dormant-msg">显存未初始化<br>等待 con_init()</div>';
    return;
  }
  term.classList.remove('dormant');
  let out = '';
  let latest = '';
  for (const item of consoleOutputs) {
    if (item.insn <= curInsn) {
      if (highlightLatest && item.insn === curInsn) latest += item.text;
      else out += item.text;
    } else break;
  }
  out = out.replace(/\r/g, '\n');
  latest = latest.replace(/\r/g, '\n');
  const totalLen = out.length + latest.length;
  $('screenStatus').textContent = totalLen ? `已输出 ${totalLen} 字` : '显存就绪';
  const latestHtml = latest ? `<span class="vga-char-pop">${esc(latest)}</span>` : '';
  term.innerHTML = `<span>${esc(out)}${latestHtml}<span class="vga-cursor"></span></span>`;
  term.scrollTop = term.scrollHeight;
}

function drawDiskStrip(bytes, allocBlocks = []) {
  const canvas = $('diskStripCanvas');
  const { ctx, w, h } = setupCanvas(canvas, 16);
  ctx.clearRect(0, 0, w, h);
  if (!bytes) {
    ctx.fillStyle = '#edf2fa';
    roundRect(ctx, 0, 3, w, h - 6, 4);
    ctx.fill();
    return;
  }
  const totalBits = Math.min(bytes.length * 8, 256);
  const cellW = w / totalBits;
  const allocSet = new Set(allocBlocks);
  const grad = ctx.createLinearGradient(0, 0, w, 0);
  grad.addColorStop(0, '#fcd34d');
  grad.addColorStop(0.5, '#fdba74');
  grad.addColorStop(1, '#fb923c');
  ctx.fillStyle = '#edf2fa';
  roundRect(ctx, 0, 2, w, h - 4, 4);
  ctx.fill();
  for (let i = 0; i < totalBits; i++) {
    const used = (bytes[i >> 3] >> (i % 8)) & 1;
    if (!used) continue;
    ctx.fillStyle = allocSet.has(i) ? '#34d399' : grad;
    ctx.fillRect(i * cellW, 2, Math.max(1.2, cellW - 0.55), h - 4);
  }
}

/* ====== Hardware Boot Readiness Rail ====== */
function updateBootRail(e, snap) {
  const insn = Number(e?.insn || 0);
  const bootPhases = meta.analytics?.boot_phases || [];
  const phaseReached = sym => {
    const p = bootPhases.find(b => b.symbol === sym);
    if (p) return insn >= Number(p.insn || 0);
    return false;
  };
  const state = {
    fw: true,
    mem: Boolean(snap?.memory_ready) || phaseReached('mem_init'),
    con: phaseReached('con_init') || Boolean(snap?.memory_ready),
    disk: Boolean(snapSummary(snap).buffers) || phaseReached('disk_init'),
    excp: phaseReached('excp_init') || phaseReached('int_on') || (snap?.processes?.length > 0),
    proc: (snap?.processes?.length > 0) || e?.mode === 'user',
  };
  const symMap = { _start: 'fw', mem_init: 'mem', con_init: 'con', disk_init: 'disk', excp_init: 'excp', int_on: 'excp', process_init: 'proc' };
  const activeHw = symMap[e?.symbol || ''] || '';
  $('bootRail').querySelectorAll('.boot-node').forEach(node => {
    const k = node.dataset.hw;
    node.classList.toggle('online', Boolean(state[k]));
    node.classList.toggle('activating', k === activeHw);
  });
}

function updateCallstackBar(idx) {
  const bar = $('callstackBar');
  const stk = stepStacks[idx];
  if (!stk || !stk.frames.length) {
    bar.innerHTML = '<span class="cs-lbl">调用栈</span><span class="cs-frame is-top">主线</span>';
    return;
  }
  const parts = ['<span class="cs-lbl">调用栈</span>'];
  stk.frames.forEach((f, i) => {
    if (i > 0) parts.push('<span class="cs-sep">›</span>');
    const isTop = i === stk.frames.length - 1;
    const cls = isTop ? (stk.isIrq ? 'is-irq' : 'is-top') : '';
    parts.push(`<span class="cs-frame mono ${cls}">${esc(f)}</span>`);
  });
  if (stk.returnLabel) {
    parts.push(`<span class="cs-frame is-ret">${esc(stk.returnLabel)}</span>`);
  }
  bar.innerHTML = parts.join('');
}

/* ====== CPU Target State & Source Ticker ====== */
function updateCpuAndTicker(e, snap, diff, cls) {
  const curInsn = Number(e?.insn || 0);
  const prevStepEv = position > 0 ? events[steps[position - 1].last] : null;
  const nextStepEv = position < steps.length - 1 ? events[steps[position + 1].last] : null;
  const bootPhase = (meta.analytics?.boot_phases || []).find(b => b.symbol === e?.symbol && Math.abs(Number(b.insn || 0) - curInsn) < 10);
  const stepSpan = Number(e?.cpu_insns || 0)
    || Number(bootPhase?.delta_insns || 0)
    || (prevStepEv ? Math.max(1, curInsn - Number(prevStepEv.insn || 0)) : curInsn);
  const spanFrom = e?.enter_insn ? Number(e.enter_insn) : (prevStepEv ? Number(prevStepEv.insn || 0) : 0);
  const spanTo = bootPhase?.delta_insns ? curInsn + Number(bootPhase.delta_insns) : (nextStepEv && !prevStepEv ? curInsn : curInsn);

  anim.targetInsn = curInsn;
  anim.targetStepDelta = stepSpan;
  const maxInsn = Math.max(1, Number(events[events.length - 1]?.insn || 1));
  anim.targetPlayFrac = Math.min(1, curInsn / maxInsn);

  const plvEl = $('cpuPlvTag');
  const isPanic = e?.kind === 'kernel.panic';
  const isIrq = e?.kind?.startsWith('interrupt') || e?.symbol?.endsWith('_interrupt');
  anim.stepMode = isPanic ? 'panic' : isIrq ? 'irq' : (e?.mode || 'kernel');
  plvEl.className = 'cpu-plv-tag' + (isPanic ? ' is-panic' : isIrq ? ' is-irq' : e?.mode === 'user' ? ' is-user' : '');
  plvEl.textContent = isPanic ? 'PANIC' : isIrq ? 'IRQ 中断' : e?.mode === 'user' ? 'PLV3 用户态' : e?.mode === 'firmware' ? '固件引导' : 'PLV0 内核态';

  const cname = callName(e, meta);
  $('cpuCallKind').textContent = e?.kind?.startsWith('syscall') ? '调用' : isIrq ? '中断' : e?.mode === 'user' ? '用户' : '内核';
  $('cpuCallName').textContent = cname || e?.symbol || e?.asm || e?.kind || '—';
  const shortPc = e?.pc ? ('0x' + String(e.pc).replace(/^0x/i, '').slice(-6)) : '';
  $('cpuCallCost').textContent = e?.result !== undefined ? `返回 ${BigInt.asIntN(64, BigInt(e.result)).toString()}` : shortPc;
  const pidProg = e?.pid !== null && e?.pid !== undefined && pidPrograms.get(e.pid) ? ' · ' + pidPrograms.get(e.pid) : '';
  $('cpuSub').textContent = e?.pid !== null && e?.pid !== undefined ? `PID ${e.pid}${pidProg}` : '内核引导';

  // Single-step instruction span bar (log scale so 37 insns vs 196K insns are both visually legible!)
  const logPct = Math.min(100, Math.max(6, (Math.log10(Math.max(1, stepSpan)) / 5.5) * 100));
  $('barStepCost').style.width = logPct.toFixed(1) + '%';
  $('cpuSpanRange').textContent = `${formatInsns(spanFrom)}→${formatInsns(spanTo)}`;
  $('cpuCumInsn').textContent = `#${formatInsns(curInsn)} / ${formatInsns(maxInsn)}`;
  $('cpuWhatHint').textContent = e?.symbol === 'mem_init'
    ? '遍历 32,768 页 mem_map（~6 指令/页）'
    : e?.symbol === 'shmem_init'
      ? '预分配并清零 16 个 4KiB 共享页'
      : e?.symbol === 'excp_init'
        ? '纯寄存器配置，仅几十条指令'
        : '本步局部执行片段（非全轨迹占比）';

  // Bottom Live Source & Diff Ticker
  const srcFile = e?.src_file || (e?.src ? e.src.split(':')[0] : '');
  const srcLine = Number(e?.src_line || (e?.src ? e.src.split(':')[1] : 0));
  const lines = srcFile && meta.sources?.[srcFile] ? meta.sources[srcFile].split('\n') : null;
  const codeTxt = lines && srcLine > 0 && lines[srcLine - 1] !== undefined
    ? lines[srcLine - 1].trim()
    : (describeEvent(e, meta).body || e?.asm || '点击展开 DWARF 源码与详细快照 Diff');
  $('tickerBadge').textContent = isPanic ? '崩溃源码' : 'DWARF 源码';
  $('tickerFile').textContent = srcFile ? `${srcFile}:${srcLine}` : (e?.symbol || '内核轨迹');
  $('tickerCode').textContent = codeTxt;

  const tags = buildStepTags(e, diff);
  $('tickerDiffs').innerHTML = tags.map(t => `<span class="sc-tag ${t.cls}">${esc(t.txt)}</span>`).join('');

  // Auto-Focus Choreography & Micro-delta pills on hardware nodes
  const hwNodes = {
    cpu: $('nodeCpu'), proc: $('nodeProc'), vga: $('nodeVga'),
    mmu: $('nodeMmu'), ram: $('nodeRam'), buf: $('nodeBuf'), disk: $('nodeDisk'),
  };
  Object.values(hwNodes).forEach(m => m?.classList.remove('is-active', 'is-panic-hit'));
  if (cls.domain === 'panic') {
    hwNodes.cpu?.classList.add('is-panic-hit');
  }

  const setDelta = (id, txt) => {
    const el = $(id);
    if (!el) return;
    if (txt) { el.textContent = txt; el.classList.add('show'); }
    else el.classList.remove('show');
  };
  setDelta('cpuDelta', e?.cpu_insns ? `${formatInsns(e.cpu_insns)} 指令` : (isIrq ? '中断响应' : ''));
  setDelta('procDelta', diff.newProcesses.length ? `+${diff.newProcesses.length} 进程` : (diff.states.length ? '调度切换' : (diff.goneProcesses.length ? '退出' : '')));
  setDelta('memDelta', '');
  setDelta('storageDelta', diff.diskAllocated.length ? `+${diff.diskAllocated.length} 块` : '');

  $('reelPhaseChip').textContent = cls.phase;
  $('panicRibbon').style.display = (isPanic || meta.panic_seen) ? 'inline-flex' : 'none';
  if (isPanic && e.panic_message) {
    const cleanMsg = String(e.panic_message).replace(/^panic:\s*/i, '');
    $('panicRibbonText').textContent = `Kernel Panic · ${cleanMsg}`;
  }
}

/* ====== Real-Data Hardware Signal & Data-Flow Choreography Engine ====== */
const HW_NODE_IDS = {
  proc: 'nodeProc',
  cpu: 'nodeCpu',
  vga: 'nodeVga',
  mmu: 'nodeMmu',
  ram: 'nodeRam',
  buf: 'nodeBuf',
  disk: 'nodeDisk',
};
const HW_BADGE_IDS = {
  proc: 'badgeProc',
  cpu: 'badgeCpu',
  vga: 'badgeVga',
  mmu: 'badgeMmu',
  ram: 'badgeRam',
  buf: 'badgeBuf',
  disk: 'badgeDisk',
};

const flowAnim = {
  plan: null,
  elapsed: 0,
  duration: 1.45,
  ambient: 0,
  shockwaves: [],
  stepCtx: null,
};

function flashInnerEl(el) {
  if (!el) return;
  el.classList.remove('inner-impact');
  void el.offsetWidth;
  el.classList.add('inner-impact');
}

function resolveInternalAnchor(nodeKey, ctx, role = 'target') {
  const stage = $('archStage');
  if (!stage) return null;
  const sr = stage.getBoundingClientRect();
  const centerOf = el => {
    if (!el) return null;
    const r = el.getBoundingClientRect();
    if (r.width < 1 && r.height < 1) return null;
    return { x: (r.left + r.right) / 2 - sr.left, y: (r.top + r.bottom) / 2 - sr.top, el };
  };

  if (nodeKey === 'cpu') {
    return centerOf($('cpuRingCanvas')) || centerOf($('cpuActiveCall'));
  }
  if (nodeKey === 'buf') {
    const slot = ctx?.bufSlot;
    const el = (slot !== null && slot !== undefined ? $(`bufTile_${slot}`) : null)
      || $('bufGrid')?.querySelector('.buf-tile.hot, .buf-tile.hit-ok, .buf-tile.occupied')
      || $('bufTile_0');
    return centerOf(el);
  }
  if (nodeKey === 'ram') {
    const canvas = $('memStageCanvas');
    if (!canvas) return null;
    const r = canvas.getBoundingClientRect();
    const cols = 48, rows = 8;
    const totalPages = Math.max(1, anim.lastMemBytes?.length || 32768);
    let bucket = 0;
    if (ctx?.pageIdx !== null && ctx?.pageIdx !== undefined) {
      bucket = Math.min(MEM_BUCKETS - 1, Math.floor((ctx.pageIdx / totalPages) * MEM_BUCKETS));
    } else {
      for (let b = 0; b < MEM_BUCKETS; b++) {
        if (anim.memTargetShared[b] > 0.05 || anim.memTargetUsed[b] > 0.05) { bucket = b; break; }
      }
    }
    const col = bucket % cols;
    const row = Math.floor(bucket / cols);
    return {
      x: r.left - sr.left + ((col + 0.5) / cols) * r.width,
      y: r.top - sr.top + ((row + 0.5) / rows) * r.height,
      el: canvas,
      bucket,
    };
  }
  if (nodeKey === 'mmu') {
    const el = $('memVaStrip')?.querySelector('.va-pill-card.is-changed')
      || $('memVaStrip')?.querySelector('.va-pill-card.is-cow')
      || $('memVaStrip')?.querySelector('.va-pill-card')
      || $('memVaStrip');
    return centerOf(el);
  }
  if (nodeKey === 'disk') {
    if (role === 'target') {
      const newPill = $('filePills')?.querySelector('.file-pill.is-new');
      if (newPill) return centerOf(newPill);
    }
    const strip = $('diskStripCanvas');
    if (strip) {
      const r = strip.getBoundingClientRect();
      const blk = ctx?.diskBlock ?? 48;
      const frac = Math.max(0.08, Math.min(0.92, (blk % 256) / 256));
      return { x: r.left - sr.left + frac * r.width, y: (r.top + r.bottom) / 2 - sr.top, el: strip };
    }
    return centerOf($('filePills')?.querySelector('.file-pill'));
  }
  if (nodeKey === 'proc') {
    const pid = ctx?.targetPid;
    let el = pid !== null && pid !== undefined ? procCapsules.get(pid) : null;
    if (!el || el.style.opacity === '0') {
      el = $('procLayer')?.querySelector('.proc-capsule.is-running')
        || $('procLayer')?.querySelector('.proc-capsule');
    }
    return centerOf(el) || centerOf($('procStage')?.querySelector('.lane-cpu'));
  }
  if (nodeKey === 'vga') {
    const cur = $('vgaLiveTerm')?.querySelector('.vga-cursor');
    if (cur) {
      const pt = centerOf(cur);
      if (pt) return pt;
    }
    return centerOf($('vgaLiveTerm'));
  }
  return null;
}

function easeInOutCubic(t) {
  return t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2;
}

function cleanSnippet(txt) {
  const s = String(txt || '').replace(/\r/g, '↵').replace(/\n/g, '↵');
  if (!s) return '字符';
  if (s.length <= 8) return `'${s}'`;
  return `'${s.slice(0, 7)}…'`;
}

function compressFlowHops(rawHops, maxHops = 6) {
  if (!rawHops.length) return [];
  // 1. Merge consecutive identical hops (from, to, key) with ×N repeat counter
  const merged = [];
  for (const h of rawHops) {
    const key = h.key || `${h.from}->${h.to}:${h.label}`;
    const prev = merged[merged.length - 1];
    if (prev && prev._k === key) {
      prev._count = (prev._count || 1) + 1;
      if (h.badge) prev.badge = h.badge;
      if (h.arriveVga) prev.arriveVga = true;
    } else {
      merged.push({ ...h, _k: key, _count: 1 });
    }
  }
  // 2. Collapse repeated loop cycles (e.g., 8x [rw_disk -> disk_interrupt -> swtch] during a 4KiB page load)
  const seen = new Map();
  const dedup = [];
  for (const h of merged) {
    if (seen.has(h._k)) {
      const first = seen.get(h._k);
      first._count += h._count;
      if (h.arriveVga) first.arriveVga = true;
    } else {
      seen.set(h._k, h);
      dedup.push(h);
    }
  }
  // 3. Apply clean ×N suffix and cap gracefully while preserving opening trigger & final closing hop
  let picked = dedup;
  if (dedup.length > maxHops) {
    picked = [...dedup.slice(0, maxHops - 1), dedup[dedup.length - 1]];
  }
  return picked.map(h => {
    const cnt = h._count > 1 ? ` ×${h._count}` : '';
    return {
      ...h,
      label: h._count > 1 && !h.label.includes('×') ? `${h.label}${cnt}` : h.label,
      desc: h._count > 1 && h.desc && !h.desc.includes('×') ? `${h.desc} (${h._count} 次)` : h.desc,
    };
  });
}

function compileSubEventHops(slice, anchorEvent, snap, diff) {
  const hops = [];
  const push = h => hops.push(h);
  let lastPid = null;

  for (let i = 0; i < slice.length; i++) {
    const ev = slice[i];
    if (!ev) continue;
    const sym = ev.symbol || '';
    const cname = callName(ev, meta);
    const isIdlePause = ev.pid === 0 && (sym === 'sys_pause' || cname === 'sys_pause');
    if (isIdlePause || sym === 'do_signal' || sym === 'schedule' || sym === 'do_exception') continue;
    if (ev.kind === 'cpu.instruction' || ev.kind === 'exception.enter' || ev.kind === 'exception.return') continue;

    if (sym === 'find_buffer') {
      // Look ahead to check whether this buffer lookup actually MISSED (followed by get_buffer / rw_disk) or HIT!
      let missed = false;
      for (let j = i + 1; j < Math.min(slice.length, i + 7); j++) {
        const ns = slice[j]?.symbol || '';
        if (ns === 'get_buffer' || ns === 'rw_disk' || ns === 'rw_disk_block') { missed = true; break; }
        if (ns === 'find_buffer' || ns === 'read_block' || ns === 'write_block') break;
      }
      if (missed) {
        push({ key: 'buf-miss', from: 'cpu', to: 'buf', label: '查缓冲槽', color: '#f59e0b', desc: 'find_buffer 缺失 → 需读盘补块', badge: '缓存 MISS', tone: 'miss' });
      } else {
        push({ key: 'buf-hit', from: 'cpu', to: 'buf', label: '缓冲命中', color: '#10b981', desc: 'find_buffer 命中缓冲槽 · 零盘 I/O', badge: '缓存 HIT', tone: 'hit' });
        push({ key: 'buf-ram-hit', from: 'buf', to: 'ram', label: '直取 512B', color: '#3b82f6', desc: '直接从缓冲槽交付 512B 到内存' });
      }
    } else if (sym === 'rw_disk') {
      const isWrite = cname === 'sys_sync' || diff.diskAllocated.length > 0 || anchorEvent?.call_name === 'sys_sync' || anchorEvent?.call_name === 'sys_create';
      if (isWrite) {
        push({ key: 'dma-w', from: 'buf', to: 'disk', label: 'rw_disk 写盘', color: '#ea8c2e', desc: 'rw_disk 经 AHCI DMA 刷写磁盘', badge: 'AHCI 写盘', tone: 'hit' });
      } else {
        push({ key: 'dma-r', from: 'disk', to: 'buf', label: 'rw_disk 读盘', color: '#f59e0b', desc: 'rw_disk 经 AHCI 读扇区入缓冲槽', badge: 'AHCI 读盘', tone: 'miss' });
      }
    } else if (sym === 'write_block') {
      push({ key: 'wr-buf', from: 'ram', to: 'buf', label: 'write_block', color: '#f59e0b', desc: 'write_block 写入缓冲槽标脏块', badge: '写缓冲槽', tone: 'miss' });
    } else if (sym === 'disk_interrupt') {
      push({ key: 'disk-irq', from: 'disk', to: 'cpu', label: 'AHCI IRQ', color: '#f59e0b', desc: 'disk_interrupt 触发磁盘完成中断', badge: '磁盘 IRQ', tone: 'miss' });
    } else if (sym === 'keyboard_interrupt') {
      push({ key: 'kbd-irq', from: 'vga', to: 'cpu', label: '按键 IRQ', color: '#06b6d4', desc: 'keyboard_interrupt 送入按键信号', badge: '按键 IRQ', tone: 'io' });
    } else if (sym === 'timer_interrupt') {
      push({ key: 'tmr-irq', from: 'cpu', to: 'proc', label: '时钟滴答', color: '#f59e0b', desc: 'timer_interrupt 扣减时间片调度', badge: '时钟 IRQ', tone: 'miss' });
    } else if (sym === 'get_page') {
      push({ key: 'get-page', from: 'mmu', to: 'ram', label: 'get_page 分配', color: '#10b981', desc: 'get_page 分配 4KiB 物理页帧', badge: '+物理页', tone: 'hit' });
    } else if (sym === 'free_page') {
      push({ key: 'free-page', from: 'ram', to: 'mmu', label: 'free_page 回收', color: '#10b981', desc: 'free_page 释放归还物理页帧', badge: '回收页帧', tone: 'hit' });
    } else if (sym === 'put_page') {
      push({ key: 'put-page', from: 'ram', to: 'mmu', label: 'put_page 建表', color: '#8b5cf6', desc: 'put_page 回填二级页表 PTE 映射', badge: '映射 HIT', tone: 'hit' });
    } else if (sym === 'tlb_handler') {
      push({ key: 'tlb', from: 'cpu', to: 'mmu', label: 'TLB 重填', color: '#8b5cf6', desc: 'tlb_handler 查页表装填 TLB', badge: 'TLB 重填', tone: 'cow' });
    } else if (sym === 'do_no_page') {
      push({ key: 'no-page', from: 'cpu', to: 'mmu', label: 'VA 缺页异常', color: '#f43f5e', desc: 'CPU 访存未命中 · 触发 do_no_page', badge: '缺页 MISS', tone: 'miss' });
    } else if (sym === 'do_wp_page') {
      push({ key: 'wp-page', from: 'cpu', to: 'mmu', label: 'COW 写保护', color: '#8b5cf6', desc: '写只读页命中 · 触发 do_wp_page', badge: 'COW 触发', tone: 'cow' });
    } else if (sym === 'sleep_on') {
      push({ key: 'sleep', from: 'cpu', to: 'proc', label: 'sleep_on 阻塞', color: '#f59e0b', desc: 'sleep_on 挂起等待 I/O 让出 CPU', badge: '阻塞等待', tone: 'miss' });
    } else if (sym === 'wake_up') {
      push({ key: 'wake', from: 'cpu', to: 'proc', label: 'wake_up 唤醒', color: '#0ea5e9', desc: 'wake_up 唤醒等待进程回就绪态', badge: '唤醒就绪', tone: 'io' });
    } else if (sym === 'swtch') {
      const pTag = ev.pid !== null && ev.pid !== undefined ? `P${ev.pid}` : '进程';
      push({ key: 'swtch', from: 'proc', to: 'cpu', label: `swtch → ${pTag}`, color: '#0ea5e9', desc: `swtch 切换上下文载入 ${pTag}`, badge: `切至 ${pTag}`, tone: 'ctrl' });
      if (ev.pid !== null && ev.pid !== undefined && ev.pid !== lastPid && ev.pid > 0) {
        push({ key: 'pgdl', from: 'proc', to: 'mmu', label: `切 P${ev.pid} 页表`, color: '#8b5cf6', desc: `MMU 切至 PID ${ev.pid} 独立地址空间` });
      }
      lastPid = ev.pid;
    } else if (sym === 'fork_ret') {
      push({ key: 'fork-ret', from: 'cpu', to: 'proc', label: 'fork_ret 首返', color: '#0ea5e9', desc: 'fork_ret 子进程首次进入用户态', badge: '子进程启动', tone: 'io' });
    }
  }
  return hops;
}

function buildStepFlow(stepIdx, e, snap, diff) {
  if (!e) return { modeLabel: '系统就绪', hops: [] };
  const sym = e.symbol || '';
  const cname = callName(e, meta);
  const pidTag = e.pid !== null && e.pid !== undefined ? `P${e.pid}` : '内核';

  // Extract ALL real underlying raw events belonging to this step (independent of L1/L2/L3 pause granularity!):
  // - Entry-triggered page-fault handlers (`do_no_page`, `do_wp_page`) execute their real body (get_page, rw_disk, disk_interrupt, put_page)
  //   RIGHT AFTER entry (before the next syscall/step), so in L1 we scan forward through their body!
  // - Return-triggered syscalls (`syscall.return`) execute their body BEFORE return, so we scan backward from previous step!
  const prevLast = stepIdx > 0 ? steps[stepIdx - 1].last : -1;
  const curLast = steps[stepIdx]?.last ?? -1;
  const nextLast = stepIdx + 1 < steps.length ? steps[stepIdx + 1].last : events.length - 1;
  const isEntryFault = (sym === 'do_no_page' || sym === 'do_wp_page') && playDepth === 1;
  let slice;
  if (isEntryFault && curLast >= 0) {
    // Scan forward through the handler's real body until the next non-idle syscall.enter or next L1 step
    let endIdx = curLast;
    for (let k = curLast + 1; k <= Math.min(nextLast, curLast + 260); k++) {
      const ev = events[k];
      if (!ev) break;
      if (ev.kind === 'syscall.handler' && ev.call_name && ev.call_name !== 'sys_pause') break;
      if (ev.symbol === 'do_no_page' || ev.symbol === 'do_wp_page' || ev.kind === 'kernel.panic') break;
      endIdx = k;
    }
    slice = events.slice(curLast, endIdx + 1);
  } else {
    slice = curLast >= 0 ? events.slice(Math.max(0, prevLast + 1), curLast + 1) : [e];
  }
  const subHops = compileSubEventHops(slice, e, snap, diff);

  // Special atomic boot / panic anchors (minimal & crystal clear)
  if (e.kind === 'kernel.panic' || sym === 'panic') {
    return {
      modeLabel: 'PANIC 冻结',
      hops: [{ from: 'cpu', to: 'cpu', self: 'panic', label: 'PANIC 停机', color: '#e11d48', desc: 'CPU 触发 Kernel Panic 冻结现场', badge: 'PANIC', tone: 'err' }],
    };
  }
  if (sym === '_start' || sym === 'main') {
    return {
      modeLabel: '固件交权',
      hops: [{ from: 'cpu', to: 'cpu', self: 'ring', label: sym === '_start' ? 'PLV0 入口' : '进入 main()', color: '#3b82f6', desc: sym === '_start' ? '固件交出控制权 → CPU 进入内核态' : '汇编完成引导 → 跳入 C 内核 main()', badge: 'PLV0 启动', tone: 'ctrl' }],
    };
  }
  if (sym === 'mem_init' || e.kind === 'boot.memory_ready') {
    return {
      modeLabel: '物理内存建池',
      hops: [
        { from: 'cpu', to: 'mmu', label: 'CSR_DMW0', color: '#8b5cf6', desc: 'CPU 经 DMW0 直接映射窗口访问物理地址', badge: 'DMW0 直映', tone: 'ctrl' },
        { from: 'mmu', to: 'ram', label: '扫描 32768 页', color: '#10b981', desc: '清点 128 MiB 物理页帧 · 建立 mem_map', badge: '128M 就绪', tone: 'hit' },
      ],
    };
  }
  if (sym === 'shmem_init' || sym === 'mm_stage_demo') {
    return {
      modeLabel: '共享页预分配',
      hops: [
        { from: 'cpu', to: 'mmu', label: '分配共享区', color: '#8b5cf6', desc: '内核申请 16 个 4KiB 共享页', badge: 'DMW0', tone: 'cow' },
        { from: 'mmu', to: 'ram', label: '清零 16×4KiB', color: '#10b981', desc: '物理内存池划出并清零共享页帧', badge: '+16 共享页', tone: 'hit' },
      ],
    };
  }
  if (sym === 'con_init') {
    return {
      modeLabel: '显存初始化',
      hops: [{ from: 'cpu', to: 'vga', label: '唤醒 VGA 显存', color: '#06b6d4', desc: 'CPU 映射显存帧缓冲并点亮终端光标', badge: '显存就绪', tone: 'io' }],
    };
  }
  if (sym === 'disk_init') {
    return {
      modeLabel: 'AHCI 与缓冲',
      hops: [
        { from: 'cpu', to: 'buf', label: '建 16 缓冲槽', color: '#f59e0b', desc: '内核初始化 16 槽内存磁盘块缓存', badge: '16 槽在线', tone: 'miss' },
        { from: 'buf', to: 'disk', label: 'AHCI 复位', color: '#ea8c2e', desc: '探测并复位 AHCI 控制器与磁盘通道', badge: 'AHCI 就绪', tone: 'hit' },
      ],
    };
  }
  if (sym === 'excp_init' || sym === 'int_on') {
    return {
      modeLabel: '中断门控',
      hops: [{ from: 'cpu', to: 'cpu', self: 'ring', label: sym === 'int_on' ? '开启全局 IRQ' : '装入 EENTRY', color: '#f59e0b', desc: sym === 'int_on' ? 'CPU 开启时钟与外设硬件中断响应' : 'CPU 配置异常/中断向量入口地址', badge: sym === 'int_on' ? 'IRQ 已开' : '向量就绪', tone: 'miss' }],
    };
  }
  if (sym === 'process_init') {
    return {
      modeLabel: '0 号进程诞生',
      hops: [
        { from: 'cpu', to: 'proc', label: '创建 PID 0', color: '#0ea5e9', desc: '内核分配 0 号初始进程 PCB 控制块', badge: '+PID 0', tone: 'io' },
        { from: 'proc', to: 'cpu', label: '载入运行槽', color: '#3b82f6', desc: 'PID 0 切入 CPU · 准备启动用户态', badge: 'PID 0 运行', tone: 'ctrl' },
      ],
    };
  }

  // Merge real sub-event hops + high-level semantic closing hop so L1 ALWAYS plays real inner sub-calls (get_page/rw_disk/disk_interrupt/swtch...)!
  const hops = [...subHops];
  let modeLabel = e.mode === 'user' ? '用户态执行' : '内核控制流';

  if (sym === 'do_no_page') {
    modeLabel = '按需缺页闭环';
    if (!hops.some(h => h.key === 'no-page')) {
      hops.unshift({ key: 'no-page', from: 'cpu', to: 'mmu', label: 'VA 缺页异常', color: '#f43f5e', desc: 'CPU 访存触发 MMU 页表缺失异常', badge: '缺页 MISS', tone: 'miss' });
    }
    if (!hops.some(h => h.key === 'dma-r') && diff.buffersChanged.length) {
      hops.push({ key: 'dma-r', from: 'disk', to: 'buf', label: '8×512B 读盘', color: '#f59e0b', desc: 'AHCI 从 xtfs 读入 8 扇区填满缓冲槽', badge: '缺失→读盘', tone: 'miss' });
    }
    if (!hops.some(h => h.key === 'get-page') && diff.allocated.length) {
      hops.push({ key: 'buf-ram', from: 'buf', to: 'ram', label: '4KiB 装页', color: '#10b981', desc: '缓冲块拼装 4KiB 写入新分配物理页', badge: '+1 物理页', tone: 'hit' });
    } else if (hops.some(h => h.key === 'dma-r')) {
      hops.push({ key: 'buf-ram', from: 'buf', to: 'ram', label: '4KiB 装页', color: '#10b981', desc: '缓冲块拼装 4KiB 写入物理页帧', badge: '+1 物理页', tone: 'hit' });
    }
    if (!hops.some(h => h.key === 'put-page')) {
      hops.push({ key: 'put-page', from: 'ram', to: 'mmu', label: '回填 PTE', color: '#8b5cf6', desc: '建立 VA→PA 二级页表映射并恢复执行', badge: '映射 HIT', tone: 'hit' });
    }
  } else if (sym === 'do_wp_page' || diff.remapped.length) {
    modeLabel = 'COW 写时分裂';
    if (!hops.some(h => h.key === 'wp-page')) {
      hops.unshift({ key: 'wp-page', from: 'cpu', to: 'mmu', label: 'COW 写保护', color: '#8b5cf6', desc: '写操作命中只读页表项触发 COW 异常', badge: 'COW 触发', tone: 'cow' });
    }
    if (!hops.some(h => h.key === 'get-page')) {
      hops.push({ key: 'cow-copy', from: 'mmu', to: 'ram', label: '复制 4KiB 页', color: '#10b981', desc: '分配全新物理页并深拷贝原共享页内容', badge: '页分裂 +1', tone: 'hit' });
    }
    hops.push({ key: 'cow-pte', from: 'ram', to: 'mmu', label: 'PTE 改 RW', color: '#3b82f6', desc: '重映射 PTE 到新物理页并解锁可写权限', badge: 'RW 命中', tone: 'hit' });
  } else if (cname === 'sys_fork') {
    modeLabel = 'fork 建进程';
    const newPid = diff.newProcesses[0]?.pid;
    hops.push({ key: 'fork-pcb', from: 'cpu', to: 'proc', label: newPid !== undefined ? `fork → P${newPid}` : 'fork 子进程', color: '#0ea5e9', desc: '复制父进程 PCB · 新建子进程入就绪队列', badge: newPid !== undefined ? `+P${newPid}` : '+新进程', tone: 'io' });
    hops.push({ key: 'fork-cow', from: 'proc', to: 'mmu', label: '共享页标 COW', color: '#8b5cf6', desc: '父子进程共享物理页 · PTE 标为 COW 只读', badge: 'COW 只读', tone: 'cow' });
  } else if (cname === 'sys_mount') {
    modeLabel = '挂载 xtfs';
    if (!hops.some(h => h.key === 'dma-r')) {
      hops.push({ key: 'dma-r', from: 'disk', to: 'buf', label: '读超级块', color: '#ea8c2e', desc: '磁盘超级块/目录经 AHCI 载入缓冲槽', badge: '载入缓冲', tone: 'miss' });
    }
    hops.push({ key: 'mount-ram', from: 'buf', to: 'ram', label: '解析 xtfs 目录', color: '#10b981', desc: '文件目录树解析载入内核内存 · 文件上线', badge: 'xtfs 就绪', tone: 'hit' });
  } else if (cname === 'sys_exe') {
    const prog = (e.call_text || '').trim().split(/\s+/)[0] || 'ELF';
    modeLabel = `加载 ${prog}`;
    if (!hops.some(h => h.key === 'dma-r' || h.key === 'buf-hit')) {
      hops.push({ key: 'exe-disk', from: 'disk', to: 'buf', label: `读 ${prog} ELF`, color: '#ea8c2e', desc: `经缓冲块读取 ${prog} 可执行文件头`, badge: prog, tone: 'miss' });
    }
    hops.push({ key: 'exe-mmu', from: 'cpu', to: 'mmu', label: `重建 ${prog} 页表`, color: '#8b5cf6', desc: `为 ${prog} 重置虚拟地址空间并切入 PLV3`, badge: 'PLV3 就绪', tone: 'cow' });
  } else if (cname === 'sys_shmem') {
    modeLabel = '共享内存映射';
    hops.push({ key: 'shm-mmu', from: 'cpu', to: 'mmu', label: '绑定共享 VA', color: '#8b5cf6', desc: `${pidTag} 将虚拟页绑定到内核共享区`, badge: '共享映射', tone: 'cow' });
    hops.push({ key: 'shm-ram', from: 'mmu', to: 'ram', label: '共享 ref↑', color: '#7c5dfa', desc: '多进程页表指向同一物理页帧 · 零拷贝', badge: 'ref ≥ 2', tone: 'cow' });
  } else if (cname === 'sys_output') {
    modeLabel = '显存字符落屏';
    const snip = cleanSnippet(e.call_text);
    // Keep any real inner page/switch sub-hops only if small, and end cleanly with CPU -> VGA arrival!
    const compactSub = hops.filter(h => h.key === 'get-page' || h.key === 'swtch' || h.key === 'dma-r').slice(0, 2);
    hops.length = 0;
    hops.push(...compactSub);
    if (!hops.length) hops.push({ key: 'out-call', from: 'proc', to: 'cpu', label: `${pidTag} 输出`, color: '#3b82f6', desc: `${pidTag} 发起 sys_output(${snip}) 系统调用`, badge: '系统调用', tone: 'ctrl' });
    hops.push({ key: 'out-vga', from: 'cpu', to: 'vga', label: `落屏 ${snip}`, color: '#06b6d4', desc: `内核将 ${snip} 写入 VGA 显存实时显示`, badge: '字符落屏', tone: 'io', arriveVga: true });
  } else if (cname === 'sys_input') {
    modeLabel = '键盘中断输入';
    if (!hops.some(h => h.key === 'kbd-irq')) {
      hops.unshift({ key: 'kbd-irq', from: 'vga', to: 'cpu', label: '按键 IRQ', color: '#06b6d4', desc: '键盘输入触发硬件中断送入内核', badge: '按键 IRQ', tone: 'io' });
    }
    hops.push({ key: 'in-proc', from: 'cpu', to: 'proc', label: `交付 ${pidTag}`, color: '#0ea5e9', desc: '内核将按键字符递交用户终端进程', badge: '读入就绪', tone: 'ctrl' });
  } else if (cname === 'sys_create' || cname === 'sys_destroy') {
    const fname = diff.newFiles[0]?.name || (e.call_text || '').trim() || '文件';
    modeLabel = cname === 'sys_create' ? '创建磁盘文件' : '删除文件';
    if (!hops.some(h => h.key === 'wr-buf' || h.key === 'buf-hit' || h.key === 'buf-miss')) {
      hops.push({ key: 'cr-buf', from: 'cpu', to: 'buf', label: '改目录缓冲', color: '#f59e0b', desc: `内核在内存缓冲块中更新目录项 ${fname}`, badge: '缓冲更新', tone: 'miss' });
    }
    hops.push({ key: 'cr-disk', from: 'buf', to: 'disk', label: `落盘 ${fname}`, color: '#10b981', desc: `写入 xtfs 磁盘块与索引项 · ${fname} 生效`, badge: `+${fname}`, tone: 'hit' });
  } else if (cname === 'sys_sync') {
    modeLabel = 'AHCI 刷盘';
    if (!hops.some(h => h.key === 'dma-w')) {
      hops.push({ key: 'sync-buf', from: 'cpu', to: 'buf', label: '遍历脏槽', color: '#3b82f6', desc: '内核扫描已修改的缓冲块提交刷盘', badge: '提交刷盘', tone: 'ctrl' });
      hops.push({ key: 'dma-w', from: 'buf', to: 'disk', label: 'AHCI DMA 写', color: '#f59e0b', desc: '缓冲块通过 AHCI DMA 持久化写入磁盘', badge: 'DMA 落盘', tone: 'hit' });
    }
  } else if (cname === 'sys_exit' || diff.goneProcesses.length) {
    modeLabel = '进程退出回收';
    hops.push({ key: 'exit-p', from: 'cpu', to: 'proc', label: '进程退出', color: '#f43f5e', desc: '标记进程退出并通知父进程回收', badge: '已退出', tone: 'err' });
    if (diff.released.length && !hops.some(h => h.key === 'free-page')) {
      hops.push({ key: 'free-page', from: 'ram', to: 'mmu', label: `回收 ${diff.released.length} 页`, color: '#10b981', desc: '解除用户页表映射并归还物理页帧', badge: `-${diff.released.length} 页`, tone: 'hit' });
    }
  } else if (!hops.length) {
    // 100% Universal Diff & Event-Kind Fallback for ANY custom/unknown syscall or OS stage!
    if (diff.allocated.length) {
      modeLabel = '内存页帧分配';
      hops.push({ key: 'd-mmu', from: 'cpu', to: 'mmu', label: '请求物理页', color: '#8b5cf6', desc: '内核发起页帧分配与地址映射' });
      hops.push({ key: 'd-ram', from: 'mmu', to: 'ram', label: `+${diff.allocated.length} 页`, color: '#10b981', desc: `物理内存分配 ${diff.allocated.length} 个 4KiB 页帧`, badge: `+${diff.allocated.length} 页`, tone: 'hit' });
    } else if (diff.released.length) {
      modeLabel = '内存页帧回收';
      hops.push({ key: 'd-rel', from: 'ram', to: 'mmu', label: `释放 ${diff.released.length} 页`, color: '#10b981', desc: `归还 ${diff.released.length} 个物理页帧回内存池`, badge: `-${diff.released.length} 页`, tone: 'hit' });
    } else if (diff.buffersChanged.length) {
      modeLabel = '块缓存交换';
      hops.push({ key: 'd-buf', from: 'disk', to: 'buf', label: `槽 #${diff.buffersChanged[0].slot}`, color: '#f59e0b', desc: '磁盘缓冲槽发生块交换更新', badge: `槽 #${diff.buffersChanged[0].slot}`, tone: 'miss' });
    } else if (diff.diskAllocated.length || diff.newFiles.length) {
      modeLabel = '磁盘存储变更';
      hops.push({ key: 'd-dsk', from: 'buf', to: 'disk', label: '写入磁盘块', color: '#ea8c2e', desc: '缓冲数据同步写入 xtfs 磁盘块', badge: '磁盘更新', tone: 'hit' });
    } else if (diff.newProcesses.length || diff.states.length) {
      modeLabel = '进程状态变迁';
      hops.push({ key: 'd-prc', from: 'cpu', to: 'proc', label: '更新调度池', color: '#0ea5e9', desc: '内核更新进程调度状态', badge: '调度更新', tone: 'io' });
    } else if (e.kind?.startsWith('syscall')) {
      modeLabel = cname || '系统调用';
      hops.push({ key: 'sc-in', from: 'proc', to: 'cpu', label: cname || '系统调用', color: '#3b82f6', desc: `${pidTag} 陷入内核执行 ${cname || '系统调用'}` });
      hops.push({ key: 'sc-out', from: 'cpu', to: 'proc', label: '返回用户态', color: '#10b981', desc: '系统调用完成 · 返回用户进程继续执行', badge: '返回 PLV3', tone: 'hit' });
    } else {
      hops.push({ key: 'self', from: 'cpu', to: 'cpu', self: 'ring', label: sym || '指令执行', color: '#3b82f6', desc: `CPU 执行 ${sym || e.kind || '内核指令'}`, badge: e.mode === 'user' ? 'PLV3' : 'PLV0', tone: 'ctrl' });
    }
  } else {
    // Sub-events alone defined the entire flow (e.g., L2/L3 get_page / rw_disk / disk_interrupt / swtch!)
    modeLabel = sym || cname || modeLabel;
  }

  return { modeLabel, hops: compressFlowHops(hops, 5) };
}

function clearNodeBadges() {
  for (const id of Object.values(HW_BADGE_IDS)) {
    const el = $(id);
    if (el) { el.className = 'hw-pulse-badge'; el.textContent = ''; }
  }
  for (const id of Object.values(HW_NODE_IDS)) {
    $(id)?.classList.remove('is-hit', 'is-miss', 'is-active');
  }
}

function triggerNodeArrival(nodeKey, hop) {
  const nodeEl = $(HW_NODE_IDS[nodeKey]);
  if (nodeEl) {
    nodeEl.classList.add('is-active');
    const pulseCls = hop.tone === 'miss' || hop.tone === 'err' ? 'is-miss' : 'is-hit';
    nodeEl.classList.remove('is-hit', 'is-miss');
    void nodeEl.offsetWidth;
    nodeEl.classList.add(pulseCls);
  }
  const badgeEl = $(HW_BADGE_IDS[nodeKey]);
  if (badgeEl && hop.badge) {
    badgeEl.textContent = hop.badge;
    badgeEl.className = `hw-pulse-badge show tone-${hop.tone || 'ctrl'}`;
  }
  // Fire deep internal mutation feedback directly on the affected element!
  const ctx = flowAnim.stepCtx;
  if (nodeKey === 'ram' && ctx?.diff) {
    const totalPages = Math.max(1, anim.lastMemBytes?.length || 32768);
    const ppb = totalPages / MEM_BUCKETS;
    const pulse = (pIdx, kind) => {
      const b = Math.min(MEM_BUCKETS - 1, Math.floor(pIdx / ppb));
      anim.memGlow[b] = 1.0;
      anim.memGlowKind[b] = kind;
    };
    for (const p of ctx.diff.allocated) pulse(p, 1);
    for (const r of ctx.diff.references) pulse(r.page, 2);
    for (const p of ctx.diff.released) pulse(p, 3);
    if (!ctx.diff.allocated.length && !ctx.diff.references.length && !ctx.diff.released.length && hop._innerEnd?.bucket !== undefined) {
      anim.memGlow[hop._innerEnd.bucket] = 0.95;
      anim.memGlowKind[hop._innerEnd.bucket] = hop.tone === 'cow' ? 2 : 1;
    }
  } else if (nodeKey === 'buf') {
    const targetTile = hop._innerEnd?.el || (ctx?.bufSlot !== null && ctx?.bufSlot !== undefined ? $(`bufTile_${ctx.bufSlot}`) : null);
    if (targetTile) {
      targetTile.classList.add(hop.tone === 'hit' ? 'hit-ok' : 'hot');
      flashInnerEl(targetTile);
    }
  } else if (nodeKey === 'mmu' || nodeKey === 'disk' || nodeKey === 'proc') {
    if (hop._innerEnd?.el) flashInnerEl(hop._innerEnd.el);
  }
  if (hop.arriveVga && pendingVgaEvent) {
    updateVgaSyncScreen(pendingVgaEvent, true);
    pendingVgaEvent = null;
  }
}

const HOP_BASE_SEC = 0.82; // Constant calm velocity per packet hop at 1x speed (readability first!)
const STEP_SETTLE_MS = 460; // Gentle settle pause after final hop arrives before advancing

function startStepFlow(plan, instant = false, stepCtx = null) {
  clearNodeBadges();
  const hopCount = Math.max(1, plan.hops.length);
  const perHopSec = (customStepMs ? (customStepMs / 1000) : HOP_BASE_SEC) / Math.max(0.25, playSpeed);
  flowAnim.stepCtx = stepCtx;
  flowAnim.plan = {
    modeLabel: plan.modeLabel,
    hops: plan.hops.map(h => ({
      ...h,
      arrived: false,
      _outerPts: null,
      _outerPm: null,
      _innerStartPts: null,
      _innerStartPm: null,
      _innerEndPts: null,
      _innerEndPm: null,
      _innerEnd: null,
    })),
  };
  // Never compress multi-hop steps or artificially equalize step durations:
  // More hops = watch longer; fewer hops = move on sooner — every single hop glides at the same readable pace!
  flowAnim.duration = Math.max(0.45, hopCount * perHopSec);
  flowAnim.elapsed = instant ? flowAnim.duration : 0;
  flowAnim.shockwaves = [];

  $('flowCueMode').textContent = plan.modeLabel || '控制流';
  const listEl = $('flowHopsList');
  listEl.classList.toggle('is-dense', hopCount >= 5);
  listEl.innerHTML = flowAnim.plan.hops.map((h, i) => `
    <div class="flow-hop-item" data-hop="${i}">
      <span class="fh-num">${i + 1}</span>
      <span class="fh-text">${esc(h.desc || h.label)}</span>
    </div>
  `).join('');

  if (flowAnim.plan.hops[0]) {
    $(HW_NODE_IDS[flowAnim.plan.hops[0].from])?.classList.add('is-active');
  }
  if (instant) {
    for (const h of flowAnim.plan.hops) {
      h.arrived = true;
      triggerNodeArrival(h.to, h);
    }
    listEl.querySelectorAll('.flow-hop-item').forEach(el => el.classList.add('is-done'));
  }
}

/* ====== Go To Step ====== */
function goToStep(idx, instant = false) {
  if (!steps.length) return;
  position = Math.max(0, Math.min(steps.length - 1, idx));
  $('stepCounter').textContent = `${position + 1} / ${steps.length}`;
  const info = getStepInfo(position);
  const pack = getDiffForStepIndex(position);
  const e = info.event;
  const snap = pack?.cur;
  const diff = pack?.diff || resourceDiff(null, null);

  updateReelVisualState(instant);
  updateBootRail(e, snap);
  updateCallstackBar(position);
  updateCpuAndTicker(e, snap, diff, info.cls);
  updateProcessLanes(snap, e, diff);
  updateMemoryStage(snap, e, diff);
  updateStorageStage(snap, e, diff, !instant);

  const stepCtx = {
    diff,
    snap,
    event: e,
    bufSlot: diff.buffersChanged[0]?.slot ?? null,
    pageIdx: diff.allocated[0] ?? diff.references[0]?.page ?? diff.released[0] ?? null,
    targetPid: diff.newProcesses[0]?.pid ?? diff.states[0]?.pid ?? e?.pid ?? snap?.current_pid ?? null,
    diskBlock: diff.diskAllocated[0] ?? snap?.buffers?.[diff.buffersChanged[0]?.slot ?? 0]?.blocknr ?? null,
  };
  const flowPlan = buildStepFlow(position, e, snap, diff);
  startStepFlow(flowPlan, instant, stepCtx);

  if (activeInspector) renderInspectorPanel(activeInspector);
}

/* ====== 60fps Architectural Hardware Bus & Data-Packet Renderer ====== */
function getStageNodeRects(force = false) {
  if (cachedStageRects && !force) return cachedStageRects;
  const stage = $('archStage');
  if (!stage) return null;
  const sr = stage.getBoundingClientRect();
  if (sr.width < 120 || sr.height < 120) return null;
  const out = { stageW: sr.width, stageH: sr.height };
  for (const [k, id] of Object.entries(HW_NODE_IDS)) {
    const el = $(id);
    if (!el) return null;
    const r = el.getBoundingClientRect();
    out[k] = {
      l: r.left - sr.left,
      r: r.right - sr.left,
      t: r.top - sr.top,
      b: r.bottom - sr.top,
      cx: (r.left + r.right) / 2 - sr.left,
      cy: (r.top + r.bottom) / 2 - sr.top,
      w: r.width,
      h: r.height,
    };
  }
  const cueEl = $('flowCueCard');
  if (cueEl) {
    const r = cueEl.getBoundingClientRect();
    out.cue = { l: r.left - sr.left, r: r.right - sr.left, t: r.top - sr.top, b: r.bottom - sr.top };
  }
  cachedStageRects = out;
  return out;
}

function sampleQuadCurve(p0, cp, p1, segments = 16) {
  const pts = [];
  for (let i = 0; i <= segments; i++) {
    const t = i / segments;
    const mt = 1 - t;
    pts.push({
      x: mt * mt * p0.x + 2 * mt * t * cp.x + t * t * p1.x,
      y: mt * mt * p0.y + 2 * mt * t * cp.y + t * t * p1.y,
    });
  }
  return pts;
}

function sampleCubicCurve(p0, c1, c2, p1, segments = 20) {
  const pts = [];
  for (let i = 0; i <= segments; i++) {
    const t = i / segments;
    const mt = 1 - t;
    const mt2 = mt * mt;
    const t2 = t * t;
    pts.push({
      x: mt2 * mt * p0.x + 3 * mt2 * t * c1.x + 3 * mt * t2 * c2.x + t2 * t * p1.x,
      y: mt2 * mt * p0.y + 3 * mt2 * t * c1.y + 3 * mt * t2 * c2.y + t2 * t * p1.y,
    });
  }
  return pts;
}

function getBusPolyline(from, to, rects) {
  const P = rects;
  const y12 = (P.cpu.b + P.mmu.t) / 2;
  const y23 = (P.mmu.b + P.ram.t) / 2;
  const xGap = P.cue ? (P.mmu.r + P.cue.l) / 2 : (P.cpu.r + P.vga.l) / 2;
  const xLeft = Math.max(5, P.proc.l - 10);
  const xRight = Math.min(P.stageW - 5, P.vga.r + 10);

  // 8 direct straight neighbor buses + 13 silky-smooth single-arc Bezier curves (ZERO jagged zigzags!)
  const baseRoutes = {
    'proc->cpu':  [{ x: P.proc.r, y: P.proc.cy }, { x: P.cpu.l, y: P.cpu.cy }],
    'cpu->vga':   [{ x: P.cpu.r, y: P.cpu.cy }, { x: P.vga.l, y: P.vga.cy }],
    'proc->mmu':  [{ x: P.proc.cx, y: P.proc.b }, { x: P.proc.cx, y: P.mmu.t }],
    'cpu->mmu':   [{ x: P.cpu.cx, y: P.cpu.b }, { x: P.cpu.cx, y: P.mmu.t }],
    'mmu->ram':   [{ x: P.ram.cx, y: P.mmu.b }, { x: P.ram.cx, y: P.ram.t }],
    'mmu->buf':   [{ x: P.buf.cx - 8, y: P.mmu.b }, { x: P.buf.cx - 8, y: P.buf.t }],
    'ram->buf':   [{ x: P.ram.r, y: P.ram.cy }, { x: P.buf.l, y: P.buf.cy }],
    'buf->disk':  [{ x: P.buf.r, y: P.buf.cy }, { x: P.disk.l, y: P.disk.cy }],
    'cpu->buf':   sampleCubicCurve(
      { x: Math.min(P.cpu.r - 12, xGap), y: P.cpu.b },
      { x: xGap, y: y12 + 12 },
      { x: xGap, y: y23 - 10 },
      { x: P.buf.cx + 12, y: P.buf.t },
    ),
    'cpu->disk':  sampleCubicCurve(
      { x: P.cpu.r - 10, y: P.cpu.b },
      { x: xGap + 4, y: y12 + 10 },
      { x: xGap + 18, y: y23 - 8 },
      { x: P.disk.cx - 10, y: P.disk.t },
    ),
    'cpu->ram':   sampleCubicCurve(
      { x: Math.min(P.cpu.r - 14, xGap), y: P.cpu.b },
      { x: xGap, y: y12 + 18 },
      { x: xGap - 8, y: y23 },
      { x: P.ram.r - 14, y: P.ram.t },
    ),
    'vga->mmu':   sampleQuadCurve(
      { x: P.vga.l + 14, y: P.vga.b },
      { x: xGap + 4, y: y12 + 8 },
      { x: P.mmu.r, y: P.mmu.cy },
    ),
    'vga->proc':  sampleCubicCurve(
      { x: P.vga.l + 18, y: P.vga.b },
      { x: P.cpu.r, y: y12 },
      { x: P.cpu.l, y: y12 },
      { x: P.proc.r - 18, y: P.proc.b },
    ),
    'vga->buf':   sampleCubicCurve(
      { x: P.vga.l + 14, y: P.vga.b },
      { x: xGap, y: y12 + 10 },
      { x: xGap, y: y23 - 8 },
      { x: P.buf.r - 14, y: P.buf.t },
    ),
    'vga->disk':  sampleQuadCurve(
      { x: P.vga.r - 14, y: P.vga.b },
      { x: xRight, y: (P.vga.b + P.disk.t) / 2 },
      { x: P.disk.r - 14, y: P.disk.t },
    ),
    'vga->ram':   sampleCubicCurve(
      { x: P.vga.l + 14, y: P.vga.b },
      { x: xGap, y: y12 + 16 },
      { x: xGap - 10, y: y23 },
      { x: P.ram.r - 14, y: P.ram.t },
    ),
    'proc->ram':  sampleQuadCurve(
      { x: P.proc.l, y: P.proc.cy },
      { x: xLeft, y: (P.proc.cy + P.ram.cy) / 2 },
      { x: P.ram.l, y: P.ram.cy },
    ),
    'proc->buf':  sampleCubicCurve(
      { x: P.proc.r - 14, y: P.proc.b },
      { x: xGap - 10, y: y12 },
      { x: xGap, y: y23 - 10 },
      { x: P.buf.cx + 12, y: P.buf.t },
    ),
    'proc->disk': sampleCubicCurve(
      { x: P.proc.r - 14, y: P.proc.b },
      { x: xGap - 6, y: y12 },
      { x: xGap + 14, y: y23 - 8 },
      { x: P.disk.cx - 8, y: P.disk.t },
    ),
    'mmu->disk':  sampleQuadCurve(
      { x: P.mmu.r, y: P.mmu.b - 10 },
      { x: xGap + 12, y: y23 },
      { x: P.disk.cx - 10, y: P.disk.t },
    ),
    'ram->disk':  sampleQuadCurve(
      { x: P.ram.r - 12, y: P.ram.t },
      { x: (P.ram.r + P.disk.l) / 2, y: y23 - 4 },
      { x: P.disk.cx - 16, y: P.disk.t },
    ),
  };

  const fwd = `${from}->${to}`;
  if (baseRoutes[fwd]) return baseRoutes[fwd];
  const rev = `${to}->${from}`;
  if (baseRoutes[rev]) return [...baseRoutes[rev]].reverse();
  return [{ x: P[from].cx, y: P[from].cy }, { x: P[to].cx, y: P[to].cy }];
}

function polylineMetrics(pts) {
  const segs = [];
  let total = 0;
  for (let i = 1; i < pts.length; i++) {
    const dx = pts[i].x - pts[i - 1].x;
    const dy = pts[i].y - pts[i - 1].y;
    const len = Math.hypot(dx, dy);
    if (len > 0.5) {
      segs.push({ a: pts[i - 1], b: pts[i], len, start: total, dx, dy });
      total += len;
    }
  }
  return { segs, total: Math.max(1, total) };
}

function samplePolyline(metaPts, frac) {
  const target = Math.max(0, Math.min(1, frac)) * metaPts.total;
  for (const s of metaPts.segs) {
    if (target <= s.start + s.len || s === metaPts.segs[metaPts.segs.length - 1]) {
      const t = Math.max(0, Math.min(1, (target - s.start) / Math.max(1e-6, s.len)));
      return {
        x: s.a.x + s.dx * t,
        y: s.a.y + s.dy * t,
        angle: Math.atan2(s.dy, s.dx),
      };
    }
  }
  const last = metaPts.segs[metaPts.segs.length - 1];
  return last ? { x: last.b.x, y: last.b.y, angle: Math.atan2(last.dy, last.dx) } : { x: 0, y: 0, angle: 0 };
}

function strokePolyline(ctx, pts) {
  if (pts.length < 2) return;
  ctx.beginPath();
  ctx.moveTo(pts[0].x, pts[0].y);
  for (let i = 1; i < pts.length; i++) {
    ctx.lineTo(pts[i].x, pts[i].y);
  }
  ctx.stroke();
}

function drawPartialTrail(ctx, metaPts, fromFrac, toFrac, color, width, alpha) {
  const stepsN = 18;
  ctx.save();
  ctx.strokeStyle = color;
  ctx.lineCap = 'round';
  ctx.lineJoin = 'round';
  for (let i = 0; i < stepsN; i++) {
    const f0 = fromFrac + ((toFrac - fromFrac) * i) / stepsN;
    const f1 = fromFrac + ((toFrac - fromFrac) * (i + 1)) / stepsN;
    const p0 = samplePolyline(metaPts, f0);
    const p1 = samplePolyline(metaPts, f1);
    const fade = (i + 1) / stepsN;
    ctx.globalAlpha = alpha * fade * fade;
    ctx.lineWidth = width * (0.45 + 0.65 * fade);
    ctx.beginPath();
    ctx.moveTo(p0.x, p0.y);
    ctx.lineTo(p1.x, p1.y);
    ctx.stroke();
  }
  ctx.restore();
}

function drawPacketPill(ctx, x, y, label, color, scale = 1, alpha = 1) {
  if (alpha <= 0.02) return;
  ctx.save();
  ctx.globalAlpha = alpha;
  ctx.translate(x, y);
  ctx.scale(scale, scale);

  // Soft outer radiant halo (restrained & airy)
  const rg = ctx.createRadialGradient(0, 0, 2, 0, 0, 16);
  rg.addColorStop(0, color + '36');
  rg.addColorStop(1, color + '00');
  ctx.fillStyle = rg;
  ctx.beginPath();
  ctx.arc(0, 0, 16, 0, Math.PI * 2);
  ctx.fill();

  // Sleek translucent-white Google pill with tinted hairline border
  ctx.font = '600 9.2px Inter, "PingFang SC", "Microsoft YaHei", sans-serif';
  const tw = ctx.measureText(label).width;
  const pw = Math.max(32, tw + 17);
  const ph = 17;

  ctx.shadowColor = color + '2e';
  ctx.shadowBlur = 7;
  ctx.shadowOffsetY = 1.5;
  ctx.fillStyle = 'rgba(255, 255, 255, 0.94)';
  roundRect(ctx, -pw / 2, -ph / 2, pw, ph, 8.5);
  ctx.fill();

  ctx.shadowBlur = 0;
  ctx.shadowOffsetY = 0;
  ctx.strokeStyle = color;
  ctx.lineWidth = 1.25;
  roundRect(ctx, -pw / 2, -ph / 2, pw, ph, 8.5);
  ctx.stroke();

  // Glowing packet orb dot
  ctx.fillStyle = color;
  ctx.beginPath();
  ctx.arc(-pw / 2 + 7.5, 0, 2.5, 0, Math.PI * 2);
  ctx.fill();

  // Crisp label
  ctx.fillStyle = '#172033';
  ctx.textBaseline = 'middle';
  ctx.textAlign = 'left';
  ctx.fillText(label, -pw / 2 + 13.5, 0.5);
  ctx.restore();
}

function drawArrowHead(ctx, x, y, angle, color, alpha = 0.8) {
  ctx.save();
  ctx.translate(x, y);
  ctx.rotate(angle);
  ctx.globalAlpha = alpha;
  ctx.fillStyle = color;
  ctx.beginPath();
  ctx.moveTo(0, 0);
  ctx.lineTo(-7, -3.5);
  ctx.lineTo(-5.2, 0);
  ctx.lineTo(-7, 3.5);
  ctx.closePath();
  ctx.fill();
  ctx.restore();
}

function drawFlowBusOverlay(dt) {
  const canvas = $('flowBusCanvas');
  if (!canvas) return;
  const rects = getStageNodeRects();
  if (!rects) return;

  const { ctx, w, h } = setupCanvas(canvas, rects.stageH);
  ctx.clearRect(0, 0, w, h);

  flowAnim.ambient += dt;
  if (flowAnim.plan) {
    flowAnim.elapsed = Math.min(flowAnim.duration, flowAnim.elapsed + dt);
  }

  // 1. Draw whisper-soft architectural blueprint buses (6 primary clean hardware links)
  const activePairs = new Set();
  for (const h of (flowAnim.plan?.hops || [])) {
    if (!h.self) {
      activePairs.add(`${h.from}-${h.to}`);
      activePairs.add(`${h.to}-${h.from}`);
    }
  }
  const blueprintLinks = [
    ['proc', 'cpu', '调度'],
    ['cpu', 'vga', '显存/IRQ'],
    ['proc', 'mmu', '页表'],
    ['cpu', 'mmu', 'VA/CSR'],
    ['mmu', 'ram', 'PA'],
    ['mmu', 'buf', '缺页/IO'],
    ['ram', 'buf', '4KiB'],
    ['buf', 'disk', 'AHCI'],
  ];
  ctx.save();
  for (const [a, b, tag] of blueprintLinks) {
    const pts = getBusPolyline(a, b, rects);
    ctx.strokeStyle = 'rgba(148, 163, 184, 0.17)';
    ctx.lineWidth = 1.15;
    strokePolyline(ctx, pts);
    ctx.fillStyle = 'rgba(148, 163, 184, 0.32)';
    for (const p of [pts[0], pts[pts.length - 1]]) {
      ctx.beginPath();
      ctx.arc(p.x, p.y, 1.8, 0, Math.PI * 2);
      ctx.fill();
    }
    if (!activePairs.has(`${a}-${b}`)) {
      const mid = samplePolyline(polylineMetrics(pts), 0.5);
      ctx.font = '600 8.2px Inter, "PingFang SC", sans-serif';
      ctx.fillStyle = 'rgba(127, 141, 168, 0.48)';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      const offY = Math.abs(pts[0].y - pts[pts.length - 1].y) < 4 ? -9 : 0;
      const offX = Math.abs(pts[0].x - pts[pts.length - 1].x) < 4 ? 17 : 0;
      ctx.fillText(tag, mid.x + offX, mid.y + offY);
    }
  }
  ctx.restore();

  // 2. Choreographed, calm single-focus packets:
  //    - Card-to-card outer corridor: crisp smooth arc + sleek pill label
  //    - Inside-card lead-in / landing: whisper-soft translucent hairline + tiny gentle orb (never clutters card text!)
  //    - Completed hops fade gracefully to faint outer traces; upcoming hops stay hidden until their turn.
  const plan = flowAnim.plan;
  if (!plan || !plan.hops.length) return;
  const n = plan.hops.length;
  const prog = flowAnim.duration > 0 ? Math.min(1, flowAnim.elapsed / flowAnim.duration) : 1;
  const hopEls = $('flowHopsList')?.querySelectorAll('.flow-hop-item') || [];

  for (let i = 0; i < n; i++) {
    const hop = plan.hops[i];
    const t0 = i / n;
    const t1 = (i + 1) / n;
    const localRaw = (prog - t0) / Math.max(1e-5, t1 - t0);
    const localT = Math.max(0, Math.min(1, localRaw));
    const isActive = localRaw >= 0 && localRaw < 1;
    const isDone = localRaw >= 1;

    // Sync bottom hop list highlight
    if (hopEls[i]) {
      hopEls[i].classList.toggle('is-now', isActive);
      hopEls[i].classList.toggle('is-done', isDone);
    }

    // Handle self-node pulse (boot / excp_init / panic)
    if (hop.self) {
      const r = rects[hop.from];
      if (!r) continue;
      if (isDone && !hop.arrived) {
        hop.arrived = true;
        triggerNodeArrival(hop.to, hop);
      }
      const pulseR = 14 + ((flowAnim.ambient * 20) % 26);
      const pulseAlpha = Math.max(0, 1 - (pulseR - 14) / 26) * 0.28;
      ctx.save();
      ctx.strokeStyle = hop.color;
      ctx.globalAlpha = pulseAlpha;
      ctx.lineWidth = 1.6;
      roundRect(ctx, r.l - (pulseR - 14) * 0.2, r.t - (pulseR - 14) * 0.2, r.w + (pulseR - 14) * 0.4, r.h + (pulseR - 14) * 0.4, 15);
      ctx.stroke();
      ctx.restore();
      continue;
    }

    // Keep upcoming hops hidden so the stage stays calm and uncluttered
    if (localRaw < 0) continue;

    if (!hop._outerPts) {
      const outerPts = getBusPolyline(hop.from, hop.to, rects);
      const innerStart = resolveInternalAnchor(hop.from, flowAnim.stepCtx, 'source');
      const innerEnd = resolveInternalAnchor(hop.to, flowAnim.stepCtx, 'target');
      const exitPt = outerPts[0];
      const entryPt = outerPts[outerPts.length - 1];
      hop._outerPts = outerPts;
      hop._outerPm = polylineMetrics(outerPts);
      hop._innerStartPts = innerStart && Math.hypot(innerStart.x - exitPt.x, innerStart.y - exitPt.y) > 8
        ? [{ x: innerStart.x, y: innerStart.y }, exitPt]
        : null;
      hop._innerStartPm = hop._innerStartPts ? polylineMetrics(hop._innerStartPts) : null;
      hop._innerEndPts = innerEnd && Math.hypot(entryPt.x - innerEnd.x, entryPt.y - innerEnd.y) > 8
        ? [entryPt, { x: innerEnd.x, y: innerEnd.y }]
        : null;
      hop._innerEndPm = hop._innerEndPts ? polylineMetrics(hop._innerEndPts) : null;
      hop._innerEnd = innerEnd;
    }

    const outerPts = hop._outerPts;
    const outerPm = hop._outerPm;
    const entryTip = samplePolyline(outerPm, 0.99);
    const impactPt = hop._innerEnd ? { x: hop._innerEnd.x, y: hop._innerEnd.y } : outerPts[outerPts.length - 1];

    // A. Completed hop: whisper-faint outer corridor trace only (inner-card lines fade out cleanly!)
    if (isDone) {
      if (!hop.arrived) {
        hop.arrived = true;
        triggerNodeArrival(hop.to, hop);
        flowAnim.shockwaves.push({ x: impactPt.x, y: impactPt.y, color: hop.color, t: 0 });
      }
      ctx.save();
      ctx.strokeStyle = hop.color;
      ctx.globalAlpha = 0.2;
      ctx.lineWidth = 1.4;
      ctx.lineCap = 'round';
      strokePolyline(ctx, outerPts);
      ctx.restore();
      drawArrowHead(ctx, entryTip.x, entryTip.y, entryTip.angle, hop.color, 0.38);

      // On the final hop once playback settles, rest one sleek pill gently at the outer corridor midpoint
      if (prog >= 1 && i === n - 1) {
        const mid = samplePolyline(outerPm, 0.5);
        drawPacketPill(ctx, mid.x, mid.y, hop.label, hop.color, 0.88, 0.88);
      }
      continue;
    }

    // B. Active hop: crisp card-to-card outer corridor + whisper-translucent inner-card cues!
    ctx.save();
    ctx.strokeStyle = hop.color;
    ctx.globalAlpha = 0.11;
    ctx.lineWidth = 5.5;
    ctx.lineCap = 'round';
    strokePolyline(ctx, outerPts);

    ctx.globalAlpha = 0.72;
    ctx.lineWidth = 2.0;
    strokePolyline(ctx, outerPts);
    ctx.restore();
    drawArrowHead(ctx, entryTip.x, entryTip.y, entryTip.angle, hop.color, 0.85);

    // Phase timing: [0..0.14] subtle source lift-off | [0.14..0.82] crisp outer corridor | [0.82..1.0] soft inner landing
    const pStart = hop._innerStartPm ? 0.14 : 0;
    const pEnd = hop._innerEndPm ? 0.82 : 1.0;

    if (localT < pStart && hop._innerStartPm) {
      const subU = easeInOutCubic(localT / pStart);
      // Faint translucent lead-in hairline inside source card
      ctx.save();
      ctx.strokeStyle = hop.color;
      ctx.setLineDash([3, 4]);
      ctx.globalAlpha = 0.16;
      ctx.lineWidth = 1.15;
      strokePolyline(ctx, hop._innerStartPts);
      ctx.restore();

      const pt = samplePolyline(hop._innerStartPm, subU);
      ctx.save();
      ctx.fillStyle = hop.color;
      ctx.globalAlpha = 0.42;
      ctx.beginPath();
      ctx.arc(pt.x, pt.y, 3.0, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();
    } else if (localT <= pEnd) {
      const outT = (localT - pStart) / Math.max(1e-5, pEnd - pStart);
      const u = easeInOutCubic(outT);
      drawPartialTrail(ctx, outerPm, Math.max(0, u - 0.36), u, hop.color, 3.2, 0.76);
      const pos = samplePolyline(outerPm, u);
      // Smoothly fade the label pill at corridor ends so it never intrudes on card interiors
      const edgeFade = Math.min(1, outT / 0.14, (1 - outT) / 0.14);
      drawPacketPill(ctx, pos.x, pos.y, hop.label, hop.color, 0.94, 0.94 * edgeFade);
    } else if (hop._innerEndPm) {
      const inT = (localT - pEnd) / Math.max(1e-5, 1 - pEnd);
      const subU = easeInOutCubic(inT);
      // Ultra-soft translucent guide hairline inside destination card
      ctx.save();
      ctx.strokeStyle = hop.color;
      ctx.setLineDash([3, 3]);
      ctx.globalAlpha = 0.22;
      ctx.lineWidth = 1.2;
      strokePolyline(ctx, hop._innerEndPts);
      ctx.restore();

      drawPartialTrail(ctx, hop._innerEndPm, Math.max(0, subU - 0.5), subU, hop.color, 2.0, 0.28);
      const pt = samplePolyline(hop._innerEndPm, subU);
      ctx.save();
      ctx.fillStyle = hop.color;
      ctx.globalAlpha = 0.48;
      ctx.beginPath();
      ctx.arc(pt.x, pt.y, 3.2, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();
    }
  }

  // 3. Draw calm, translucent arrival ripples
  for (let i = flowAnim.shockwaves.length - 1; i >= 0; i--) {
    const sw = flowAnim.shockwaves[i];
    sw.t += dt * 2.1;
    if (sw.t >= 1) { flowAnim.shockwaves.splice(i, 1); continue; }
    ctx.save();
    ctx.strokeStyle = sw.color;
    ctx.globalAlpha = (1 - sw.t) * 0.34;
    ctx.lineWidth = 1.6 * (1 - sw.t * 0.45);
    ctx.beginPath();
    ctx.arc(sw.x, sw.y, 4 + sw.t * 14, 0, Math.PI * 2);
    ctx.stroke();
    ctx.restore();
  }
}

/* ====== 60fps Continuous Canvas Renderer ====== */
function drawCpuRing() {
  const canvas = $('cpuRingCanvas');
  const size = Math.round(canvas.clientWidth || 84);
  const { ctx, w, h } = setupCanvas(canvas, size, size);
  ctx.clearRect(0, 0, w, h);
  const cx = w / 2, cy = h / 2, r = Math.min(w, h) / 2 - 7;

  ctx.lineWidth = 5.5;
  ctx.strokeStyle = '#edf2fa';
  ctx.beginPath();
  ctx.arc(cx, cy, r, 0, Math.PI * 2);
  ctx.stroke();

  const magFrac = Math.min(0.95, Math.max(0.14, Math.log10(Math.max(2, anim.stepDeltaInsns)) / 5.6));
  const start = -Math.PI / 2;
  const end = start + magFrac * Math.PI * 2;
  const g = ctx.createLinearGradient(0, 0, w, h);
  if (anim.stepMode === 'panic') { g.addColorStop(0, '#fb7185'); g.addColorStop(1, '#e11d48'); }
  else if (anim.stepMode === 'irq') { g.addColorStop(0, '#fbbf24'); g.addColorStop(1, '#f97316'); }
  else if (anim.stepMode === 'user') { g.addColorStop(0, '#38bdf8'); g.addColorStop(1, '#3b82f6'); }
  else { g.addColorStop(0, '#a78bfa'); g.addColorStop(1, '#6366f1'); }

  ctx.lineCap = 'round';
  ctx.strokeStyle = g;
  ctx.beginPath();
  ctx.arc(cx, cy, r, start, end);
  ctx.stroke();

  const orbAngle = start + anim.pulse;
  const ox = cx + Math.cos(orbAngle) * r;
  const oy = cy + Math.sin(orbAngle) * r;
  ctx.fillStyle = '#ffffff';
  ctx.beginPath();
  ctx.arc(ox, oy, 3, 0, Math.PI * 2);
  ctx.fill();
  ctx.strokeStyle = anim.stepMode === 'panic' ? '#e11d48' : anim.stepMode === 'user' ? '#3b82f6' : '#7c5dfa';
  ctx.lineWidth = 1.6;
  ctx.stroke();
}

function segColor(seg) {
  if (!seg) return '#dbe4f0';
  if (seg.mode === 'firmware') return '#cbd5e1';
  if (seg.mode === 'user') return '#60a5fa';
  if (seg.category === 'syscall') return '#a78bfa';
  if (seg.category === 'interrupt') return '#fbbf24';
  if (seg.category === 'exception') return '#fb7185';
  if (seg.category === 'boot' || seg.category === 'schedule') return '#38bdf8';
  return '#818cf8';
}

function drawSpacetimeRibbon(canvas, height, fullInteractive = false) {
  const { ctx, w, h } = setupCanvas(canvas, height);
  ctx.clearRect(0, 0, w, h);
  const maxInsn = Math.max(1, Number(events[events.length - 1]?.insn || 1));
  const segs = segments.length ? segments : [];

  const barY = fullInteractive ? 16 : 5;
  const barH = fullInteractive ? h - 34 : h - 10;

  ctx.fillStyle = '#eff4fb';
  roundRect(ctx, 0, barY, w, barH, 6);
  ctx.fill();

  if (fullInteractive) {
    // Global overview view (only inside "全局汇总" drawer)
    const stride = Math.max(1, Math.floor(segs.length / w));
    for (let i = 0; i < segs.length; i += stride) {
      const s = segs[i];
      const x1 = (s.start / maxInsn) * w;
      const x2 = Math.max(x1 + 1.2, (s.end / maxInsn) * w);
      ctx.fillStyle = segColor(s);
      ctx.globalAlpha = x1 <= anim.playFrac * w ? 0.92 : 0.34;
      ctx.fillRect(x1, barY + 2, x2 - x1, barH - 4);
    }
    ctx.globalAlpha = 1;
    const px = anim.playFrac * w;
    ctx.strokeStyle = '#2563eb';
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(px, barY - 2);
    ctx.lineTo(px, barY + barH + 2);
    ctx.stroke();
    ctx.fillStyle = '#64748b';
    ctx.font = '10px Inter, sans-serif';
    ctx.fillText('0', 4, h - 4);
    ctx.fillText(`当前 ${formatInsns(Math.round(anim.insn))} / 总计 ${formatInsns(maxInsn)} 条指令`, Math.max(40, w / 2 - 80), h - 4);
  } else {
    // Local zoomed micro-window centered around CURRENT step (shows what is executing right now!)
    const center = anim.insn;
    const halfWin = Math.max(8000, Math.min(240000, anim.stepDeltaInsns * 2.4));
    const winStart = Math.max(0, center - halfWin * 0.72);
    const winEnd = Math.max(winStart + 2000, winStart + halfWin * 1.44);
    const span = winEnd - winStart;

    // Binary search first segment with s.end >= winStart (O(log N) instead of O(N) every frame!)
    let lo = 0, hi = segs.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (segs[mid].end < winStart) lo = mid + 1;
      else hi = mid;
    }
    for (let i = lo; i < segs.length; i++) {
      const s = segs[i];
      if (s.start > winEnd) break;
      const x1 = Math.max(0, ((s.start - winStart) / span) * w);
      const x2 = Math.min(w, Math.max(x1 + 2, ((s.end - winStart) / span) * w));
      ctx.fillStyle = segColor(s);
      ctx.globalAlpha = s.start <= center ? 0.92 : 0.35;
      ctx.fillRect(x1, barY + 2, x2 - x1, barH - 4);
    }
    ctx.globalAlpha = 1;
    const px = Math.max(4, Math.min(w - 4, ((center - winStart) / span) * w));
    ctx.strokeStyle = '#2563eb';
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(px, barY - 1);
    ctx.lineTo(px, barY + barH + 1);
    ctx.stroke();
  }
}

function drawScrubber() {
  const key = `${position}/${steps.length}`;
  if (key === lastScrubKey) return;
  lastScrubKey = key;
  const canvas = $('scrubberCanvas');
  const { ctx, w, h } = setupCanvas(canvas, 26);
  ctx.clearRect(0, 0, w, h);
  const maxIdx = Math.max(1, steps.length - 1);
  const frac = position / maxIdx;

  // Subtle pastel progress fill
  const g = ctx.createLinearGradient(0, 0, w * frac, 0);
  g.addColorStop(0, '#dbeafe');
  g.addColorStop(0.55, '#e9d5ff');
  g.addColorStop(1, '#a7f3d0');
  ctx.fillStyle = g;
  ctx.fillRect(0, 0, w * frac, h);

  // Scrubber playhead bar
  const x = Math.max(2, Math.min(w - 2, w * frac));
  ctx.fillStyle = '#3b82f6';
  roundRect(ctx, x - 2, 3, 4, h - 6, 2);
  ctx.fill();
}

function drawMemoryLandscape() {
  const canvas = $('memStageCanvas');
  const { ctx, w, h } = setupCanvas(canvas, canvas.clientHeight || 62);
  ctx.clearRect(0, 0, w, h);
  const cols = 48, rows = 8;
  const gap = 1.6;
  const cw = (w - gap * (cols - 1)) / cols;
  const ch = (h - gap * (rows - 1)) / rows;

  for (let i = 0; i < MEM_BUCKETS; i++) {
    // Smooth interpolation
    anim.memUsedRatio[i] += (anim.memTargetUsed[i] - anim.memUsedRatio[i]) * 0.14;
    anim.memSharedRatio[i] += (anim.memTargetShared[i] - anim.memSharedRatio[i]) * 0.14;
    if (anim.memGlow[i] > 0.01) anim.memGlow[i] *= 0.945;
    else anim.memGlow[i] = 0;

    const col = i % cols;
    const row = Math.floor(i / cols);
    const x = col * (cw + gap);
    const y = row * (ch + gap);

    const u = anim.memUsedRatio[i];
    const sh = anim.memSharedRatio[i];
    const gl = anim.memGlow[i];

    if (gl > 0.04) {
      const k = anim.memGlowKind[i];
      ctx.fillStyle = k === 1
        ? `rgba(16, 185, 129, ${(0.35 + gl * 0.65).toFixed(2)})`
        : k === 2
          ? `rgba(124, 93, 250, ${(0.35 + gl * 0.65).toFixed(2)})`
          : `rgba(244, 63, 94, ${(0.25 + gl * 0.65).toFixed(2)})`;
    } else if (sh > 0.05) {
      ctx.fillStyle = `rgba(139, 92, 246, ${(0.32 + sh * 0.52).toFixed(2)})`;
    } else if (u > 0.02) {
      ctx.fillStyle = `rgba(96, 165, 250, ${(0.25 + u * 0.62).toFixed(2)})`;
    } else {
      ctx.fillStyle = '#e9eff8';
    }
    roundRect(ctx, x, y, Math.max(2, cw), Math.max(2, ch), 2.5);
    ctx.fill();
  }
}

let lastFrameTs = 0;
function animateLoop(ts) {
  const dt = Math.min(0.05, (ts - (lastFrameTs || ts)) / 1000);
  lastFrameTs = ts;

  anim.pulse += dt * (playing ? 2.4 : 0.85);
  anim.insn += (anim.targetInsn - anim.insn) * 0.18;
  anim.stepDeltaInsns += (anim.targetStepDelta - anim.stepDeltaInsns) * 0.22;
  anim.playFrac += (anim.targetPlayFrac - anim.playFrac) * 0.16;

  // Smooth single-step instruction cost counter
  $('cpuStepInsns').textContent = '+' + formatInsns(Math.max(1, Math.round(anim.stepDeltaInsns)));

  // Smooth flowing reel scroll
  if (!userBrowsingReel) {
    const vp = $('reelViewport');
    const diff = reelTargetScroll - vp.scrollTop;
    if (Math.abs(diff) > 0.5) vp.scrollTop += diff * 0.15;
  }

  drawCpuRing();
  drawSpacetimeRibbon($('cpuWaveCanvas'), 36, false);
  drawScrubber();
  drawMemoryLandscape();
  drawFlowBusOverlay(dt);
  if (activeInspector === 'overview') {
    drawSpacetimeRibbon($('inspSpacetimeCanvas'), 110, true);
  }

  requestAnimationFrame(animateLoop);
}

/* ====== Click-to-Inspect Pop-Out Drawer ====== */
function openInspector(panelName) {
  if (playing) setPlaying(false);
  activeInspector = panelName;
  const bd = $('inspectorBackdrop');
  bd.classList.add('open');
  bd.setAttribute('aria-hidden', 'false');
  switchInspectorTab(panelName);
}

function closeInspector() {
  activeInspector = null;
  const bd = $('inspectorBackdrop');
  bd.classList.remove('open');
  bd.setAttribute('aria-hidden', 'true');
  hideTip();
}

function switchInspectorTab(panelName) {
  activeInspector = panelName;
  $('inspectorTabs').querySelectorAll('.insp-tab').forEach(b => b.classList.toggle('active', b.dataset.panel === panelName));
  $('inspectorBody').querySelectorAll('.insp-panel').forEach(p => p.classList.toggle('active', p.dataset.panel === panelName));
  renderInspectorPanel(panelName);
}

function renderInspectorPanel(panelName) {
  const info = steps[position] ? getStepInfo(position) : null;
  const pack = steps[position] ? getDiffForStepIndex(position) : null;
  const e = info?.event;
  const snap = pack?.cur;
  const diff = pack?.diff || resourceDiff(null, null);

  if (panelName === 'cpu') renderInspCpu(e);
  else if (panelName === 'process') renderInspProcess(snap, e);
  else if (panelName === 'memory') renderInspMemory(snap, e, diff);
  else if (panelName === 'storage') renderInspStorage(snap, diff);
  else if (panelName === 'source') renderInspSource(e, diff);
  else if (panelName === 'overview') renderInspOverview();
}

function renderInspCpu(e) {
  const an = computeAnalytics();
  const priv = an.privilege || {};
  const tot = Math.max(1, priv.total_insns || (priv.firmware_insns + priv.kernel_insns + priv.user_insns));
  const fwP = ((priv.firmware_insns || 0) / tot) * 100;
  const usP = ((priv.user_insns || 0) / tot) * 100;
  const krP = ((priv.kernel_insns || 0) / tot) * 100;
  $('inspPrivStacked').innerHTML = `
    <div class="insp-bar-seg seg-fw" style="width:${fwP.toFixed(1)}%"></div>
    <div class="insp-bar-seg seg-user" style="width:${usP.toFixed(1)}%"></div>
    <div class="insp-bar-seg seg-kernel" style="width:${krP.toFixed(1)}%"></div>
  `;
  $('inspPrivLegend').innerHTML = `
    <span>固件 <strong>${formatInsns(priv.firmware_insns)}</strong> (${fwP.toFixed(1)}%)</span>
    <span>用户态 PLV3 <strong>${formatInsns(priv.user_insns)}</strong> (${usP.toFixed(1)}%)</span>
    <span>内核态 PLV0 <strong>${formatInsns(priv.kernel_insns)}</strong> (${krP.toFixed(1)}%)</span>
  `;

  $('inspPidPriv').innerHTML = (priv.by_pid || []).map(row => {
    const sum = Math.max(1, (row.user_insns || 0) + (row.kernel_insns || 0));
    const u = ((row.user_insns || 0) / sum) * 100;
    const k = ((row.kernel_insns || 0) / sum) * 100;
    return `
      <div class="pid-priv-row">
        <span class="mono">PID ${row.pid} ${esc(row.program || pidPrograms.get(row.pid) || '')}</span>
        <div class="pid-priv-track">
          <div class="seg-user" style="width:${u.toFixed(1)}%"></div>
          <div class="seg-kernel" style="width:${k.toFixed(1)}%"></div>
        </div>
        <span class="mono" style="text-align:right">U ${u.toFixed(0)}% / K ${k.toFixed(0)}%</span>
      </div>
    `;
  }).join('') || '<div class="va-placeholder">暂无分进程特权态统计</div>';

  const summary = an.syscalls_summary || [];
  const maxTotal = Math.max(1, ...summary.map(s => s.total_cpu_insns || 0));
  $('inspSyscallBars').innerHTML = summary.map(s => `
    <div class="sc-bar-row ${syscallFilter === s.name ? 'selected' : ''}" data-sc="${esc(s.name)}">
      <span class="mono">${esc(s.name)}</span>
      <div class="sc-bar-track"><div class="sc-bar-fill" style="width:${Math.max(4, (s.total_cpu_insns / maxTotal) * 100).toFixed(1)}%"></div></div>
      <span class="mono" style="text-align:right">${s.count}× · avg ${formatInsns(Math.round(s.avg_cpu_insns))}</span>
    </div>
  `).join('') || '<div class="va-placeholder">尚无系统调用记录</div>';
  $('inspSyscallBars').querySelectorAll('.sc-bar-row').forEach(r => {
    r.addEventListener('click', () => {
      syscallFilter = syscallFilter === r.dataset.sc ? '' : r.dataset.sc;
      renderInspCpu(e);
    });
  });

  const rawIrq = an.interrupts;
  let irqList = [];
  if (Array.isArray(rawIrq)) {
    irqList = rawIrq;
  } else if (rawIrq && typeof rawIrq === 'object') {
    const bySeg = rawIrq.by_segment || {};
    const evCnt = rawIrq.event_counts || {};
    const merged = new Map();
    for (const [k, v] of Object.entries(evCnt)) merged.set(k, { name: k, count: Number(v || 0), insns: 0 });
    for (const [k, v] of Object.entries(bySeg)) {
      const prev = merged.get(k) || { name: k, count: 0, insns: 0 };
      merged.set(k, { name: k, count: Math.max(prev.count, Number(v?.count || 0)), insns: Number(v?.insns || 0) });
    }
    irqList = [...merged.values()].filter(x => x.count > 0).sort((a, b) => b.count - a.count);
  }
  $('inspIrqPills').innerHTML = irqList.map(it => `<span class="irq-pill">${esc(it.name)} ×${it.count}${it.insns ? ' · ' + formatInsns(it.insns) : ''}</span>`).join('') || '<span class="va-placeholder">无中断记录</span>';

  const regs = e?.regs || {};
  const entries = Object.entries(regs);
  $('inspRegsGrid').innerHTML = entries.length
    ? entries.slice(0, 18).map(([k, v]) => {
        const ch = lastRegValues[k] !== undefined && lastRegValues[k] !== v;
        return `<div class="reg-cell ${ch ? 'changed' : ''}"><span class="reg-k">${esc(k)}</span><span>${esc(v)}</span></div>`;
      }).join('')
    : '<div class="va-placeholder">当前步骤未附带完整寄存器快照</div>';
  lastRegValues = { ...regs };

  const invs = (an.syscall_invocations || []).filter(iv => !syscallFilter || iv.name === syscallFilter);
  $('inspSyscallClear').style.display = syscallFilter ? 'inline-block' : 'none';
  $('inspSyscallList').innerHTML = invs.slice(0, 80).map(iv => `
    <div class="list-row" data-seq="${iv.seq}">
      <span class="mono"><strong>${esc(iv.name)}</strong> · PID ${iv.pid ?? '—'} ${iv.call_text ? '"' + esc(iv.call_text.slice(0, 22)) + '"' : ''}</span>
      <span class="mono">${formatInsns(iv.cpu_insns)} 指令${iv.blocked_insns ? ' (阻塞 ' + formatInsns(iv.blocked_insns) + ')' : ''}</span>
    </div>
  `).join('') || '<div class="va-placeholder">暂无调用明细</div>';
  $('inspSyscallList').querySelectorAll('.list-row').forEach(row => {
    row.addEventListener('click', () => {
      const seq = Number(row.dataset.seq);
      const sIdx = steps.findIndex(s => events[s.last]?.seq >= seq);
      if (sIdx >= 0) { closeInspector(); goToStep(sIdx); }
    });
  });
}

function renderInspProcess(snap, e) {
  const procs = snap?.processes || [];
  const treeWrap = $('inspProcTree');
  if (!procs.length) {
    treeWrap.innerHTML = '<div class="va-placeholder">当前时刻尚未创建进程</div>';
    $('inspPcbGrid').innerHTML = '';
    return;
  }
  // Simple clean layered SVG tree
  const byPid = new Map(procs.map(p => [p.pid, p]));
  const depthOf = p => {
    let d = 0, cur = p;
    while (cur && cur.father_pid !== null && cur.father_pid !== undefined && byPid.has(cur.father_pid) && d < 8) {
      cur = byPid.get(cur.father_pid);
      d++;
    }
    return d;
  };
  const levels = new Map();
  for (const p of procs) {
    const d = depthOf(p);
    if (!levels.has(d)) levels.set(d, []);
    levels.get(d).push(p);
  }
  const pos = new Map();
  const maxPerLvl = Math.max(1, ...[...levels.values()].map(a => a.length));
  const svgW = Math.max(640, maxPerLvl * 165);
  const svgH = Math.max(170, levels.size * 86 + 30);
  for (const [lvl, arr] of levels.entries()) {
    arr.forEach((p, idx) => {
      const x = ((idx + 1) / (arr.length + 1)) * svgW;
      const y = 42 + lvl * 80;
      pos.set(p.pid, { x, y, p });
    });
  }
  let linesSvg = '';
  for (const p of procs) {
    if (p.father_pid !== null && p.father_pid !== undefined && pos.has(p.father_pid)) {
      const a = pos.get(p.father_pid), b = pos.get(p.pid);
      linesSvg += `<path d="M ${a.x} ${a.y + 22} C ${a.x} ${(a.y + b.y) / 2}, ${b.x} ${(a.y + b.y) / 2}, ${b.x} ${b.y - 22}" fill="none" stroke="#93c5fd" stroke-width="2"/>`;
    }
  }
  let nodesSvg = '';
  for (const [pid, { x, y, p }] of pos.entries()) {
    const active = pid === (snap.current_pid ?? e?.pid);
    const prog = p.program || pidPrograms.get(pid) || (pid === 0 ? 'proc0' : 'user');
    nodesSvg += `
      <g class="tree-node" data-pid="${pid}" style="cursor:pointer">
        <rect x="${x - 62}" y="${y - 22}" width="124" height="44" rx="12" fill="${active ? '#e7f2ff' : '#ffffff'}" stroke="${active ? '#3b82f6' : '#cbd5e1'}" stroke-width="${active ? 2 : 1.2}"/>
        <text x="${x}" y="${y - 3}" text-anchor="middle" font-size="11.5" font-weight="700" fill="#172033">PID ${pid} · ${esc(prog)}</text>
        <text x="${x}" y="${y + 13}" text-anchor="middle" font-size="10" fill="#4a5875">${PROC_STATE[p.state]?.[0] || '未知'} · 片 ${p.counter ?? 0}</text>
      </g>
    `;
  }
  treeWrap.innerHTML = `<svg width="100%" viewBox="0 0 ${svgW} ${svgH}">${linesSvg}${nodesSvg}</svg>`;
  treeWrap.querySelectorAll('.tree-node').forEach(g => {
    g.addEventListener('click', () => {
      $('pidSelect').value = g.dataset.pid;
      closeInspector();
      rebuildSteps();
    });
  });

  $('inspPcbGrid').innerHTML = procs.map(p => {
    const prog = p.program || pidPrograms.get(p.pid) || (p.pid === 0 ? 'proc0' : 'user');
    return `
      <div class="pcb-card">
        <div class="pc-row">
          <strong>PID ${p.pid} · ${esc(prog)}</strong>
          <span class="sc-pid">${PROC_STATE[p.state]?.[0] || '未知'}</span>
        </div>
        <div class="mono" style="font-size:10.5px;color:#4a5875">PPID: ${p.father_pid ?? '—'} · 时间片: ${p.counter ?? 0}</div>
        <div class="mono" style="font-size:10.5px;color:#4a5875">页目录: ${esc(p.page_directory || '—')}</div>
        <div style="font-size:10.5px;color:#4a5875">页表映射: ${(p.mappings || []).length} 页 · 打开 FD: ${(p.fds || []).length}</div>
      </div>
    `;
  }).join('');
}

function renderInspMemory(snap, e, diff) {
  const bytes = bytesFromBase64(snap?.page_refs_b64);
  const canvas = $('inspMemFullCanvas');
  const { ctx, w, h } = setupCanvas(canvas, 220);
  ctx.clearRect(0, 0, w, h);

  if (!bytes || snap?.memory_ready === false) {
    ctx.fillStyle = '#64748b';
    ctx.font = '12px Inter, sans-serif';
    ctx.fillText('物理内存尚未初始化完成', 16, 36);
    $('inspVaGrid').innerHTML = '';
    return;
  }

  // Draw dense 256 x 128 map of all 32,768 pages (or exact grid for bytes.length)
  const cols = 256;
  const rows = Math.ceil(bytes.length / cols);
  const cw = w / cols;
  const ch = h / rows;
  const allocSet = new Set(diff.allocated);
  const relSet = new Set(diff.released);

  ctx.fillStyle = '#eef3fa';
  ctx.fillRect(0, 0, w, h);
  const dotW = Math.max(2.6, cw);
  const dotH = Math.max(3.2, ch);
  for (let i = 0; i < bytes.length; i++) {
    const v = bytes[i];
    if (!v && !relSet.has(i)) continue;
    const col = i % cols;
    const row = Math.floor(i / cols);
    if (allocSet.has(i)) ctx.fillStyle = '#10b981';
    else if (relSet.has(i)) ctx.fillStyle = '#f43f5e';
    else if (v > 1) ctx.fillStyle = '#8b5cf6';
    else ctx.fillStyle = '#4f8df7';
    ctx.fillRect(col * cw, row * ch, dotW, dotH);
  }
  anim.lastFullMemMeta = { bytes, cols, rows, w, h };

  // VA -> PTE -> PA per-PID tabs & cards
  const procs = (snap.processes || []).filter(p => p.mappings?.length);
  if (!procs.length) {
    $('inspVaPidTabs').innerHTML = '';
    $('inspVaGrid').innerHTML = '<div class="va-placeholder">当前尚无用户态虚拟页表映射</div>';
    return;
  }
  if (!procs.some(p => p.pid === selectedVaPid)) {
    selectedVaPid = (procs.find(p => p.pid === (e?.pid ?? snap.current_pid)) || procs[0]).pid;
  }
  $('inspVaPidTabs').innerHTML = procs.map(p => `
    <button class="chap-pill ${p.pid === selectedVaPid ? 'active' : ''}" data-vpid="${p.pid}">PID ${p.pid} (${p.mappings.length}页)</button>
  `).join('');
  $('inspVaPidTabs').querySelectorAll('button').forEach(b => {
    b.addEventListener('click', () => {
      selectedVaPid = Number(b.dataset.vpid);
      renderInspMemory(snap, e, diff);
    });
  });

  const target = procs.find(p => p.pid === selectedVaPid) || procs[0];
  $('inspVaGrid').innerHTML = target.mappings.map(m => {
    const f = decodePteFlags(m.flags || 0);
    const paNum = parseInt(m.pa, 16);
    const pIdx = Number.isFinite(paNum) ? Math.floor(paNum / 4096) : -1;
    const ref = pIdx >= 0 && pIdx < bytes.length ? bytes[pIdx] : 1;
    return `
      <div class="va-detail-card ${f.isCow ? 'is-cow' : ''}">
        <div class="pc-row">
          <span class="mono"><strong>VA ${esc(m.va)}</strong> → <strong>PA ${esc(m.pa)}</strong></span>
          <span class="pte-tag ${f.isCow ? 'cow' : 'rw'}">${f.isCow ? 'COW 只读' : (f.writable ? 'RW 可写' : 'RO')}</span>
        </div>
        <div class="mono" style="color:#4a5875">PLV${f.plv} · V=${f.valid ? 1 : 0} · D=${f.writable ? 1 : 0} · 物理页引用 ref=${ref}</div>
      </div>
    `;
  }).join('');
}

function renderInspStorage(snap, diff) {
  const list = snap?.buffers || [];
  const bufOk = Boolean(snapSummary(snap).buffers);
  $('inspBufDetail').innerHTML = Array.from({ length: 16 }, (_, i) => {
    const b = list[i];
    const occ = bufOk && b && b.blocknr >= 0;
    return `
      <div class="buf-detail-tile ${occ ? 'occupied' : ''}">
        <div class="mono"><strong>槽 #${i}</strong> ${occ ? '· 扇区 ' + b.blocknr : '· 空闲'}</div>
        <div class="mono" style="font-size:9.5px;color:#4a5875">${esc(b?.data || '—')}</div>
      </div>
    `;
  }).join('');

  // Full disk bitmap
  const canvas = $('inspDiskFullCanvas');
  const { ctx, w, h } = setupCanvas(canvas, 72);
  ctx.clearRect(0, 0, w, h);
  const bytes = bytesFromBase64(snap?.block_map_b64);
  if (bytes && snap?.filesystem_ready !== false) {
    const total = Math.min(bytes.length * 8, 512);
    const cols = 64, rows = Math.ceil(total / cols);
    const cw = w / cols, ch = h / rows;
    const allocSet = new Set(diff.diskAllocated);
    for (let i = 0; i < total; i++) {
      const used = (bytes[i >> 3] >> (i % 8)) & 1;
      const x = (i % cols) * cw, y = Math.floor(i / cols) * ch;
      ctx.fillStyle = used ? (allocSet.has(i) ? '#10b981' : '#f59e0b') : '#e9eff8';
      ctx.fillRect(x + 1, y + 1, Math.max(2, cw - 2), Math.max(2, ch - 2));
    }
  }

  const files = snap?.filesystem_ready !== false ? (snap?.files || []) : [];
  $('inspFilesList').innerHTML = files.map(f => `
    <div class="list-row">
      <span class="mono"><strong>${esc(f.name)}</strong> (inode ${f.inode ?? '—'})</span>
      <span class="mono">${f.size} 字节</span>
    </div>
  `).join('') || '<div class="va-placeholder">尚未挂载 xtfs 文件系统</div>';

  const fds = [];
  for (const p of snap?.processes || []) {
    for (const fd of p.fds || []) fds.push({ pid: p.pid, ...fd });
  }
  $('inspFdsList').innerHTML = fds.map(f => `
    <div class="list-row">
      <span class="mono">PID ${f.pid} · FD ${f.fd} → ${esc(f.name || '—')}</span>
      <span class="mono">offset ${f.offset ?? 0}</span>
    </div>
  `).join('');

  $('inspDiskReqs').innerHTML = diskEvents.slice(0, 80).map(item => `
    <div class="list-row" data-ev="${item.index}">
      <span class="mono"><strong>${esc(callName(item.event, meta) || item.event.symbol || item.event.kind)}</strong> · PID ${item.event.pid ?? '—'}</span>
      <span class="mono">${formatInsns(item.event.insn)}</span>
    </div>
  `).join('') || '<div class="va-placeholder">暂无磁盘缓冲/AHCI 请求</div>';
  $('inspDiskReqs').querySelectorAll('.list-row').forEach(r => {
    r.addEventListener('click', () => {
      const evIdx = Number(r.dataset.ev);
      const sIdx = steps.findIndex(s => s.last >= evIdx);
      if (sIdx >= 0) { closeInspector(); goToStep(sIdx); }
    });
  });

  $('liveTermBar').style.display = isLive ? 'flex' : 'none';
}

function renderInspSource(e, diff) {
  const desc = describeEvent(e, meta);
  const srcFile = e?.src_file || (e?.src ? e.src.split(':')[0] : '');
  const srcLine = Number(e?.src_line || (e?.src ? e.src.split(':')[1] : 0));
  $('inspSourceTitle').textContent = srcFile ? `DWARF 源码 · ${srcFile}` : 'DWARF 内核源码定位';
  $('inspPcTag').textContent = e?.pc ? `PC ${e.pc} · 指令 #${formatInsns(e.insn)}` : '';

  const box = $('inspCodeBox');
  const raw = srcFile && meta.sources?.[srcFile];
  if (raw) {
    const lines = raw.split('\n');
    const isPanic = e?.kind === 'kernel.panic';
    box.innerHTML = lines.map((ln, idx) => {
      const n = idx + 1;
      const cls = n === srcLine ? (isPanic ? 'panic' : 'active') : '';
      return `<div class="code-line ${cls}" id="codeLn_${n}"><span class="code-ln">${n}</span><span>${esc(ln)}</span></div>`;
    }).join('');
    const targetLn = $(`codeLn_${srcLine}`);
    if (targetLn) targetLn.scrollIntoView({ block: 'center' });
  } else {
    box.innerHTML = `<div style="padding:14px;color:#64748b">该步骤（${esc(e?.symbol || e?.kind || '—')}）暂无嵌入的 C 源码行信息，PC = ${esc(e?.pc || '—')}</div>`;
  }

  const bodyClean = (desc.body || '—').replace(/。，/g, '，');
  $('inspStepExplain').innerHTML = `<strong>${esc(desc.title)}</strong><div style="margin-top:4px;color:#4a5875">${esc(bodyClean)}</div>`;

  const cards = [];
  if (diff.allocated.length) cards.push(`<strong>新分配物理页 (+${diff.allocated.length})</strong>：页号 ${diff.allocated.slice(0, 12).join(', ')}${diff.allocated.length > 12 ? ' ...' : ''}`);
  if (diff.released.length) cards.push(`<strong>回收物理页 (-${diff.released.length})</strong>：页号 ${diff.released.slice(0, 12).join(', ')}`);
  if (diff.references.length) cards.push(`<strong>物理页引用计数变化 (${diff.references.length} 页)</strong>：${diff.references.slice(0, 8).map(r => `#${r.page} (${r.from}→${r.to})`).join(' · ')}`);
  if (diff.remapped.length) cards.push(`<strong>COW / 页表重映射</strong>：${diff.remapped.map(m => `PID ${m.pid} VA ${m.va}: ${m.before} → ${m.pa}`).join(' ; ')}`);
  if (diff.newProcesses.length) cards.push(`<strong>新创建进程</strong>：${diff.newProcesses.map(p => `PID ${p.pid} (父 PID ${p.father_pid ?? '—'})`).join(', ')}`);
  if (diff.states.length) cards.push(`<strong>进程状态迁移</strong>：${diff.states.map(s => `PID ${s.pid}: ${PROC_STATE[s.from]?.[0] || s.from} → ${PROC_STATE[s.to]?.[0] || s.to}`).join(' ; ')}`);
  if (diff.buffersChanged.length) cards.push(`<strong>磁盘缓冲槽变动</strong>：${diff.buffersChanged.map(b => `槽 #${b.slot} (${b.from}→${b.to})`).join(' · ')}`);
  if (diff.diskAllocated.length) cards.push(`<strong>新分配 xtfs 磁盘块</strong>：${diff.diskAllocated.slice(0, 12).join(', ')}`);
  if (diff.newFiles.length) cards.push(`<strong>新建 xtfs 文件</strong>：${diff.newFiles.map(f => f.name).join(', ')}`);
  $('inspDiffCards').innerHTML = cards.length
    ? cards.map(c => `<div class="diff-card">${c}</div>`).join('')
    : '<div class="diff-card" style="color:#64748b">本步未引起物理页、进程表或磁盘缓冲的离散结构变化（主要为指令执行或寄存器/特权级流转）。</div>';
}

function renderInspOverview() {
  drawSpacetimeRibbon($('inspSpacetimeCanvas'), 110, true);
  const an = computeAnalytics();
  $('inspBootList').innerHTML = (an.boot_phases || []).map(b => `
    <div class="list-row" data-insn="${b.insn}">
      <span class="mono"><strong>${esc(b.symbol || b.label)}</strong></span>
      <span class="mono">${formatInsns(b.insn)} 指令</span>
    </div>
  `).join('') || '<div class="va-placeholder">无开机阶段记录</div>';
  $('inspBootList').querySelectorAll('.list-row').forEach(r => {
    r.addEventListener('click', () => {
      const ins = Number(r.dataset.insn);
      const sIdx = steps.findIndex(s => Number(events[s.last]?.insn || 0) >= ins);
      if (sIdx >= 0) { closeInspector(); goToStep(sIdx); }
    });
  });
  renderInspEventSearch();
}

function renderInspEventSearch() {
  const q = ($('inspEventSearch').value || '').trim().toLowerCase();
  const matched = [];
  for (let i = 0; i < steps.length && matched.length < 120; i++) {
    const e = events[steps[i].last];
    const desc = describeEvent(e, meta);
    const hay = `${desc.title} ${e.symbol || ''} ${e.src || ''} ${callName(e, meta)}`.toLowerCase();
    if (!q || hay.includes(q)) matched.push({ i, e, desc });
  }
  $('inspEventList').innerHTML = matched.map(m => `
    <div class="list-row" data-step="${m.i}">
      <span><strong>#${m.i + 1}</strong> ${esc(m.desc.title)}</span>
      <span class="mono">${formatInsns(m.e.insn)}</span>
    </div>
  `).join('') || '<div class="va-placeholder">没有匹配的执行步骤</div>';
  $('inspEventList').querySelectorAll('.list-row').forEach(r => {
    r.addEventListener('click', () => {
      closeInspector();
      goToStep(Number(r.dataset.step));
    });
  });
}

/* ====== Constant-Hop-Pace Playback Engine ====== */
function scheduleNextTick() {
  clearTimeout(playTimer);
  if (!playing) return;
  if (playStopAt !== null && position >= playStopAt) {
    playStopAt = null;
    customStepMs = null;
    setPlaying(false);
    return;
  }
  // Always let the CURRENT step finish every single hop at a uniform readable pace,
  // then hold briefly (shorter in L2/L3 so consecutive sub-calls flow continuously like a single movie!).
  const remainingSec = Math.max(0, flowAnim.duration - flowAnim.elapsed);
  const settleBase = playDepth === 1 ? STEP_SETTLE_MS : 140;
  const holdMs = Math.round(settleBase / Math.max(0.25, playSpeed));
  const delay = Math.max(120, Math.round(remainingSec * 1000) + holdMs);
  playTimer = setTimeout(() => {
    if (!playing) return;
    if (position < steps.length - 1 && (playStopAt === null || position < playStopAt)) {
      goToStep(position + 1, false);
      if (playStopAt !== null && position >= playStopAt) {
        playStopAt = null;
        customStepMs = null;
        setPlaying(false);
      } else {
        scheduleNextTick();
      }
    } else {
      playStopAt = null;
      customStepMs = null;
      setPlaying(false);
    }
  }, delay);
}

function setPlaying(on, stopAt = null, stepMs = null) {
  playing = on;
  playStopAt = on ? stopAt : null;
  customStepMs = on ? stepMs : null;
  const btn = $('btnPlay');
  btn.classList.toggle('playing', on);
  $('playIcon').textContent = on ? '❚❚' : '▶';
  $('playLabel').textContent = on ? '暂停' : '播放';
  if (on) {
    userBrowsingReel = false;
    $('btnRecenter').style.display = 'none';
    if (position >= steps.length - 1 && stopAt === null) goToStep(0, true);
    scheduleNextTick();
  } else {
    clearTimeout(playTimer);
  }
}

/* ====== Live Mode Polling ====== */
async function pollLive() {
  if (!isLive) return;
  try {
    const lastSeq = events.length ? events[events.length - 1].seq : 0;
    const res = await fetch(`/api/state?after=${lastSeq}&after_snapshot=${snapshotCount}&after_segment=${segmentCount}`);
    if (res.ok) {
      const data = await res.json();
      if (data.meta) meta = { ...meta, ...data.meta };
      if (data.snapshots?.length) { snapshots.push(...data.snapshots); snapshotCount = data.snapshot_count; }
      if (data.segments?.length) { segments.push(...data.segments); segmentCount = data.segment_count; }
      if (data.events?.length) {
        events.push(...data.events);
        rebuildIndexes();
        const prevLen = steps.length;
        rebuildSteps(following ? events.length - 1 : (steps[position]?.last ?? 0));
        if (following && steps.length > prevLen) goToStep(steps.length - 1);
      }
    }
  } catch (_) {}
  setTimeout(pollLive, 650);
}

function pollLiveScreen() {
  if (!isLive) return;
  const url = `/screen.png?t=${Date.now()}`;
  $('vgaMiniImg').src = url;
  $('vgaLargeImg').src = url;
  setTimeout(pollLiveScreen, 1200);
}

/* ====== Event Wiring ====== */
function bindEvents() {
  $('btnPlay').addEventListener('click', () => setPlaying(!playing));
  $('btnReset').addEventListener('click', () => { setPlaying(false); userBrowsingReel = false; goToStep(0); });
  $('btnPrev').addEventListener('click', () => { setPlaying(false); userBrowsingReel = false; goToStep(position - 1); });
  $('btnNext').addEventListener('click', () => { setPlaying(false); userBrowsingReel = false; goToStep(position + 1); });

  $('speedGroup').querySelectorAll('.speed-btn').forEach(b => {
    b.addEventListener('click', () => {
      playSpeed = Number(b.dataset.speed) || 1;
      $('speedGroup').querySelectorAll('.speed-btn').forEach(x => x.classList.toggle('active', x === b));
      if (playing) scheduleNextTick();
    });
  });

  $('pidSelect').addEventListener('change', () => { setPlaying(false); rebuildSteps(); });
  $('granularityToggle').querySelectorAll('.seg-btn').forEach(b => {
    b.addEventListener('click', () => {
      const wasPlaying = playing;
      if (wasPlaying) setPlaying(false);
      playDepth = Number(b.dataset.depth) || 1;
      $('granularityToggle').querySelectorAll('.seg-btn').forEach(x => x.classList.toggle('active', x === b));
      const curEv = steps[position]?.last ?? 0;
      rebuildSteps(curEv);
      if (wasPlaying) setPlaying(true);
    });
  });

  // Scrubber click & drag
  const scrubTo = ev => {
    const r = $('scrubberWrap').getBoundingClientRect();
    const frac = Math.max(0, Math.min(1, (ev.clientX - r.left) / r.width));
    userBrowsingReel = false;
    goToStep(Math.round(frac * Math.max(0, steps.length - 1)));
  };
  let scrubbing = false;
  $('scrubberWrap').addEventListener('mousedown', ev => { scrubbing = true; setPlaying(false); scrubTo(ev); });
  window.addEventListener('mousemove', ev => { if (scrubbing) scrubTo(ev); });
  window.addEventListener('mouseup', () => { scrubbing = false; });

  // Left reel wheel & manual scroll -> pause auto-centering and slide the virtualized window smoothly!
  $('reelViewport').addEventListener('wheel', () => {
    userBrowsingReel = true;
    $('btnRecenter').style.display = 'inline-block';
  }, { passive: true });
  $('reelViewport').addEventListener('scroll', () => {
    if (!userBrowsingReel || steps.length <= 80) return;
    const estIdx = Math.max(0, Math.min(steps.length - 1, Math.round($('reelViewport').scrollTop / REEL_EST_CARD_H)));
    if (estIdx < reelWinStart + 6 || estIdx > reelWinEnd - 8) {
      renderReelWindow(estIdx, false);
      updateReelVisualState(true);
    }
  }, { passive: true });
  $('btnRecenter').addEventListener('click', () => {
    userBrowsingReel = false;
    $('btnRecenter').style.display = 'none';
    updateReelVisualState(false);
  });

  // Boot hardware nodes jump to corresponding init phase
  $('bootRail').querySelectorAll('.boot-node').forEach(node => {
    node.addEventListener('click', () => {
      const map = { fw: '_start', mem: 'mem_init', con: 'con_init', disk: 'disk_init', excp: 'excp_init', proc: 'process_init' };
      const sym = map[node.dataset.hw];
      const idx = steps.findIndex(s => events[s.last]?.symbol === sym);
      if (idx >= 0) { setPlaying(false); userBrowsingReel = false; goToStep(idx); }
    });
  });

  // Click any hardware node or source ticker -> pop out detail inspector!
  document.querySelectorAll('[data-inspect]').forEach(el => {
    el.addEventListener('click', () => openInspector(el.dataset.inspect));
  });
  // Click live flow cue card -> smoothly replay current step's data-flow animation!
  $('flowCueCard')?.addEventListener('click', () => {
    if (flowAnim.plan) startStepFlow(flowAnim.plan, false, flowAnim.stepCtx);
  });
  $('btnOpenOverview').addEventListener('click', () => openInspector('overview'));
  $('inspectorClose').addEventListener('click', closeInspector);
  $('inspectorBackdrop').addEventListener('click', ev => { if (ev.target === $('inspectorBackdrop')) closeInspector(); });
  $('inspectorTabs').querySelectorAll('.insp-tab').forEach(b => {
    b.addEventListener('click', () => switchInspectorTab(b.dataset.panel));
  });
  $('inspSyscallClear').addEventListener('click', () => { syscallFilter = ''; renderInspCpu(steps[position] ? events[steps[position].last] : null); });
  $('inspEventSearch').addEventListener('input', renderInspEventSearch);

  // Interactive hover on full 128 MiB memory canvas
  $('inspMemFullCanvas').addEventListener('mousemove', ev => {
    const m = anim.lastFullMemMeta;
    if (!m) return;
    const r = ev.target.getBoundingClientRect();
    const col = Math.floor(((ev.clientX - r.left) / r.width) * m.cols);
    const row = Math.floor(((ev.clientY - r.top) / r.height) * m.rows);
    const idx = row * m.cols + col;
    if (idx < 0 || idx >= m.bytes.length) return;
    const ref = m.bytes[idx];
    const pa = '0x' + (idx * 4096).toString(16).padStart(7, '0');
    const st = ref === 0 ? '空闲' : ref > 1 ? `共享 / COW (ref=${ref})` : '独占已分配 (ref=1)';
    $('inspMemHover').textContent = `物理页 #${idx} · PA ${pa} · 状态：${st}`;
  });

  // Click on full spacetime canvas to jump
  $('inspSpacetimeCanvas').addEventListener('click', ev => {
    const r = ev.target.getBoundingClientRect();
    const frac = Math.max(0, Math.min(1, (ev.clientX - r.left) / r.width));
    const maxInsn = Math.max(1, Number(events[events.length - 1]?.insn || 1));
    const targetInsn = frac * maxInsn;
    const idx = steps.findIndex(s => Number(events[s.last]?.insn || 0) >= targetInsn);
    if (idx >= 0) { closeInspector(); goToStep(idx); }
  });

  // Live terminal commands
  const sendLive = async () => {
    const inp = $('liveInput');
    const txt = inp.value;
    if (!txt) return;
    inp.value = '';
    await fetch('/api/input', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ text: txt + '\n' }) });
  };
  $('liveSendBtn').addEventListener('click', sendLive);
  $('liveInput').addEventListener('keydown', ev => { if (ev.key === 'Enter') sendLive(); });
  $('liveStopBtn').addEventListener('click', () => fetch('/api/stop', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }));

  // Keyboard shortcuts
  window.addEventListener('keydown', ev => {
    if (ev.target.tagName === 'INPUT' || ev.target.tagName === 'SELECT') return;
    if (ev.key === 'Escape') {
      if (activeInspector) { closeInspector(); return; }
      if (isEmbed && window.parent !== window) {
        ev.preventDefault();
        window.parent.postMessage({ type: 'nf-nav', dir: 'escape' }, '*');
      }
      return;
    }
    if (ev.code === 'Space') { ev.preventDefault(); setPlaying(!playing); }
    else if (isEmbed && window.parent !== window && (ev.key === 'ArrowRight' || ev.key === 'PageDown')) {
      ev.preventDefault();
      window.parent.postMessage({ type: 'nf-nav', dir: 'next' }, '*');
    }
    else if (isEmbed && window.parent !== window && (ev.key === 'ArrowLeft' || ev.key === 'PageUp')) {
      ev.preventDefault();
      window.parent.postMessage({ type: 'nf-nav', dir: 'prev' }, '*');
    }
    else if (ev.key === 'ArrowRight' || ev.key === 'ArrowDown') { ev.preventDefault(); setPlaying(false); userBrowsingReel = false; goToStep(position + 1); }
    else if (ev.key === 'ArrowLeft' || ev.key === 'ArrowUp') { ev.preventDefault(); setPlaying(false); userBrowsingReel = false; goToStep(position - 1); }
    else if (ev.key === '1') openInspector('cpu');
    else if (ev.key === '2') openInspector('process');
    else if (ev.key === '3') openInspector('memory');
    else if (ev.key === '4') openInspector('storage');
    else if (ev.key.toLowerCase() === 's') openInspector('source');
  });

  window.addEventListener('resize', () => {
    cachedStageRects = null;
    lastScrubKey = '';
    for (const h of (flowAnim.plan?.hops || [])) { h._outerPts = null; h._innerStartPts = null; h._innerEndPts = null; }
    if (steps[position]) {
      const pack = getDiffForStepIndex(position);
      updateProcessLanes(pack?.cur, events[steps[position].last], pack?.diff);
    }
  });
  if (typeof ResizeObserver !== 'undefined' && $('archStage')) {
    new ResizeObserver(() => {
      cachedStageRects = null;
      for (const h of (flowAnim.plan?.hops || [])) { h._outerPts = null; h._innerStartPts = null; h._innerEndPts = null; }
    }).observe($('archStage'));
  }
}

/* ====== Boot Application ====== */
function init() {
  const stageTxt = meta.project === 'code_all' && meta.stage !== null && meta.stage !== undefined
    ? `MaQueOS Stage ${meta.stage}`
    : `MaQueOS · ${meta.project || '内核'}`;
  $('projectBadge').textContent = stageTxt;
  $('modeBadge').textContent = isLive
    ? '实时观测'
    : meta.recording_mode === 'targeted'
      ? `定点 · ${meta.target_program || 'PID ' + meta.target_pid}`
      : '通用全景';
  if (isLive) $('liveBadge').style.display = 'inline-flex';

  initBufferGrid();
  rebuildIndexes();
  bindEvents();
  rebuildSteps();

  // Optional deep-link params (?chapter=cow / ?step=10 / ?inspect=memory / ?autoplay=1)
  const chapParam = urlParams.get('chapter');
  if (chapParam) {
    const ch = chapters.find(c => c.id === chapParam);
    if (ch) goToStep(ch.stepIdx, true);
  } else if (urlParams.has('step')) {
    goToStep(Number(urlParams.get('step')) || 0, true);
  }
  const inspParam = urlParams.get('inspect');
  if (inspParam && ['cpu', 'process', 'memory', 'storage', 'source', 'overview'].includes(inspParam)) {
    openInspector(inspParam);
  }

  // Seamless Slidev Presenter segment-sync bridge (smooth continuation, granularity switch, inspector drill-down!)
  window.addEventListener('message', ev => {
    const msg = ev.data;
    if (!msg || typeof msg !== 'object') return;
    if (msg.type === 'nf-segment') {
      closeInspector();
      userBrowsingReel = false;
      $('btnRecenter').style.display = 'none';
      const wantDepth = msg.depth ? Number(msg.depth) : 1;
      const depthChanged = wantDepth !== playDepth;
      if (depthChanged) {
        playDepth = wantDepth;
        $('granularityToggle').querySelectorAll('.seg-btn').forEach(x => {
          x.classList.toggle('active', Number(x.dataset.depth) === playDepth);
        });
        rebuildSteps(steps[position]?.last ?? 0);
      }
      const from = Math.max(0, Math.min(steps.length - 1, Number(msg.from ?? 0)));
      const to = Math.max(from, Math.min(steps.length - 1, Number(msg.to ?? from)));
      // Use uniform per-hop duration (msg.perHopMs or default 820ms/hop), never artificially squashing multi-hop steps!
      const perHopMs = msg.perHopMs ? Number(msg.perHopMs) : null;
      setPlaying(false);
      if (msg.inspect && from === to) {
        goToStep(from, true);
        openInspector(msg.inspect);
        return;
      }
      // Always animate step `from` cleanly when entering a playback segment; only snap instantly for static hold frames.
      const isStaticHold = from === to && !msg.animate;
      customStepMs = perHopMs;
      goToStep(from, isStaticHold);
      if (to > from) setPlaying(true, to, perHopMs);
    } else if (msg.type === 'nf-pause') {
      setPlaying(false);
    }
  });

  // Read-only diagnostic hook for verifying step timing and segments
  window.__nfTimingDump = (depth = 1) => {
    const prevDepth = playDepth;
    if (depth !== playDepth) {
      playDepth = depth;
      rebuildSteps(0);
    }
    const settle = depth === 1 ? STEP_SETTLE_MS : 140;
    const rows = steps.map((st, idx) => {
      const e = events[st.last];
      const pack = getDiffForStepIndex(idx);
      const plan = buildStepFlow(idx, e, pack?.cur, pack?.diff);
      const hops = Math.max(1, plan.hops.length);
      const durSec = Math.max(0.45, hops * HOP_BASE_SEC) + settle / 1000;
      const d = describeEvent(e, meta);
      return {
        idx,
        depth: st.depth || 0,
        pid: e?.pid ?? null,
        sym: e?.symbol || callName(e, meta) || e?.kind || '',
        title: d.title,
        hops,
        hopLabels: plan.hops.map(h => `${h.from}->${h.to}:${h.label}`),
        sec: Number(durSec.toFixed(2)),
        insns: e?.cpu_insns ?? null,
      };
    });
    if (prevDepth !== playDepth) {
      playDepth = prevDepth;
      rebuildSteps(0);
    }
    return rows;
  };

  if (typeof mountDropletIntro === 'function') {
    mountDropletIntro(meta, isLive, () => {
      if (steps[position]) {
        const pack = getDiffForStepIndex(position);
        updateProcessLanes(pack?.cur, events[steps[position].last], pack?.diff);
      }
      if (urlParams.has('autoplay')) setPlaying(true);
    });
  }

  requestAnimationFrame(animateLoop);
  if (isLive) {
    pollLive();
    pollLiveScreen();
  }
}

init();
