export function callName(event, meta = {}) {
  if (event?.call_name) return event.call_name;
  if (event?.symbol?.startsWith('sys_')) return event.symbol;
  if (event?.kind === 'syscall.enter') {
    const n = event.syscall_number ?? (event.args?.[7] ? Number(BigInt(event.args[7])) : null);
    return meta.syscalls?.[n] || meta.syscalls?.[String(n)] || `syscall #${n ?? '未知'}`;
  }
  return '';
}

const SYMBOL_EXPLAIN = {
  _start: ['内核汇编入口 _start', 'LoongArch 内核获得控制权，建立初始内核栈并跳转至 C 语言 main()。'],
  main: ['进入内核主函数 main', '按教学阶段顺序初始化内存、显存控制台、磁盘、中断与初始进程。'],
  mem_init: ['初始化物理内存与页表控制器', '扫描标记 128 MiB 物理页引用表 mem_map，并配置 CSR_DMW0 与二级页表遍历器 PWCL。'],
  shmem_init: ['初始化共享内存表 shmem_table', '预分配 16 个共享内存物理页帧，供进程间通信 sys_shmem 按名映射。'],
  con_init: ['初始化 VGA 显存控制台', '配置 1280×800 显存光标与键盘输入环形缓冲区。'],
  mm_stage_demo: ['执行内存与二级页表自检演示', '分配物理页并建立两级虚拟地址映射，随后回收验证页表机制。'],
  disk_init: ['初始化 AHCI 磁盘与 16 槽缓冲块', '为 16 个磁盘缓冲块分配内存页并使能 SATA DMA 传输中断。'],
  excp_init: ['初始化异常与外设中断体系', '配置恒定频率定时器、异常向量表 EENTRY、TLB 重填入口及键盘/磁盘 IRQ。'],
  process_init: ['构建 0 号进程 proc0', '分配 PCB、独立页目录与用户态代码页，准备首次降权进入用户态。'],
  int_on: ['开启 CPU 全局中断', '置位 CSR_CRMD.IE，系统开始响应周期时钟与外设硬件中断。'],
  schedule: ['触发进程调度 schedule', '扫描进程表寻找剩余时间片大于 0 的就绪进程，或为就绪队列重置时间片。'],
  swtch: ['执行内核上下文切换 swtch', '保存旧进程被调用者保存寄存器与内核栈指针，恢复目标进程执行上下文。'],
  sleep_on: ['进程进入阻塞等待队列', '将当前进程置为不可中断等待态并挂入等待链，让出 CPU。'],
  wake_up: ['唤醒等待队列队首进程', '资源或 I/O 就绪，将等待队列中的进程恢复为可运行态。'],
  do_no_page: ['触发缺页异常（按需分页）', '用户访问尚未建立物理映射的虚拟页，内核分配新物理页并按需从磁盘装载代码。'],
  do_wp_page: ['触发写保护异常（写时复制 COW）', '进程写入只读共享页，内核分配新物理页拷贝数据并解除写保护，实现页分裂。'],
  tlb_handler: ['硬件 TLB 缺失重填', '汇编遍历多级页表（lddir/ldpte）并将页表项填入 TLB 缓存。'],
  timer_interrupt: ['响应周期时钟中断', '递增系统节拍 jiffies，检查软件定时器到期并扣减当前进程剩余时间片。'],
  keyboard_interrupt: ['响应 PS/2 键盘中断', '从 i8042 控制器读取扫描码，解码字符入队并唤醒等待输入的进程。'],
  disk_interrupt: ['响应 AHCI 磁盘完成中断', 'DMA 扇区传输完成，唤醒正在等待磁盘 I/O 的阻塞进程。'],
  read_block: ['经由缓冲块读磁盘扇区', '先检索 16 槽 buffer_table；命中直接返回，未命中则发起 AHCI 读盘。'],
  write_block: ['经由缓冲块写磁盘扇区', '将 512B 数据写入对应缓冲块暂存，待缓冲满或 sys_sync 时刷回磁盘。'],
  rw_disk: ['下发 AHCI 硬件扇区读写命令', '向 SATA HBA 端口写入扇区号与 DMA 地址，启动真实块设备传输。'],
  fork_ret: ['新子进程首次返回用户态', 'fork 创建的子进程通过 fork_ret 将返回值 a0 置 0 后执行 ertn 进入用户态。'],
  panic: ['内核触发 Panic 停机', '检测到不可恢复错误，观测器已冻结轨迹并保留崩溃瞬间现场与源码行。'],
};

const SYSCALL_EXPLAIN = {
  sys_fork: '复制当前进程 PCB 与页表（Stage 5 启用 COW 共享只读页）以创建子进程。',
  sys_exe: '清空当前地址空间，装载 xtfs 磁盘上的可执行程序并重置用户态入口。',
  sys_exit: '关闭已打开文件，将进程置为退出态并通知父进程回收资源。',
  sys_pause: '进程主动挂起为可中断等待态，等待子进程退出信号或事件唤醒。',
  sys_input: '从键盘输入队列读取字符；队列为空时阻塞睡眠直至键盘中断唤醒。',
  sys_output: '将用户态字符串输出到 VGA 显存控制台。',
  sys_mount: '从硬盘 0/1 号扇区读入 xtfs 文件系统 inode 表与磁盘块分配位图。',
  sys_shmem: '按名称创建或挂载共享内存物理页，映射至当前进程虚拟地址空间。',
  sys_timer: '向 timer_table 注册定时唤醒点，挂起当前进程若干时钟节拍。',
  sys_open: '查找文件 inode 并在当前进程 file_table 中分配空闲文件描述符 FD。',
  sys_close: '释放进程打开文件表中的指定文件描述符槽位。',
  sys_read: '通过文件索引块与缓冲块缓存读取 512 字节文件数据至用户缓冲区。',
  sys_write: '为文件按需分配空闲磁盘块并通过缓冲块缓存写入数据。',
  sys_create: '在 xtfs 中分配空闲 inode 与一级索引块，创建空数据文件。',
  sys_destroy: '校验文件未被打开后回收所有数据块、索引块与 inode 表项。',
  sys_sync: '将 inode 表、块位图与全部脏缓冲块通过 AHCI 持久化刷入硬盘。',
};

export function describeEvent(event, meta = {}) {
  if (!event) return { title: '等待轨迹数据', body: '', evidence: '' };
  if (event.kind === 'kernel.panic') {
    const msg = event.panic_message?.trim() || 'Kernel Panic';
    return {
      title: `内核 Panic：${msg}`,
      body: '内核遇到致命错误并停机。右侧可直接查看触发 Panic 的 C 源码行、寄存器值与崩溃前最后一次资源快照。',
      evidence: 'kernel.panic',
    };
  }
  const cname = callName(event, meta);
  const result = event.result !== undefined ? BigInt.asIntN(64, BigInt(event.result)).toString() : null;
  if (event.kind === 'syscall.return') {
    const cpuTxt = event.cpu_insns !== undefined ? `，内核占用 ${Number(event.cpu_insns).toLocaleString()} 条 CPU 指令` : '';
    const blkTxt = event.blocked_insns > 0 ? `（另阻塞等待 ${Number(event.blocked_insns).toLocaleString()} 条指令）` : '';
    const textHint = event.call_text ? ` · 参数 "${event.call_text.replace(/\s+/g, ' ').slice(0, 40)}"` : '';
    return {
      title: `${cname} → ${result ?? '返回'}`,
      body: (SYSCALL_EXPLAIN[cname] || '系统调用执行完毕，准备返回用户态。') + cpuTxt + blkTxt + textHint,
      evidence: 'syscall.return',
    };
  }
  if (event.kind === 'syscall.enter' || event.kind === 'syscall.handler') {
    const textHint = event.call_text ? `（"${event.call_text.replace(/\s+/g, ' ').slice(0, 40)}"）` : '';
    return {
      title: `${event.kind === 'syscall.enter' ? '陷入系统调用 · ' : '执行处理函数 · '}${cname}${textHint}`,
      body: SYSCALL_EXPLAIN[cname] || '用户态通过 syscall 指令切入内核态执行系统服务。',
      evidence: event.kind,
    };
  }
  if (event.kind === 'cpu.instruction') {
    const modeTxt = event.mode === 'user' ? '用户态 PLV3' : event.mode === 'firmware' ? '引导固件' : '内核态 PLV0';
    return {
      title: `${event.asm || '执行指令'}`,
      body: `在 ${modeTxt} 执行 LoongArch64 指令，PC = ${event.pc}${event.src ? `（源码 ${event.src}）` : ''}。`,
      evidence: 'cpu.instruction',
    };
  }
  if (event.kind === 'boot.memory_ready') {
    return {
      title: '物理内存子系统初始化完成',
      body: 'mem_init() 已返回，128 MiB 物理页引用表与直接映射窗口已就绪，后续物理页统计正式生效。',
      evidence: 'boot.memory_ready',
    };
  }
  if (event.kind === 'resource.boundary') {
    const base = (event.symbol || '').replace(/^nf_after_/, '');
    return {
      title: `关键资源边界完成 · ${base}`,
      body: `${base}() 执行结束，已抓取前后精确资源快照以对比物理页、页表或进程表的变化。`,
      evidence: 'resource.boundary',
    };
  }
  const info = SYMBOL_EXPLAIN[event.symbol];
  if (info) {
    return { title: info[0], body: info[1], evidence: event.kind };
  }
  const fallbackName = cname || event.symbol || event.asm || event.kind;
  return {
    title: fallbackName + (result !== null ? ' → ' + result : ''),
    body: event.src ? `执行位置：${event.src}` : '',
    evidence: event.kind,
  };
}

const KEY_SKIP_KINDS = new Set([
  'cpu.instruction',
  'cpu.sample',
  'exception.return',
  'exception.enter',
  'interrupt.enter',
  'syscall.enter',
]);
const KEY_SKIP_SYMBOLS = new Set(['do_signal', 'do_exception', 'schedule']);
const KEY_COLLAPSE_SYMBOLS = new Set(['get_page', 'free_page', 'put_page', 'tlb_handler']);

export function buildSteps(events, pid = '', detail = false) {
  const result = [];
  for (let i = 0; i < events.length; i++) {
    const e = events[i];
    if (pid !== '' && String(e.pid) !== pid) continue;
    if (!detail) {
      if (KEY_SKIP_KINDS.has(e.kind)) continue;
      if (KEY_SKIP_SYMBOLS.has(e.symbol)) continue;
    }
    const isIdlePause = !detail && e.pid === 0 && (
      e.symbol === 'sys_pause' ||
      e.call_name === 'sys_pause' ||
      (e.kind === 'syscall.enter' && e.syscall_number === 4)
    );
    const isBatchSym = !detail && KEY_COLLAPSE_SYMBOLS.has(e.symbol);
    const key = isIdlePause
      ? '0/idle/sys_pause'
      : isBatchSym
        ? `${e.pid ?? 'boot'}/batch/${e.symbol}`
        : `${e.pid}/${e.kind}/${e.symbol}`;
    if ((isIdlePause || isBatchSym) && result.length && result[result.length - 1].key === key) {
      result[result.length - 1].last = i;
      result[result.length - 1].count++;
      continue;
    }
    result.push({ index: i, last: i, count: 1, key });
  }
  return result;
}

export function snapshotAt(snapshots, event) {
  if (!event || !snapshots?.length) return -1;
  let lo = 0, hi = snapshots.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    const s = snapshots[mid];
    if (s.insn < event.insn || (s.insn === event.insn && (s.anchor_seq ?? 0) <= (event.seq ?? 0))) lo = mid + 1;
    else hi = mid;
  }
  return lo - 1;
}

export function bytesFromBase64(value) {
  if (!value) return null;
  const bin = atob(value);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function pageStats(snapshot) {
  const bytes = bytesFromBase64(snapshot?.page_refs_b64);
  if (!bytes) return null;
  let used = 0, shared = 0;
  for (const n of bytes) {
    if (n) used++;
    if (n > 1) shared++;
  }
  return { used, shared, total: bytes.length, ready: snapshot.memory_ready !== false };
}

export function diskStats(snapshot) {
  const bytes = bytesFromBase64(snapshot?.block_map_b64);
  if (!bytes || snapshot.filesystem_ready === false) return null;
  let used = 0;
  for (let n of bytes) {
    while (n) {
      used += n & 1;
      n >>= 1;
    }
  }
  return { used, total: bytes.length * 8, files: snapshot.files?.length ?? 0 };
}

function buffersInitialized(list) {
  if (!list || !list.length) return false;
  const hasDataField = list.some(b => b.data !== undefined);
  return !hasDataField || list.some(b => b.data && b.data !== '0x0');
}

export function bufferStats(snapshot) {
  const list = snapshot?.buffers;
  if (!buffersInitialized(list)) return null;
  let occupied = 0;
  for (const b of list) {
    const validData = b.data === undefined || (b.data && b.data !== '0x0');
    if (b.blocknr >= 0 && validData) occupied++;
  }
  return { occupied, total: list.length, locked: Boolean(snapshot.disk_locked) };
}

export function decodePteFlags(flags) {
  const v = Boolean(flags & 1);
  const d = Boolean(flags & 2);
  const plv = (flags >> 2) & 3;
  const isCow = v && !d && plv === 3;
  return { valid: v, writable: d, plv, isCow };
}

export function resourceDiff(before, after) {
  const result = {
    allocated: [], released: [], references: [],
    newProcesses: [], goneProcesses: [],
    newFiles: [], goneFiles: [], changedFiles: [],
    diskAllocated: [], diskReleased: [],
    mapped: [], unmapped: [], remapped: [],
    fdsAdded: [], fdsRemoved: [], states: [],
    buffersChanged: [],
  };
  if (!before || !after) return result;

  const a = bytesFromBase64(before.page_refs_b64);
  const b = bytesFromBase64(after.page_refs_b64);
  if (a && b && a.length === b.length) {
    for (let i = 0; i < b.length; i++) {
      if (!a[i] && b[i]) result.allocated.push(i);
      else if (a[i] && !b[i]) result.released.push(i);
      else if (a[i] !== b[i]) result.references.push({ page: i, from: a[i], to: b[i] });
    }
  }

  const procKey = p => `${p.pid}/${p.address}`;
  const prev = new Set((before.processes || []).map(procKey));
  const next = new Set((after.processes || []).map(procKey));
  result.newProcesses = (after.processes || []).filter(p => !prev.has(procKey(p)));
  result.goneProcesses = (before.processes || []).filter(p => !next.has(procKey(p)));

  for (const process of after.processes || []) {
    const old = (before.processes || []).find(p => procKey(p) === procKey(process));
    if (old && old.state !== undefined && process.state !== undefined && old.state !== process.state) {
      result.states.push({ pid: process.pid, from: old.state, to: process.state });
    }
    if (!old?.mappings_truncated && !process.mappings_truncated) {
      const oldMaps = new Map((old?.mappings || []).map(m => [m.va, m]));
      const newMaps = new Map((process.mappings || []).map(m => [m.va, m]));
      for (const m of newMaps.values()) {
        if (!oldMaps.has(m.va)) result.mapped.push({ pid: process.pid, ...m });
        else if (oldMaps.get(m.va).pa !== m.pa) {
          result.remapped.push({ pid: process.pid, ...m, before: oldMaps.get(m.va).pa });
        }
      }
      for (const m of oldMaps.values()) {
        if (!newMaps.has(m.va)) result.unmapped.push({ pid: process.pid, ...m });
      }
    }
    const fdKey = f => `${f.fd}/${f.name}`;
    const oldFds = new Set((old?.fds || []).map(fdKey));
    const newFds = new Set((process.fds || []).map(fdKey));
    for (const f of process.fds || []) if (!oldFds.has(fdKey(f))) result.fdsAdded.push({ pid: process.pid, ...f });
    for (const f of old?.fds || []) if (!newFds.has(fdKey(f))) result.fdsRemoved.push({ pid: process.pid, ...f });
  }

  if (before.buffers && after.buffers && before.buffers.length === after.buffers.length && buffersInitialized(after.buffers)) {
    const prevInit = buffersInitialized(before.buffers);
    for (let i = 0; i < after.buffers.length; i++) {
      const prevBlk = prevInit ? before.buffers[i].blocknr : -1;
      const nextBlk = after.buffers[i].blocknr;
      if (prevBlk !== nextBlk) {
        result.buffersChanged.push({ slot: i, from: prevBlk, to: nextBlk });
      }
    }
  }

  if (before.filesystem_ready !== false && after.filesystem_ready !== false) {
    const old = new Map((before.files || []).map(f => [f.name, f]));
    const fresh = new Map((after.files || []).map(f => [f.name, f]));
    result.newFiles = [...fresh.values()].filter(f => !old.has(f.name));
    result.goneFiles = [...old.values()].filter(f => !fresh.has(f.name));
    result.changedFiles = [...fresh.values()]
      .filter(f => old.has(f.name) && old.get(f.name).size !== f.size)
      .map(f => ({ ...f, before: old.get(f.name).size }));
    const x = bytesFromBase64(before.block_map_b64);
    const y = bytesFromBase64(after.block_map_b64);
    if (x && y && x.length === y.length) {
      for (let i = 0; i < y.length * 8; i++) {
        const ba = (x[i >> 3] >> (i % 8)) & 1;
        const bb = (y[i >> 3] >> (i % 8)) & 1;
        if (!ba && bb) result.diskAllocated.push(i);
        if (ba && !bb) result.diskReleased.push(i);
      }
    }
  }
  return result;
}

export function formatInsns(n) {
  if (n === null || n === undefined || Number.isNaN(Number(n))) return '—';
  const v = Number(n);
  if (v >= 1e9) return (v / 1e9).toFixed(2) + 'G';
  if (v >= 1e6) return (v / 1e6).toFixed(2) + 'M';
  if (v >= 1e4) return (v / 1e3).toFixed(1) + 'K';
  return v.toLocaleString();
}
