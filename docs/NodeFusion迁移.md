# MaQueOS + NodeFusion：QEMU 11 可视化运行

当前使用 **QEMU 11.0.3 / LoongArch / TCG plugin API v6**。已安装在
`.runtime/qemu11/bin/qemu-system-loongarch64`，不覆盖系统 QEMU 或历史项目的 RISC-V 环境。

## 启动

本机在 Ubuntu-24.04 WSL 中，从 MaQueOS 根目录执行：

```bash
python3 tools/observe.py run --project code12
```

也可以继续进入各章的 `run` 目录执行 `bash run.sh`。code1–code12 均已接入统一启动器。
启动器自动编译内核、构建本章磁盘、加载 TCG 插件，并打开仅监听本机的浏览器页面。
在页面输入框输入程序命令，例如 `print hello`，点击“输入并回车”。
页面中的“停止并保存”或终端 Ctrl+C 会停止本次模拟器，并生成离线报告。

Windows PowerShell（从 MaQueOS 根目录）：

```powershell
.\tools\observe.ps1 -Action run -Project code12
```

若浏览器没有自动打开，复制终端中的 `LIVE http://localhost:端口/?live=1`。
页面支持课程键盘的普通小写字母、数字及常用标点；不是完整终端模拟器。
只想编译可用 `python3 tools/observe.py build --project code12`。
旧的 `run.sh -d` / `gdb.sh` 手工调试流程没有接入这套新入口。

## 可以观察什么

- 启动函数、定时器与外设中断、异常和返回。
- 实际执行 PC、机器码、LoongArch 反汇编、a0–a7 和返回地址寄存器。
- 系统调用号和名称；调用号表取自正在运行的章节源码。
- 进程 PID、程序名、状态、时间片、调度事件。
- 物理页引用数，以及各进程的两级页表映射；可观察共享和写保护相关事件。
- 磁盘读写、文件系统相关函数和系统调用。
- 原始系统屏幕，以及按 PID / 事件类型 / 函数 / 指令筛选、回放。

结构体偏移由当前 `xtos.h` 与交叉编译器计算，不写死到某一章。
没有进程/内存模块的章节显示相应能力为空，不伪造 PID 或状态。
`current` 指针代表内核当时维护的进程指针；进程状态仍按实际内存呈现。

## 运行轨迹界面

亮色页面只展示实际事件、指令、寄存器、系统调用、进程、页映射、页引用、文件、FD 和磁盘请求。没有按实验或程序编写的教学解说。

默认 `processes` 模式自动记录所有进程的用户态指令，同时记录内核资源事件和快照。不需要配置程序名；通过页面输入命令即可运行镜像中的程序，再按 PID 选择轨迹。`xtfs/bin/*.S` 中的新程序会自动编译进入运行镜像，也可以通过 `--disk` 指定已有 xtfs 镜像。

```bash
python3 tools/observe.py run --project code12
```

需要逐条查看内核执行时，使用 `instructions` 指令窗口，可用 `--program NAME` 或 `--pid PID` 指定进程上下文。

资源边界快照上限 2000 次，之后保留周期快照；文本参数最多 96 字节。采集状态和额度保存在 manifest.json 中。

## 三种记录模式


```bash
# 有限时长的进程指令采集；不打开实时页面
python3 tools/observe.py capture --project code12 --seconds 10

# 有限时长 + 实时页面
python3 tools/observe.py capture --project code12 --seconds 30 --live

# 指定窗口内逐条指令；窗口外仍记录关键事件
python3 tools/observe.py capture --project code1 --mode instructions \
  --start-insn 257 --window-insns 200 --seconds 1
```

processes 默认记录全部进程的用户态指令，不受启动指令窗口限制。
overview 使用逐指令内联计数、关键事件回调和周期 PC 采样；不保存所有指令。
instructions 模式开销更高，适合有限窗口。计数从兼容启动固件开始，不从 main 开始。
指令事件是在执行前采集的，不保证指令成功退休；`exception.return` 也不能一概等同于系统调用返回。
系统调用未使用的参数寄存器可能保留旧值。

`--max-events` 默认 100 万条，到上限停止普通事件和快照记录，状态写入 manifest.json。
长时间实验可以增大额度，但原始 JSONL 的磁盘开销也会增加。
`--sample-insns` 调整 PC 采样间隔，默认 200 万；快照限频约 5 次/秒。
每个进程快照最多展开 256 个虚拟页映射，截断状态保存在快照数据中。
目前支持单 vCPU，与课程原配置一致。TCG 仍有观察开销，未声称达到旧项目相同的性能。

实时页面跟不上产出速度时会抽样显示，保留最近的显示窗口；
该抽样不修改原始轨迹。离线报告可回放保存的记录，系统屏幕是结束时截图，不是历史视频。

## 输出与磁盘

每次运行创建独立 `runs/时间/`，包含：

- `trace.jsonl`：插件直接生成的事件、寄存器和内存快照；
- `events.jsonl`：带系统调用号解释的事件；
- `observer.ini` / `layout.*`：本次内核的符号和结构体布局证据；
- `manifest.json`：运行命令、内核 SHA256、能力、结束状态与快照；
- `qemu.log`、`screen.png`、可直接打开的 `report.html`。

报告数据经过压缩并内嵌，无需外网；需支持 DecompressionStream 的现代 Chromium 浏览器。
可在 Windows 重建：`python tools/observe.py render --output runs/某次运行`。
code7–code12 的磁盘自动从当前章节源码生成，新增的 `xtfs/bin/*.S` 会自动编入。
每次运行使用独立镜像及临时写入覆盖层；学生原镜像不会被覆盖。
同一次运行中创建、写入、读取和 sync 有效，退出后覆盖层丢弃，不提供跨启动持久化。
可用 `--disk PATH` 观察已有镜像，仍使用临时覆盖层。

## 为什么需要兼容层

不能仅替换可执行文件：旧定制 QEMU 6.2.50 的 BIOS 在新版机器上无法进入课程内核。
本版本采用完整的 QEMU 11.0.3，加一个小型虚拟板补丁与独立启动固件：

1. `tools/platform/patch_qemu.py` 为 virt 补回 `0x1fe00060` 的 MMIO PS/2 键盘，IRQ 3；
2. `tools/platform/head.S` / `boot.c` 配置 DMW、页大小、VGA 1280×800×32、IRQ 路由及 AHCI 命令区；
3. 启动器生成 ELF 加载副本，仅将段物理地址转换为低位物理地址，不修改内核指令；
4. code3–code12 的键盘中断函数检查状态寄存器并读空缓冲区，保留分段到达的释放码状态。
   这是新版 PS/2 的兼容修复，保留各章原来的按键处理功能。

它是 **QEMU 11.0.3 + MaQueOS 兼容补丁**，不是未经修改的官方二进制。
完整操作系统逻辑仍在各章内核内运行；观测插件只读寄存器和内存，不注入实验结果。
固件的 AHCI 区使用 0x2e0000，位于课程已经保留的 0x200000–0x300000 内核区。
如果学生将内核扩大到覆盖此地址，需要重新调整这一区域。

## 安装与复现

当前机器已经装好，无需重新构建。新 Ubuntu 环境准备：

```bash
sudo apt install build-essential ninja-build pkg-config python3-venv \
  libglib2.0-dev libpixman-1-dev zlib1g-dev libfdt-dev curl xz-utils
bash tools/setup_qemu.sh
python3 tools/observe.py doctor
```

脚本下载并校验 QEMU 11.0.3 源码，应用键盘补丁，独立编译 LoongArch 目标和插件。
原课程交叉工具链仍来自 `cross-tool`。运行不再依赖上次为旧 QEMU 下载的旧版动态库或 VGA ROM。
构建结果、磁盘、运行记录不纳入 Git；源码、补丁、构建脚本均在仓库内。

源码校验：`da5fcffc32762820568b828ed430a728864d34d50b6d2f30358597760cbb0523`。

## 验证范围

- 12/12 章节：构建、main 入口、采集正常收尾，未观察到 panic。
- code5：运行 7 秒，实际观察到 PID 0/1 切换。
- code10 `share`：观察到写保护处理、多个进程及退出。
- code11 `shmem`：观察到共享内存调用、fork 和退出。
- code12 `create → write → read → sync → destroy`：屏幕显示正确内容，所有目标调用均出现。
- code12 `print hello`：输出 hello，实际创建/执行/退出子进程。
- 逐指令窗口：指令号 257–456 共 200 条，机器码与反汇编均可用。
- Python 7 项自动检查及 JavaScript 轨迹与资源断言：轨迹解析、未知值、截断轨迹、报告注入防护、实时显示追赶等。
- 浏览器实测：实时数据、输入和停止；亮色页面按 PID 检索创建文件返回步骤，显示新增 hello_xt 文件。
- 按程序名限定窗口：print 程序上下文的 2000 条指令，均属于 PID 2。
- COW 快照实测：同一 PID 的相同虚拟页在写保护处理前后指向不同物理页。
- 文件资源实测：创建后大小为 0，写入后为 512 字节，存在 FD 快照，删除后文件记录消失。

证据索引见 `validation.json`；最新原始数据位于 `runs/teaching-final/` 和 `runs/teaching-resources-final/`。
这是章节运行平台与代表性程序的验证，不等同于替学生完成指导书中的每个扩展实验。
学生修改代码或新增程序后使用同一入口重新构建、运行、观察。

`code_all` 继续只保留启动骨架，尚未决定连续实验的课程结构。

任意程序回归：`python3 tools/validation/arbitrary_program.py` 临时编译新程序 zzcheck，执行两次，检查用户指令、系统调用、页映射及 zzdata 文件增长到 1024 字节。程序源文件在测试后移除。输出位于 `runs/arbitrary-program/`。

## Panic 保留与验收

进入内核 panic 时，TCG 插件保存 PC、寄存器、panic 消息及一份资源快照，立即刷新输出；冻结本次事件轨迹，避免 panic 空转覆盖现场。该记录不受普通事件上限和边界快照额度影响。

宿主捕捉器立即生成 `report.html`、`events.jsonl` 和 `manifest.json`，无需先点击停止。QEMU 和实时页面仍然运行，可以查看屏幕、选择进程和回放；点击停止后补齐轨迹结束记录。内核 panic 的退出状态为 1，报告和数据保留。

验收命令：`python3 tools/validation/panic.py RUN_SUFFIX`。测试程序在正常写文件后请求删除自身可执行文件，触发原内核 panic；分别验证正常额度及 100 条额度耗尽后的保留行为。验收结果见 `runs/panic-acceptance.json`。
