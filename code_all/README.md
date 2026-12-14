# code_all：MaQueOS 统一渐进式单内核工程（LAB_STAGE 0–5）

本工程将原教材 12 章割裂的内核目录（`code1`–`code12`）重构为**同一份持续演进的 LoongArch64 内核底座**，通过 `LAB_STAGE` 编译开关平滑切换六个核心教学阶段，详细课程体系与五条特色支线设计见 [MaQueOS渐进式实验体系设计方案.md](../docs/MaQueOS渐进式实验体系设计方案.md)。

## 阶段一览

| `LAB_STAGE` | 阶段名称 | 解锁的核心子系统与机制 |
| :---: | --- | --- |
| `0` | 裸机启动与显存外设 | `head.S`、`main`、VGA 1280×800×32 帧缓冲、`printk` 卷屏 |
| `1` | 中断异常与外设驱动 | LoongArch CSR 中断配置、周期时钟中断、PS/2 键盘扫描码中断回显 |
| `2` | 物理页管理与二级页表 | 128 MiB `mem_map` 物理页分配回收、DMW0、二级页表与 TLB 重填演示 |
| `3` | 多进程、调度与基础系统调用 | PCB、`ertn` 降权进入用户态 PLV3、`sys_fork/input/output/exit/pause`、抢占调度与 `swtch` |
| `4` | 磁盘驱动、缓冲块与 xtfs | AHCI DMA、16 槽 `buffer_table`、完整 `xtfs` 文件系统与 `xtsh` Shell（全量复制 `fork`） |
| `5` | 完整内核（COW + 共享内存 + 定时器） | 按需分页 `do_no_page`、写时复制 `do_wp_page`、共享内存 `sys_shmem`、软件定时器 `sys_timer` |

## 启动与可视化观测

在 Ubuntu / WSL 的 MaQueOS 根目录执行：

```bash
# 实时运行并打开可视化页面（可切换 --stage 0 ~ 5，默认 5）
python3 tools/observe.py run --project code_all --stage 5

# 通用全景录制（从开机第 1 条指令记录到结束）
python3 tools/observe.py capture --project code_all --stage 5 --mode general --seconds 12

# 预设定点录制（聚焦某个用户程序的完整指令、系统调用耗时与资源变化）
python3 tools/observe.py capture --project code_all --stage 5 --mode targeted --program share --send-text share --seconds 10
```

> 原版 `code1`–`code12` 均完整保留，仍可通过 `--project code12` 等命令直接观测对照。
