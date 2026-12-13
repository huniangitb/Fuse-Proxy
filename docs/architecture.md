# 总体设计

面向维护者的架构说明：模块边界、进程协作与数据流。

## 1. 项目定位

Fuse-Proxy 运行在 **Android 13+（API 33~35）**，作为 root 模块的二进制核心组件，通过两项内核机制实现**应用粒度**的存储访问控制：

- **FUSE 用户态文件系统**：拦截应用对外部存储（`/sdcard`、`/storage/emulated/N`）的文件操作，按规则透明改写。底层真实物理存储固定为 `/data/media/<user_id>`（`STORAGE_BASE`），所有重定向最终归一到此。
- **挂载命名空间隔离**：检测 zygote 子进程，将定制的 FUSE 挂载注入目标应用的 mount namespace，规则只对目标应用生效。

核心能力：存储重定向（REDIRECT/ALLOW）、路径隐藏（HIDE，含跨应用隔离）、只读保护（RO）、沙箱隔离（SANDBOX）、命名空间注入、专属媒体 FUSE（为 `com.android.providers.media.module` 单独起实例，惰性启停）、配置广播（UDS 实时发布配置供管理器 App 消费）。规则语法见 `config.md`。

## 2. 进程架构

5 个可执行文件各自为独立进程，经 Unix Domain Socket 协作（另有仅 GNU、不安装的测试驱动 `global_replace_ctl`，不参与运行时协作）：

```mermaid
flowchart TB
    zy["zygisk 模块<br/>preAppSpecialize（应用进程）"]
    conf[("injector.conf<br/>App-rules/")]
    rs["rule_server<br/>JSON 行协议"]
    mgr["管理器 App / log_ctl"]
    lm["log_monitor<br/>日志收集服务"]

    subgraph inj["injector — 主控进程"]
        core["主循环<br/>epoll + inotify"]
        ipc["ipc_server<br/>IPC 服务"]
        it["inject_target<br/>目标判定"]
        mm["mount_manager<br/>挂载 / 命名空间注入"]
        cp["config_publisher<br/>配置广播"]
    end

    subgraph fd["fuse_daemon — FUSE 框架"]
        vfs["vfs 回调 + 模块调度<br/>32 个 FUSE 回调（Android 33，含 bpf_setup）"]
        br["fw_rules / fw_pkg / fw_config<br/>规则决策·包名·配置（内建）"]
        ftp["ftp_module.so<br/>FTP 后端（dlopen，内存副本加载）"]
    end

    zy -->|"REPORT pkg/pid/uid"| ipc
    core --> ipc
    core --> cp
    ipc --> it --> mm
    core -->|"fork（--root / --rules）"| vfs
    vfs -->|"resolve"| br
    vfs -->|"backend_*"| ftp
    rs -->|"原子写"| conf
    rs -->|"SIGHUP"| core
    conf -.->|"inotify"| core
    conf -.->|"inotify"| br
    cp -->|"UDS 广播配置"| mgr
    core -.->|"log_internal"| lm
    vfs -.->|"log_internal"| lm
    lm -->|"查询 / 流式输出"| mgr
```

> 除 zygisk 通知外，injector 也可经周期扫描 `/proc` 主动发现应用；两条途径的关系见 §5.1。

> injector 同时维护**两棵** FUSE 树——全局 FUSE（`inject_global_fuse`，挂载于 `/mnt/nsp_global`）与媒体模块专属 FUSE（`inject_media_fuse`，惰性）。二者共用同一 `fuse_daemon` 二进制与 `--rules` 配置，挂载点不同。

### 2.1 injector — 主控

系统级守护，发现目标应用并为其注入 FUSE 挂载。

- **事件循环**：`epoll` 统一管理 inotify（配置变更）、IPC socket、异步挂载完成管道、FUSE ready 管道、定时器（周期扫描）。
- **目标判定**（`inject_target.c`）：包名匹配配置、系统应用过滤、隔离进程过滤。
- **挂载注入**（`mount_manager.c` + `ns_utils.c`）：进入目标进程 mount namespace，挂载 FUSE 并做 bind mount 恢复。
- **IPC / 广播**（`ipc_server.c` / `config_publisher.c`）：接收查询控制命令；以 JSON 经 UDS 发布配置（GET / STATIC / SUBSCRIBE）。STATIC 的 `global`/`apps` 段**复用 config_parser 已加载的 AppConfig 快照**（解析后的视图：路径已归一、内部 `?` 前缀已剥离、规则按确定性顺序排序，含类别段与 App-rules 分文件），不再对 `injector.conf` 做 `sscanf` 旁路重解析，也不触发 `load_config_rules`（那会替换 injector 的 live 配置）；`app_rules` 段仍回显磁盘上 `App-rules*/*.conf` 的**原始文件内容**。

### 2.2 fuse_daemon — FUSE 守护

由 injector 以 `<mnt> --root=< STORAGE_BASE> --rules=<injector.conf> --ready-fd=<fd> [-f -o ...]` 启动（`--mode`/`--global-root-fd` 已删：前者从未被读取，后者在 daemon 侧从未使用；`--root` 必须显式传递，`vfs_bpf_setup` 直接拼接它；日志级别默认 INFO，不占参数位），实现 **32 个** `fuse_operations` 回调（`vfs_ops` 初始化器的赋值成员数；Android 下另有 `.bpf_setup`，共 33 个）。
框架**自带规则能力**（V4 起规则引擎内建，模块只剩后端）：

- **规则决策**（`fw_rules.c`）：本进程内解析 REDIRECT/SANDBOX/HIDE/ALLOW/RO 与 FTP 前缀归属，输出声明式 `NspPathDecision`（见 `src/daemon/fw_rules.h`）；无 `<uid>/` 用户层的路径（挂载点根）不参与规则，直通处理。
- **后端分派**：决策命中 FTP 规则（`rr.is_ftp`）时经 `module_backend_lookup` 定位后端模块并改调其 `backend_*` 方法；未命中则本地直通（`module_backend_active()` 快速路径零开销）。后端模块**从内存副本加载**（memfd），磁盘文件被原子替换或就地覆盖都不会破坏运行中的映像。
- **打开中删除（open-unlink）**：本地路径由 `vfs_rename` 识别 libfuse 的 `.fuse_hidden<16hex>` 隐藏名并**直接 unlink 源文件**（本地 backing 支持 POSIX 的"先删名、后关句柄"），目录里不再出现隐藏文件——与 Android 自带 FUSE 的可见行为一致；删除前的属性快照供后续 `fstat`（内核 GETATTR 常常不带 fh）。后端路径（FTP/SFTP）仍沿用隐藏名：远端立即删除会让正在下载/上传的句柄失去数据源。此外 `.fuse_hidden*` **不是特殊条目**：`vfs_entry_visibility` 不按隐藏名过滤，readdir 看到就按普通条目列举（可 `getattr`/`open`），也不在列举时就地删除——本层本地路径不产生新隐藏名（上面的直删分支），磁盘上出现的残留来自旧版本 daemon 或下层 FUSE（设备上 `/data/media` 由 MediaProvider 的 FUSE 提供时，我们穿过下层 unlink 会让下层 libfuse 把名字改成 `.fuse_hidden` 等 RELEASE 再删），一律保留可见，便于取证与手工回收。后端路径（FTP/SFTP）仍用隐藏名兜底，其隐藏名同样按普通条目可见（只存活到最后一个句柄关闭）。  隐藏名判定必须在 `fw_route` **之前**完成：这次 rename 的真实语义是 unlink，源端按 `NSP_ACL_OP_DELETE` 路由（`rename_is_open_unlink()`），否则 ACL 的「存储根一级条目不可改名」结构规则会把「删除 `/sdcard` 下仍打开的文件」误拒成 EPERM（历史缺陷；回归 `test_open_unlink_toplevel.py`）。
- **uid→包名解析归框架**（`fw_pkg.c` 的 `fw_pkg_resolve`）：uid<10000 判为 `system`；否则查 `uid.map` → 读 `/proc/<tid>/status` 的 `Tgid` + `cmdline`，结果按 uid 缓存（重载时随代际失效）。解析出 `<pre-`/`zygote`/长度<3 的标记为"不可用于段匹配"（只能命中 `[GLOBAL]`），`system`/`unknown` 这类伪包另由 `pkg_resolvable()` 挡在类别层之外。包名是**配置语义的输入**（段匹配键 + 日志 `[pkg(uid)]` 标签），不能只存在于模块里——否则模块缺席时日志写 `unknown`、且 `MONITOR` 的类别层无从计算。规则引擎内部另有一份同源解析（`fw_rules.c` 的 static `br_get_app_cfg`，它需要 pkg 做 `$package` 变量展开与沙箱隔离）：两者同在框架进程内、算法同源、结果一致。

- **worker 线程数**（[fuse_threads.h](../include/fuse_threads.h)）：多线程 loop 的 worker 上限默认 `min(max(4, ncpu), 16)`（4 核 → 4、8 核 → 8、16 核及以上 → 16）。该上限只决定并发余量，不能隔离持共享锁的慢调用，也不能保证多个不可取消 I/O 同时阻塞时仍有空闲 worker。`--fuse-threads=N` 覆盖（`0`=单线程、`-1`=libfuse 默认 10），injector 按 `[GLOBAL] FUSE_THREADS` 下发；启动期参数，改它需重启 daemon。

- **COPY_FILE_RANGE 不接**（`fuse_daemon.c` 启动期调 libfuse fork 的 `fuse_disable_copy_file_range()`）：本 daemon 的 `vfs_ops` 没有 `copy_file_range`，libfuse 因此把请求交给高层回退 `fuse_lib_copy_file_range` → `fuse_fs_copy_file_range`，而后者在判断“操作是否存在”**之前**先取线程上下文（`fuse_get_context()`），上下文缺失的收尾窗口里按小偏移解空指针（现场崩溃栈：`pthread_getspecific` → `fuse_get_context_internal` → `fuse_fs_copy_file_range` → `fuse_lib_copy_file_range`，SIGSEGV）。关掉低层派发后，请求在 `copy_file_range_common()` 处直接拿到 `ENOSYS`，内核据此永久改走 read/write 循环（本 daemon 的 `vfs_read`/`vfs_write`，长期在用的路径），崩溃点不可达。GNU 开发构建链接系统 libfuse 3.18.3 无此 API，调用点用弱引用守卫（缺失则跳过）。

模块架构详见 `modules.md`。

### 2.3 日志子系统

- **log_monitor**：常驻收集服务，经 AF_UNIX `SOCK_STREAM`（抽象地址 `nsp_log_socket`）接收各进程 `log_internal`，并提供 `search`/`stream`/`clear`/`count` 查询。io/sys 自动落盘 `LOG_DIR/io.log`、`sys.log`（`push_log` 单漏斗暂存 64KB，stage 满 / 500ms tick 脏超 1s / 退出时刷盘；单文件超 2MB 轮转 `.1` 单备份，logcat 不落盘）。**行格式**：落盘（`io.log`/`sys.log` 都是）统一为 `时间|LEVEL|msg`（`persist_stage`）；查询与流式的**回包**只有 sys 通道带 LEVEL（`时间|LEVEL|msg`，见 `search_emit_line` 与 `dump_one_entry` 的 `with_level && type == 2`），**io 通道不带**（`时间|msg`，消息体本身即 `[pkg(pid)] [OP] path -> target`）——前端解析 io 时不要按含等级字段去切。`LEVEL` 是 `DEBUG`/`INFO`/`WARN`/`ERROR` **名称**（词法唯一出处 `nsp_log_level_name`/`nsp_log_level_parse`，见 `nsp_log.h`）——排查时可直接 `grep '|ERROR|'`，不必记 `|0|..|3|` 的映射；2026-09 之前的旧文件是纯数字等级，`nsp_log_level_parse` 仍接受，**未知等级字段判为无效行跳过**（不得退化成 `atoi`，否则 `INFO` 会被静默当成 0=DEBUG）。进程间**线协议不变**（`LOG_SYS:<数字>:`），故新旧二进制混跑仍可互通，改的只是渲染。**刷盘任何失败路径都不清空 stage**——暂存区是该批日志的唯一副本，退避期只跳过 `open` 重试，真正写出的数据才移除；stage 耗尽时按行拒收并计入 `dropped`。启动时把 `io.log.1` + `io.log` 载入只读快照，按**紧凑存储**（`DiskEntry` 的 `t`/`level` + 指向字符串池的指针，按实际行长排布）全量容纳，`DISK_READ_MAX`(8MB) 是防异常大文件的硬上界，查询按"磁盘在前、内存在后"拼接——故 `count`/`search` 不受条数截断。
- **丢弃可观测**：接收环（`entries`）满、合并队列（`batch_q`）满、落盘拒收这三处是仅有的静默吃日志点，各自累加原子计数，由 500ms tick 驱动的 `report_drops_once()` **限频（10s 至多一条）**写入 sys 缓冲，`search-sys` / `sys.log` 可查，稳态计数不变则零噪音。异步接收线程结束时置 `_Atomic disconnected`（release），回收方（epoll 通知路径与超时 tick 路径）**先 `drain_async` 抢救环内残留再 `free`**，否则线程末尾入环、notify 与置位错峰的日志会随回收永久丢失。
- **高频「稳定事实」日志按原因限频（`nsp_log_gate`，`nsp_util.c`）**：`LOG_DBG` 在 `log_internal` 里**不受级别过滤**（前身 `LOG_MON` 要求注入/规则转储恒可见，见该函数注释），所以挂在「每次查找 / 每个请求」路径上的调试行**不能靠 `--log-level` 压制**。这类行陈述的是稳定事实而非瞬时事件，逐条上报没有信息增量却能把 `sys.log` 刷满——线上实例：`fuse_daemon` 的 backing 放弃挂接（`vfs_backing_setup` 每个 dentry 查找都走一次，内核不缓存「没挂上 backing」的结论）被媒体扫描器反复触发的 `/0/MM1TT` 单路径刷屏。现统一走 `nsp_log_gate`：首次立即报（带真实路径），其后**每小时最多补一行**，带这段时间被抑制的条数与最近样本（`nsp_log_gate` 本身非线程安全，多线程调用方用一把短锁包住，见 `fuse_daemon.c` 的 `backing_decline_log`）。`vfs_backing_setup` 里 backing 目录 `open` 失败（`BACKING_DECLINE_OPEN`，errno 先存下来再并进样本——限频闸会动 errno）也走同一条出口，理由相同：它同样是每次 dentry 查找都会重来的稳定事实。新增同类高频日志走这条出口，不要退化成逐条上报。

- **日志分档与唯一 loud 出口（二次审计）**：热路径日志只有三种合法形态——①**按通道分档**：合并挂载的三条失败结论（源预检 `合并挂载放弃: 源`、bind `Combined mount FUSE source failed`、挂载后校验 `合并挂载校验失败`）都先问 `combined_mount_is_quiet(args)`（`ns_utils.c` 的唯一判据，`ns_wait_ready` 复用同一份；源/目标预检本身走 `ns_path_fs_probe()` 的三态——FUSE / 非 FUSE / **探测失败**，失败时把 errno 一并带出，只把该 errno 喂给暂态判据，而不是把「探测失败」和「确实不是 FUSE」混成一档）：后台通道（`NSP_READINESS_QUIET`）与就地快试（`readiness_ms ∈ (0, NSP_READINESS_INLINE_MAX_MS]`）只记 DEBUG 并写「合并挂载暂缓」，权威尝试才 `log_ns_error` + WARN/ERROR（bind 失败再按 errno 分一次档：只有 `ENODEV`/`ENOENT`/`EBUSY`/`ENOTCONN`/`EAGAIN` 这类「还没就绪」的暂态才随通道折成 DEBUG，`EPERM`/`EACCES` 等权限拒绝恒 loud——重试 20 次也不会自愈，折掉等于现场无从取证；`statfs` 探测失败（如 `EACCES`/`EIO`）同样只在暂态名单内才降级，否则后台通道也照 loud 报，因为「探测不了」不是「还没就绪」）；回滚成功随通道分档（quiet 记 DEBUG），**回滚失败恒 loud**（应用存储真的不可用），真正的 loud 归宿是重试耗尽那一次（`injector.c` 的「挂载重试耗尽」）。②**单一 loud 出口**：一次挂载失败只报一条（`mount_manager.c` 的「同步合并挂载失败」带 errno；`ipc_server.c` 不再重复「IPC挂载失败」——那条路径的 `-1` 常是「目标进程已退出」，根本不是失败）；一次还原失败只报一条（`perform_app_restore` 的「非目标应用还原失败」带包名，`ns_restore_app_fuse` 与 `ipc_restore_thread` 的同类结论降为 DEBUG，只留 ret/child_err/重试次数等根因字段）。③**结果恒定的逐事件日志必须折叠**：结构条目的 chmod/chown 丢弃、带 ACL 条目的 chmod 丢弃走 `setattr_drop_due()` 且**按原因各自计数**（`DROP_STRUCT_CHMOD`/`DROP_STRUCT_CHOWN`/`DROP_ACL_CHMOD` 三条独立序列，首个 + 每 1024 次，`fuse_daemon.c`；共用一枚计数器会让高频一类吃掉另两类的首条与 1024 序列），后端落点物化的成功行用 `ingest_ok_due()`、失败行按**操作 × errno 类别**分槽 5 分钟一条（`fw_ingest.c` 的 `g_ingest_fail_gate[kind][cls]`，`cls` 由 `ingest_err_class()` 把 errno 归成空间不足 / 权限只读 / 后端不可用 / 其它四类，并写进日志正文；闸门取值在 `g_ingest_fail_mu` 下——`nsp_log_gate` 非线程安全，而物化跑在 FUSE 多 worker 上。只按操作分槽时，「磁盘满」先占掉的那 5 分钟窗口会把随后的 `EACCES` 一起吞掉，两类故障在日志里只剩一条，现场分不清该扩存储还是该查权限）；启动期顶层目录体检里的**用户目录**判据按真机实测放宽：`/data/media/0` 下一级用户建的目录实测就是 0700 / 2700 / 0770 / 2770 四种（差别只在有无 setgid、组有没有权限），旧判据拿默认目录的 2770 硬比，一次启动在 OPD2404 刷 27 条、xaga 3 条同内容 WRN → 现在只认两条真异常（属主缺 rwx、other 有**写**位，`fw_acl_user_toplevel_odd()`；other 只读的 0755/2775 不报——文件自身权限仍管得住内容，报 WRN 只会给测试夹具刷屏），其余静默；剩下的真异常仍逐条一条，故保留折叠：前 `FW_ACL_TOPLEVEL_WRN_DETAIL_MAX`（3）条 + 一条「另有 N 个」汇总（判决不变：用户目录仍不自动修正）。`common.c` 的「落位条... (line truncated to 2000 chars)
- **监控开关单点（`fw_route` + `fw_config_monitor_for`）**：`monitor_on` 是**配置开关而非路径决策**，不能绑在 `nsp_ok`（模块是否给出有效决策）上，也**不由决策结构承载**（V4 起 `NspPathDecision` 已无该字段，`fw_route` 经出参单独给出）。值由 `fw_config_monitor_for(uid, tid)` 给出：按 uid→包名做**三层合并**（应用段显式 > 类别段显式 `[USER_APPS[:uid]]`/`[SYSTEM_APPS]` > `[GLOBAL]`），与模块侧同一套作用域语义（模块内部仍算同一份值，只是不再跨 ABI 回传），结果按 uid 缓存（重载时随代际失效，热路径只读一次原子快照）。**框架为此自建一份 AppConfig 索引**（`config_build_from_view`，与模块同一实现），因此模块未加载/被 ban、路径无 `<uid>/` 用户层、模块未命中规则时开关照样正确——这正是历史缺陷「文件读写一切正常、IO 监控日志静默归零」的根因所在。开关词法唯一出处为 `nsp_switch_on()`（`ON`/`1` 为开），模块侧 `parse_switch_rule` 与框架侧合并共用。
- **ABI V4 的删除项**：`NspPathDecision` 的 `pkg`/`monitor_on` 与 `NspModuleOps.get_pkg` 已从 ABI 移除（该次变更把 `NSP_MODULE_ABI_VERSION` 升到 4；**当前值以 `include/nsp_module.h` 为唯一出处**——已到 5，见 `docs/modules.md` §6.5；旧模块须按新头重编译）。三者在"模块缺席"这一关键场景下本就无从提供，而框架与模块读同一份配置，故不存在语义分叉——包名解析（`$package` 展开与沙箱隔离用）与三层合并计算此前在模块侧的 `br_rules.c` 内，V4 把该文件原样搬入框架成为 `src/daemon/fw_rules.c`（模块侧已无副本），只是不再跨 ABI 回传。
- **丢弃与容量的两项评估结论（勿反复重议）**：① 生产者侧 LOG 环维持 `nsp_comm.c` 的 `kCap=2048` **不扩**——满环覆盖旧数据已由 `nsp_log_report` 限频 5s 上报（"comm: LOG 通道拥塞，覆盖旧数据 N 条"），症结是可观测性而非容量，扩容只抬高内存上界（单槽上限 16KB，理论 32MB→128MB）；② **不恢复** `persist_io_log` 的"无条件落盘"——它写的是独立文件 `persistent_io.log`（非 log_monitor 的 `io.log`）、仅 `NSP_ENABLE_IO_LOG`（debug）编译、且当前无任何查询出口，落了盘也无人可读；真要做兜底须连查询路径一起补，否则只是多一份磁盘 I/O（详见 `common.c` 注释）。
- **log_ctl**：CLI 客户端——查询日志、流式输出、规则编辑（`set-rule`/`remove-rule`/`validate-rules`）、拉取配置广播（`get-config`/`stream-config`）。规则编辑与 `rule_server` 共用 `nsp_rule_file` 行级实现（原子 tmp+rename 落盘）；`--config-dir` 可覆盖配置根（与 `rule_server` 同名选项一致），使其可在临时目录下测试。
- **控制面对端鉴权（B2）**：`rule_server` 与 injector 的 UDS 控制面在 dispatch 前取 `SO_PEERCRED`（`nsp_peer_cred`）核对调用者身份——仅靠 SELinux 域兜底不足（模块骨架的 sepolicy 已允许 `untrusted_app_all` 连 root 的 stream socket，任何本地进程都能发控制命令）。`rule_server` 的**高危命令**（STOP/QUIT/EXPORT_LOGS，以及 `SERVICE` 的 `start`/`stop`/`restart`——它们与 STOP 同等能力：停服、启停 injector/fuse_daemon/log_monitor、把全机访问日志导出到落点）仅 root 或 `NSP_TRUSTED_UIDS`（逗号分隔 uid，启动时读一次；生产由模块的 service.sh 设为管理器 App 的 uid，**未设置时只有 root**）可执行，其余查询/规则编辑命令与 `SERVICE status` 保持开放——`SERVICE` 按 action 判定，只看顶层 `cmd` 会让 `{"cmd":"SERVICE","action":"stop"}` 绕过 STOP 的白名单；injector IPC 要求对端 uid 为 root 或**与自报 uid 相等**（合法发送方只有 zygisk companion(root) 与目标应用自身），否则拒绝——避免任意进程污染 uid→包名映射而使 HIDE/RO 整体失配。
- **LOG_BATCH 协议**：应用还原等"一条日志对应整个挂载周期"的场景，周期内中间日志由 `log_batch_begin/end` 在 `log_internal` 层累积，`log_batch_end` 合并为**单条**（`LOG_KIND_MERGED`）发送。合并日志为单行 `[injector] <条目1>\t<条目2>...`（制表符连接，避免前端按行拆分导致 UTF-8 截断），级别固定 `LOG_DEBUG`。

## 3. 源码布局

```
src/
├── core/                 # 跨进程共享基础设施
│   ├── common.c          # 日志、路径消毒、IPC 收发、时区、cgroup 逃逸、存储路径合成
│   ├── nsp_util.c        # 纯 libc 公共库（UDS 地址、send_all、trim、mkdir_p、daemonize）
│   ├── nsp_comm.c        # 统一通讯线程（全进程唯一发后即忘出口）
│   ├── nsp_ini_store.c   # 通用 INI 段式存储（rule_server 私有静态库，非模块 ABI）
│   ├── nsp_rule_file.c   # 规则文件行级读写（rule_server 与 log_ctl 共享，原子落盘）
│   ├── path_trie.c       # 路径 Trie（零业务依赖，可独立单测）
│   ├── uid_map.c         # uid→包名映射（磁盘持久化 + 内存缓存）
│   ├── sys_pkg.c         # 系统应用包名缓存（pm list packages -s）
│   ├── fast_pid.c        # PID/进程信息快速读取
│   ├── fast_search.c     # NEON 优化子串检索（mountinfo 匹配）
│   ├── crash_dump.c      # 崩溃转储
│   └── build_info.c      # 编译期版本/git 哈希
├── config/
│   ├── config_parser.c   # 规则解析、AppConfig 管理、Trie 构建、变量静态性分析
│   └── path_vars.c       # 路径变量展开、真实目标分类
├── daemon/
│   ├── fuse_daemon.c     # FUSE 回调 + main（框架，含后端分派）
│   ├── fw_rules.c        # 内建规则引擎（REDIRECT/SANDBOX/HIDE/ALLOW/RO + FTP 归属 → NspPathDecision）
│   ├── fw_config.c       # 配置持有者（读取/热重载/下发 + 框架自建索引与 MONITOR 三层合并）
│   ├── fw_pkg.c          # uid→包名解析（框架权威：uid.map → /proc 回退 + 缓存）
│   ├── fd_close_queue.c  # 延迟 close 环形队列（Android backing fd 回收，fdq_*）
│   ├── cfg_watch.c       # 配置目录 watch 对账（App-rules 子目录热更新，cfg_*）
│   └── fuse_thread_naming.c  # 线程语义命名（pthread_create 截持）
├── module/               # 模块框架
│   ├── loader.c          # dlopen 加载/卸载、能力登记、分派、inotify 热插拔
│   ├── fault_fence.c     # 调用围栏（sigsetjmp 崩溃恢复）
│   └── module_guard.c    # 输出校验 + 熔断器
├── modules/              # 热插拔模块（.so）——V4 起只有后端形态
│   └── ftp/              # FTP 存储后端（纯方法模块，无 FUSE 实现）
│       ├── ftp_module.c  #   模块 ABI 入口（NspModuleInfo / init / ops）
│       ├── ftp_conf.c    #   模块配置解析（server 段、port 校验、# 注释边界）
│       │                 #   行级状态机：文件形态与配置下发视图共用一份语义
│       ├── ftp_mux.c     #   控制面 epoll + curl_multi 复用器（连接复用/并发）
│       └── ftp_backend_libcurl.c  #   路径映射 + 读写（数据面每文件独立句柄）
├── injector/             # 注入器（injector/inject_target/mount_manager/ns_utils/
│   │                     #   ns_global_replace/ns_mountinfo/ipc_server/
│   │                     #   config_publisher/reaped_managed）
│   └── global_replace_ctl.c  # 全局替换挂载测试驱动（仅 GNU）
├── zygisk/               # Zygisk 应用创建通知模块（仅 Android，双 ABI）
│   ├── zygisk.hpp        # Zygisk ABI 头（ISC，取自 Magisk，原样收录）
│   └── zygisk_module.cpp # preAppSpecialize 上报 → companion → injector
├── rule/rule_server.c    # 规则控制服务（JSON 行协议）
└── log/                  # log_monitor、log_ctl
```

外部依赖：`libfuse3`（**仅 fuse_daemon 直接用**，规则/后端模块均不链接）、`json-c`（配置广播/日志 JSON）、`libcurl`（仅 ftp_module，≥8.21.0）、`libssh2`（仅 ftp_module 的 SFTP，可选，见 `-Dsftp`）、`iconv`、`pthread`。C23 标准，`warning_level=3`，Release `-O3 -flto`。产物与源文件映射见 `meson.build`。

## 4. 规则系统

由 `config_parser.c`（解析/索引，编译进各进程）+ `src/daemon/fw_rules.c`（匹配与应用，内建进 fuse_daemon）组成。规则语法与作用域见 `config.md`。

### 4.1 双通道存储：Trie + 线性数组

按是否含通配符/变量分两条通道，是性能与灵活性的权衡：

- **纯静态规则**（无 `*?[]`、无 `$`）→ **Trie**（多叉前缀树，按 `/` 分段）。单次查询 O(路径段数)，且一次 `trie_lookup_full` 同时返回 hidden/ro/redirect/ftp 四类命中。绝大多数规则走此快路径。
- **含通配/变量的规则** → 线性数组（`hide_rules[]`/`ro_rules[]`/`redir_rules[]`），逐条 `fnmatch` + 前缀匹配。数量通常很少。

### 4.2 单次操作的热路径

```
FUSE 回调（如 getattr）
  └─ VFS_SETUP_CORE 宏：经 fw_rules_resolve 一次调用取回全部决策
       ① br_get_app_cfg(uid) ──────────── uid→AppConfig（2048 槽 seqlock 无锁读缓存，O(1)）
       ② br_sanitize_and_check_hidden ─── 路径消毒 + Trie 一次性解析（填 TrieMatch）+ 隐藏判定
       ③ br_to_real_path ──────────────── 复用 TrieMatch 的 redirect 结果 → 真实路径
  └─ 写操作额外：br_is_path_ro ────────── 复用 TrieMatch 的 ro 结果
```

`TrieMatch` 缓存使单次操作对两棵 Trie（app + global）的遍历从 6 次降到 2 次。上述整段在 `config_read_begin()`/`config_read_end()` 无锁快照内完成（见 §6）：持槽期间配置不会被替换，`config_read_end` 返回 false 时整个 resolve 重试。

### 4.3 真实路径解析优先级

`br_to_real_path` 按**作用域优先**逐层取首命中（`config.md` §2 的 应用 > 类别 > GLOBAL）：

1. **应用段**：先静态（Trie 命中，`TrieMatch.redir`/`redir_scope`），再线性（含通配/变量的 `redir_rules`）。
2. **类别段**（`USER_APPS[:uid]` / `SYSTEM_APPS`）：同上。
3. **`[GLOBAL]`**：同上。
4. **sandbox 重定向**：`SANDBOX ON` 时，除让位路径（`/Android/data|obb|media` 三个容器本身、应用自身 `/Android/{data,obb,media}/<pkg>`、他包 `Android/data|obb` 子树）之外的访问一律重定向到 `<STORAGE_BASE>/<uid>/Android/data/<pkg>/sandbox/`（目录名默认 `sandbox`，可经 `[GLOBAL]` 段 `SANDBOX_DIR` 配置项覆盖，配置发布单点下发；三层 OFF 否决语义见 `config.md` §2/§3）。`/Android` 本身也在镜像内——应用在它下面新建的条目（`/Android/123.txt`、`/Android/<自己建的目录>`）必须落镜像，落真实目录等于沙盒没开。
5. **fallback**：`STORAGE_BASE/<user_id><sub_path>`。

> Trie 与线性通道是**同一作用域内的等价实现**——Trie 只是静态规则的加速索引，不是更高的优先级层：同层内静态命中先于该层线性规则，但**跨作用域不得互相压过**。旧实现先取「任一作用域的静态命中」再才看线性，于是 `[GLOBAL]` 的静态 REDIRECT 会压过应用/类别段的通配/变量规则（与 `config.md` §2 相反，`test_rules.py` §21 守护）。
> `?` 前缀是内部标记，由 parse 阶段对 ALLOW 和相对路径 REDIRECT 自动生成，表示"相对当前用户存储"。

### 4.4 跨应用隔离

`br_is_other_app_pkg` 判定调用方访问 `/Android/data|obb/<他包>/`。范围只有这两棵子树（`media`/`obj` 历史上不隔离，扩范围会改变既有行为）。隔离与 `HIDE` **同口径**：判定落在 `br_sanitize_and_check_hidden()` 单一出口上，`resolve`（getattr/open）与 `probe`（readdir 条目过滤）共用它，故「看不见 = 打不开」。旧实现只在 probe 侧过滤，任何按名打开的命令都能读到内容（当时只能靠 `HIDE Android` + 逐包 `ALLOW` 临时兜住）。判定现已上移到该出口，probe 各路径仍显式叠加同一判据（快路径不经过 sanitize）。

放行链（顺序即优先级）：目标目录名等于调用方**基础包名**（`com.x:push` 与 `com.x` 同包，`br_pkg_same_base`）时放行；调用方包名不可解析（`system`/`unknown`，即 root 与系统工具）不隔离；`[GLOBAL] ALLOW_CROSS_APP_DATA ON` 全局关闭隔离（默认 OFF = 生效）；**该路径上有显式声明**（`ALLOW`/`HIDE`/`RO`/`REDIRECT` 任一作用域，`br_decl_present`）时隔离让位，交规则层自己裁决——隔离是「没有规则时的默认边界」，不是压过用户配置的硬墙；调用方命中白名单（`[GLOBAL] ALLOW_CROSS_APP_PKGS`，按调用方自身包名，不做 uid 兜底）、platform 签名、或能力档（`fw_rules_cross_app_access`，见下节）即放行。

能力档 `NspXAppAccess`（`fw_rules.h` 的 `nsp_xapp_access_of()` 是排序的唯一出处）：`FULL`（白名单 / platform 签名 / `MANAGE_EXTERNAL_STORAGE`）放行 `data` 与 `obb`，`OBB`（能装包：`INSTALL_PACKAGES` 权限或 `REQUEST_INSTALL_PACKAGES` appop）只放行 `obb`，`NONE` 隔离。这三档对应原生挂载模式的两档（`PASS_THROUGH` 与他包 `obb` 的 `INSTALLER`）；逐格依据即本节三档定义（`FULL`→`data`+`obb`、`OBB`→`obb`、`NONE`→隔离），改档位须同步 `tests/test_rules.py` 与 `tests/test_acl.py` 的放行矩阵。resolve 侧（`br_isolation_blocks`）与 readdir 列举（`br_isolation_hides`）是同一实现 `br_isolation_impl` 的两个入口，差别只在隔离命中时记不记日志；`fuse_daemon` 的列举过滤与 ACL 的 `NSP_PATH_OWNED` 分支调同一判据（前者 `fw_rules_cross_app_access`，后者经 `nsp_xapp_access_of`），三处不会分叉。

**沙盒不参与跨应用裁决，也不接管 `/Android` 的原生子树**：`SANDBOX ON` 的调用方访问下面四类路径时，`br_to_real_path` 的沙盒分支直接落回真实路径，不做镜像改写——他包 `Android/data|obb` 子树（`br_path_other_app_subtree`）、三个容器本身 `/Android/data|obb|media`、应用自己在三个容器里的私有目录（后两者由 `br_path_android_passthrough` 判定）。改写会把原生的判据整个掩盖掉（能力放行者读到空目录，非放行者拿到的 ENOENT 也不是原生那个原因）；容器本身让位还有一层：ACL 把三者当骨架目录（readdir 由 ACL 拒绝），容器里每个 `<pkg>` 要单独按调用方裁决，镜像化后这些裁决全部对着空目录做。这四类之外的 `/Android` 路径（`/Android/123.txt`、`/Android/<自己建的目录>`、他包 `/Android/media/<他包>`）与其它共享目录一样进镜像。旧实现是「沙盒生效即无条件豁免隔离」，那条口子随沙盒让位一并删掉，否则沙盒 ON 反而比原生更松。已知边界：`uid.map` 是 uid→单包名，旧 `sharedUserId` 共享 uid 的两个应用会互判「他包」——现代 Android 上罕见，逃生阀同上（见 `config.md` §4.1）。

**沙盒骨架补建**：规则决策出配置读槽之后补建沙盒落点及其 `Android` 根，不预建 `data/obb/media` 容器；失败只记限频日志，不改已算出的路由。新增 `Android` 物化走 `common_mkdir_storage_child()`：从可信存储根 dirfd 逐组件 nofollow 打开既有父目录，子目录也不跟随符号链接，属性只经固定 fd 继承；`mkdirat` 返回 EEXIST 时不改既有目录属性。它不负责修复原有路径式补建/回调的全部符号链接语义，也不保证 mkdirat 到 openat 之间仍是同一个新 inode。没有永久“已就绪”TLS缓存，删除或配置换路径后仍重验。

**backing 直通只在 media 实例里开**（`vfs_backing_setup`）：全局实例（服务所有被注入应用，dentry 全应用共用）**一个 dentry 也不挂 backing**，全部回落 daemon 全权 mediation。两条理由：① 隔离开生效时 `data`/`obb` 的可见性取决于调用方，backing 之后内核绕过 daemon，per-caller 裁决无从落地（该子树此前直通等于隔离整体失效）；② 更要紧的是 DAC——backing 之后的下层 I/O 由内核在**发起请求的应用进程上下文**里直接打到真实文件（lookup/create/opendir 都按调用方凭证判），而 `/data/media/0` 整棵树归 MediaProvider（`10277:1023`、顶层目录 `2770`、属组 `media_rw`），任何应用都过不了。backing 结论按 dentry 缓存、无法按调用方分别裁决，故共享实例上这条路只能整体关掉（线上实测：只写 `ALLOW /Download` 或不写路径规则时，注入后的应用写 `/Download` 反被内核 EACCES 拒绝）。media 实例（`--media-fuse`，调用方恒为 MediaProvider）保留直通，按路径门 `fw_backing_mediation_required_for()` 逐路径裁决。

`ALLOW` 也算"要求仲裁"的维度（`fw_rules.c` 的 `br_cfg_touches_data()` / `br_cfg_mediates_path()`）：它只声明"这一层放行"，不代表可以让内核代跑 IO。旧实现把 ALLOW 当直通跳过，正是上面 ② 的触发点。代价是全局实例的 I/O 回到全量仲裁路径（等于是把 `--no-bpf` 变成全局实例的恒定行为），换来的是"注入后与未注入行为一致"。

观测：隔离拒绝与 `HIDE` 一样是静默 ENOENT，故 `br_note_isolation()` 记限速 DEBUG（首命中 + 每 1024 次一条，带调用方包名与判定路径），现场据此区分「我们在拦」与 ROM/规则问题。

**probe 的入参契约是带 `<uid>/` 层的原始 FUSE 路径**（引擎自行剥层后匹配，见 `NspQueryCtx` 注释）：两个调用点（readdir 本地扫描、虚拟目录判空）若传剥过层的路径，探针会因「无用户层」直接早退，等于列举侧完全不过滤——HIDE 条目照旧列出而 stat 报 ENOENT（`test_rules.py` §25 守护）。该标志只存在于 `NspProbeResult`（`is_other_app_pkg`），`NspPathDecision` 不携带。`CONFIG_DIR` 下所有访问无条件隐藏。

### 4.5 决策强制（框架单点）

模块只声明「路径该怎么表现」（`NspPathDecision`），**errno 映射与权限策略不由模块决定**，集中在框架：

- `fw_route()`（`fuse_daemon.c`）是所有回调的唯一入口，按操作类别 `VFS_OP_READ` / `VFS_OP_MUTATE` 强制：`appear_missing` → `ENOENT`（**所有**回调统一，写类不再是 `EACCES`）、`read_only` → `EROFS`（root 豁免由框架持有）。`open`/`access` 是否算「写」取决于 `flags`/`mask`（`O_RDONLY` 打开只读路径必须放行），触发条件留在回调内，但判定统一走 `vfs_check_read_only()`。
- **属性一律原样上报底层真实值**：`NspPathDecision` 只携带 `valid` / `appear_missing` / `read_only` / `virtual_kind` 与最终真实路径，**不含**任何属主/权限覆盖字段。V3 时代曾有的 `attr_override`（`NSP_OV_MODE/UID/GID` 位图）与框架侧落实它的 `vfs_apply_attr_override()` 已随 V4 连同 ABI 一起删除——规则语法从未支持该能力、引擎恒不置位，属「无生产者」的预留实现，违反 YAGNI。删除理由：挂载只带 `allow_other` 而无 `default_permissions`，内核对 `open/read/write` 本就不做 DAC 判定（仅 `access(2)` 下发 `FUSE_ACCESS`，且由 root 守护进程执行的 `access()` 必然通过），模块也不具备 POSIX DAC——伪造属主拦不住任何访问，只会误导读取方。`readdir` 的 filler 只消费 `st_ino` 与类型位（`fuse_add_direntry` 不读 uid/gid），故条目侧的属主赋值同样是死代码。（历史注记见 `fw_rules.h` 的 `NspPathDecision` 头注释。）
- **早年的「默认伪造模式」（属主改写为访问者、重定向目录强制 0777、skel 目录强制 0755）连同 `--preserve-perms` 开关同样已删除**，与上一条同一理由。
- **共享存储的落点形状由树决定，新建与落位同一口径**：`nsp_new_entry_attrs()` 收尾新建条目（create/mkdir/mknod/symlink 与父目录补建，见 §4.2 的沙盒/新建条目路径），`nsp_rehome_moved_entry()` 收尾 rename 落位（rename 不产生新条目，条目会带着**来源树**的属主与 mode 落地）。两条路径共用的规则是：属主/属组跟随父目录；落点在共享存储（`<存储根>/<用户层>` 且不在根层 `Android/{data,obb,media}`）时，mode 再按固定形状补位——文件 0660、目录权限位 0770（顶层默认目录按 AOSP 规范是 2770），只加位不减位，目录的 setgid 跟随父目录；SELinux 上下文照抄父目录。宽度为什么固定：MediaProvider 自己建条目就是这两个位，按父目录实际位去推会多出 0664/0661 之类的第四条形状；调用方 mode 仍然有效，只是不能再把共享存储里的条目削得比树更严。原因在可访问性而不在美观：MediaProvider 按调用方凭证做 DAC，`属主是某个应用、mode 0600` 的条目除写入者自己以外全部 `EACCES`（实测：同目录 0660 且属组 `media_rw` 可读，0600 或属组是应用自己的 0660 都不可读）。判据只按落点归类、**不按「属主是否与父目录相同」**：私有树与共享存储可能同属一个 uid（私有树里的文件本就归应用），属主一致却正是来源 mode 被削成 0600 的现场——旧实现按属主早退，于是这条路上根本没补位。私有树（根层 `Android/{data,obb,media}`）的落点按另一条窄口径处理：`nsp_rehome_moved_entry()` 仍直接早退（rename 进私有树不补位），新建的**普通文件**在 `nsp_new_entry_attrs()` 里只补属组读写位（0060）。私有树的属主与属组由 installd 体系给出（包目录 2770 归 `ext_data_rw`），能穿过包目录的只有全盘访问能力应用与系统组件（MediaProvider 的直通视图、MES 文件管理器），而应用下载到私有树的条目常被自己的 umask 削到 0600，这批身份便读不到（实测 MediaProvider 身份读 0600 条目 `EACCES`、读 0660 条目成功）。只补组位：不加 o 位（不暴露给任意应用）、不加 x 位（不造可执行文件）、不动属主位（显式建的 0400 不会变成可写）。目录不补——树的隔离靠目录位，连目录一起放宽才会造出第二个共享存储；setgid 继承与私有树里原有的 0700/2700 口径不变。符号链接跳过（chmod 会穿透链接）。这不是把属主「伪造成访问者」（上一条），而是把条目的归属与宽度换到它现在所在的树。回归 `tests/test_entry_perms.py`、`tests/test_move_landing.py`。

> 位图而非「特殊值哨兵」：若用 `mode == UNSET` 表示不改，模块惯用的 `memset(out,0,...)` 会静默变成「权限清 0 + 属主 root」。位图让零初始化等于「什么都不改」。

收敛前，`hidden`/`ro` 判定散落在 27 个回调里各写一遍（写类还各自映射 `EACCES`），新增回调极易漂移。回归见 `tests/test_decision_enforce.py`（逐回调 errno 矩阵）。

### 4.5.1 访问控制（`fw_acl.c`，对齐 Android 原生 FUSE 的用户态策略层）

挂载层我们与 AOSP 等价：**都不加 `default_permissions`**（AOSP vold 注入挂载参数处有明确注释：不想让内核在路由到 daemon 之前做低层权限检查），属主/权限由 daemon 侧合成。AOSP 的唯一门是 FuseDaemon 的 is_app_accessible_path()（uid < `AID_APP_START`(10000) 直接放行、卷根不可列举、`Android/data|obb/<pkg>` 他包一律 `ENOENT`、`.nomedia` 放行），媒体语义再外包给 MediaProvider 的 13 个 JNI 判定。旧版本我们**完全没有这一层**：daemon 以 root 执行全部 syscall，任意应用可删改挂载内任意文件。

现在的落地方式与「决策强制单点」同一纪律：

- **唯一执行点** `fw_acl_check()` 由 `fw_route()` 在规则决策**之前**调用一次（每次调用即「这个调用者能不能碰这条路径」），回调里不得再写访问判定；`tests/test_acl.py` 的静态契约断言 `fuse_daemon.c` 里 `fw_acl_check(` 只能出现一次。
- **判定表只有一份**：纯函数 `fw_acl_decide(q, id)`（可直编单测，不依赖全局状态），路径分类 `fw_acl_classify()` 集中处理「卷根 / 骨架目录 / 他包私有目录 / `Android/media` / 顶层条目 / 普通路径」，不散落字符串比较。
- **名字比较与内核同口径**：存储卷整棵树带 f2fs casefold，内核按 `UTF8_NFDICF`（NFD + 删除 `Default_Ignorable_Code_Point` + 全量 casefold）比名字，`Android/data` 中间插一个零宽字符在内核眼里仍是同一个目录。与固定字面量的比较因此统一走 `acl_seg_eq()`，容器判据另抽 `fw_acl_is_android_container()` 供列举过滤复用：两侧先跳过默认可忽略码点，再把 ASCII 大写折小写。折叠只施加于「与固定字面量比名字」，不整段拒绝含可忽略码点的路径——emoji ZWJ 序列照常可见可读，段切分与真实路径也不因此改变。码点表按内核 `UTF8_NFDICF` 的实测边界枚举，与 Unicode 表的唯一差异是不含 U+180F（本机内核上它不参与折叠，纳进来会把两个不同目录当成一个）。
- **三码不混用**：`ENOENT`=看不见（他包 `Android/data|obb`）、`EACCES`=存在但不许（骨架目录列举、顶层结构违规、`access` 的 X_OK）、`EPERM`=结构层不许（骨架/顶层目录的增删改名）。
- **配置耦合只有一处**：「他包私有目录不可见」沿用既有 `[GLOBAL] ALLOW_CROSS_APP_DATA`（`fw_rules_cross_app_isolated()` 是开关唯一出处），否则这条 AOSP 默认会让显式放行的用户突然失效；跨应用放行白名单（`[GLOBAL] ALLOW_CROSS_APP_PKGS` → `fw_rules_cross_app_pkg_allowed`：按调用方自身包名精确匹配，独立于 appops）、platform 签名、能力档（`fw_pkg_manages_external` 的 `MANAGE_EXTERNAL_STORAGE` 与 `fw_pkg_can_install_packages` 的能装包判据，同一次 appops 查询，受 `[GLOBAL] ALLOW_CROSS_APP_BY_CAPABILITY` 控制、**默认开**）与**同 uid 多包豁免**（`fw_pkg_uid_for_package` 解析目录属主 uid，与调用方 uid 相同即同一 app 身份——Linux DAC 只认 uid）都在 `fw_rules` 的隔离判定同点叠加。`legacy storage` 不再是跨应用放行依据：Android 16 已无 legacy 挂载模式，它只影响非私有路径的写入语义。ACL 侧不另写一套判据——`NspAclIdentity` 只承载事实（白名单/特权/能力位/能装包位），档位由 `nsp_xapp_access_of()` 判。
- **启动期顶层权限体检对齐 AOSP**：`fw_acl_repair_storage_toplevel()` 以 `02770` 为**默认目录**的规范值（`/data/media/<uid>` 顶层由 vold 建出来就带 setgid），默认目录里的 `0770`/`0700` 等损坏值修到 `02770`；用户自建目录不按 2770 判（实测正常形态 0700/2700/0770/2770，只有属主缺 rwx 或 other 有写位才告警；0755/2775 这类只读暴露不报），一律不自动改；非默认目录里的厂商容器（2771，如小米 `HyperOS_Sandbox`）是 ROM 建的沙箱目录，权限由厂商定，合法静默不告警也不修正；默认目录即便损坏成 2771 仍按规范修回 02770。AOSP 规范是 2770，把合法 setgid 当异常、或把损坏目录修到 0770，都会抹掉目录语义。回归 `tests/test_acl.py` §N。
- **fail-open 名单明确**：uid < 10000（root/shell/system）与包名解析失败一律放行——ACL 是「多一道门」，不能变成单点故障（解析失败把应用挡在自己的 data 目录外比越权更难排查）。能力位（`MANAGE_EXTERNAL_STORAGE` / 能装包，appops 判定）不是 fail-open 项而是档位输入：**仅在 `ALLOW_CROSS_APP_BY_CAPABILITY ON 时**参与跨应用裁决，关着时 ACL 与规则层都不查 appops（顶层目录创建那条旁路除外，见下条）。
- **顶层目录创建的能力旁路独立于该开关**：`NSP_PATH_TOPLEVEL` 的 `MKDIR` 分支在 `id->manage_external` 为真时直接 `NSP_ACL_ALLOW`（`src/daemon/fw_acl.c`），对齐 AOSP `shouldBypassFuseRestrictions`；原生里持有 All files access 的应用走 lowerfs 直通、根本不进 FUSE 结构规则，本项目把所有应用收进代理视图后必须补回，否则文件管理器建不了顶层目录，而同目录建文件却成功。该能力位由 `fw_acl_check` 的 `acl_fill_capabilities(q, id)` 按需补齐：路径分类为 `NSP_PATH_TOPLEVEL` 且 `op == NSP_ACL_OP_MKDIR`（与 `ALLOW_CROSS_APP_BY_CAPABILITY` 无关，开关 OFF 也查），或路径分类为 `NSP_PATH_OWNED` 且总闸开着（此时一次查询同时得到两个能力位）。其余回调不付这次查询。回归 `tests/test_acl.py`、`tests/test_acl_nonintrusive.py`。
- **与 AOSP 的有意差异（超集，不是缺省）**：普通条目的 `chmod`/`chown` 下发到 backing（AOSP 的 `handle_setattr` 静默丢弃 mode/uid/gid 变更），因为我们的 backing 是真实文件系统、属性可以真的保存；结构条目（`fw_acl_is_structure_entry`）的 `chmod`/`chown` 与带 `system.posix_acl_access` 条目的 `chmod` 静默丢弃后成功（放行等于给每个应用一个把 `/sdcard/Download` 改成 0700/2700 的开关）；`access(X_OK)` 对文件保守放行、留给内核在 exec 时按 `MS_NOEXEC` 拒绝（回调里判 ACL 时还拿不到 stat，宁可多一层也不误伤目录的 X_OK）。

回归：`tests/test_acl.py`（47 条纯逻辑断言 + 静态契约）。

### 4.6 虚拟目录性质（`virtual_kind`）

引擎在决策里额外给出 `NspVirtualKind`（`NspPathDecision` 与 `NspProbeResult` 各带一份），只用于**让重定向的虚拟名字在视图里自洽**，不参与规则求值、不改变重定向指向：

| 取值 | 含义（全部按 `REDIRECT <vpath> <target>` 的**第一参数**理解） | 框架动作 |
|---|---|---|
| `NSP_VK_ANCESTOR` | 该路径是某虚拟前缀的**祖先** | 底层缺失时合成目录属性；`rmdir` 前用 `fw_virtual_dir_empty` 判空（祖先恒非空） |
| `NSP_VK_TARGET` | 该路径**本身**是某虚拟前缀（会被重定向） | 同上合成目录；且 readdir 逐条目探针**跳过真实同名条目**，改由虚拟目录合成提供该名字 |
| `NSP_VK_NONE` | 普通路径 | 无特殊处理 |

`ANCESTOR` 优先于 `TARGET`（祖先性质决定是否合成目录，语义更强）。消费点集中在 `fuse_daemon.c` 的 `getattr`（缺失时合成 `S_IFDIR`，mode/属主继承上级目录）、`readdir`/`opendir`（容忍虚拟目录的底层 `ENOENT`/`EACCES`）、`readdir` 条目过滤、`rmdir`。

**命名陷阱**：`NSP_VK_TARGET` 与 `trie_is_redirect_target()` 的名字都沿用历史，判的是「**虚拟前缀**」，**与"重定向的真实目标（第二参数）"无关**——真实目标仍是普通路径，照常列举与访问。因此 `REDIRECT /Shadow/ /Docs/` 的可见效果是：列表里的 `Shadow` 指向 `/Docs`（真实同名条目不再单独出现），而 `Docs` 本身依旧可见可读。

**为什么"跨作用域并集"不构成偏差**：`br_is_redirect_target` / `br_is_virtual_ancestor` 对**调用者生效的三层**（本应用段 + 该调用者的类别段 + `[GLOBAL]`）取并集，而 REDIRECT 的"是否存在"本来就是这三层的 OR（首命中只决定**指向哪**），故并集 ≡ 调用者的生效规则集。已实测：非生效层（如调用者走 system 分支时写 `[USER_APPS:0]`）写虚拟前缀既不遮蔽真目录、也不生成幻影目录；生效层则正常遮蔽/合成；作为重定向**目标**的真实目录完整可见。

### 4.7 FUSE 事件通道（`fw_events`）

**目的**：让扫描侧（MediaProvider 侧进程 / Media-Provider-Manager）不必整树重扫——**谁写过什么**由 FUSE 侧直接告诉它。本项目**不扫描媒体、不建索引、不生成缩略图**，只回答「这个路径现在是什么」和「刚刚有谁写过它」；判断"要不要进媒体库"完全是对方的事（分工见 MPM 仓库的 `FUSE-EVENTS.md`，接口 v5 已冻结）。

**开关**：`[GLOBAL] FUSE_EVENTS`，默认 **OFF**。关闭时 `fw_events_start()` 在创建任何线程/socket **之前**返回：零线程、零 socket、零堆分配；IO 路径上只多一次 `relaxed` 原子读（`fw_events_active()`）。

两条 AF_UNIX **抽象命名空间** socket，都由 `fuse_daemon` 提供：

| socket | 类型 | 方向 | 用途 |
|---|---|---|---|
| `nsp_fs_events` | `SOCK_DGRAM` | 服务端推送 | 客户端 `{"cmd":"SUBSCRIBE","reply":"<自己的抽象地址>","filter":{"types":[...]}}`，此后收 NDJSON 单行（≤1KB）：`write_done`/`write_denied`/`media_refresh`/`ping` |
| `nsp_fs_query` | `SOCK_SEQPACKET` | 一问一答 | `{"cmd":"QUERY","v":1,"spath":"<绝对存储视图路径>","uid":N,"seq":N}` → `{"v","seq","ok","exists","denied","reason","scope","rule","spath","rpath","vol"}`（`scope`/`rule` 是归因，见下） |

**通道身份 ≠ 被查询身份**：两条 socket 都用 `SO_PEERCRED`/`SCM_CREDENTIALS` 校白名单（root(0)/system(1000)/media_rw(1023) + **自动解析的 MediaProvider 进程 uid** + `[GLOBAL] FUSE_EVENTS_UIDS` 追加），**只回答"对端有没有资格连"**；事件里的 `uid/pkg` 由 daemon 按被代理的调用者解析，QUERY 里的 `uid` 直接采信请求方声明的值（调用者是 MediaProvider 一侧，它知道真正发起扫描的应用是谁）。

