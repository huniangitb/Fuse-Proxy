# 贡献与维护规范

Android 13+ 用户态 FUSE 存储代理，C23 + Meson/Ninja。仓库文档与提交信息**用中文**。

本文是**流程**的权威出处：怎么开工、代码放哪、什么不能碰、提交前要过哪些门。
技术细节在 `docs/`（见 `docs/README.md` 的归属表），构建陷阱与逐套件判别性细节
在 `AGENTS.md`。

## 1. 开发流程

1. **先读对应文档**：架构 `docs/architecture.md`、模块 `docs/modules.md`、
   配置语法 `docs/config.md`、测试 `docs/testing.md`。
2. **按归属写代码**（见 §2）。
3. **同步测试**：改了行为就地补用例，并按 `docs/testing.md` 的映射表跑全绿。
   新套件按 `docs/testing.md` §9 的清单登记。
4. **自测验收门**：`python3 tests/run.py`（日常）/ `scripts/acceptance.sh`（提交前）。
5. **提交**：标题说清「做了什么更改」，正文按需直接描述改动（见 §5）。

### 1.1 分支模型（`main` / `dev` / `feature/*`）

| 分支 | 定位 | 规则 |
|---|---|---|
| `main` | 稳定/生产主线，永远可部署 | **禁止直接提交**；只接收来自 `dev` 的合并（及必要的紧急修复） |
| `dev` | 开发/集成分支，日常工作的默认目标 | **禁止直接提交**；功能必须经 PR 合入 |
| `feature/*` | 短期功能分支，从 `dev` 切出 | 完成后合回 `dev`，随即删除 |

**GitHub 默认分支是 `dev`**：clone 下来就在这条线上，日常只需 `git pull --ff-only`；
所有改动一律开分支，不要直接提交到 `dev` 或 `main`——两个长期分支都开了保护，直接
`git push` 会被拒（见本节末段）。

整洁度靠 `feature/* → dev` 的 **squash** 达成；长期分支健康靠 `dev → main` 的
**常规 merge commit** 维持——不要把 `dev` squash 进 `main`，否则两条历史分叉，
下次合并要重复解同样的冲突。

本地流转：

```sh
git switch dev                              # 默认分支，先同步
git pull --ff-only
git switch -c feature/<名> dev              # 新功能一律开分支
git commit ...                              # 在 feature/* 上提交，过 §4 验收门
git push -u origin feature/<名>
gh pr create --base dev --head feature/<名> # 开 PR
gh pr merge --squash --delete-branch        # squash 合入 dev，源分支随即删除
```

分支保护（GitHub 仓库设置，`main` 与 `dev` 各一份，2026-11-15 已启用）：默认分支
是 `dev`；两个分支都要求先开 PR（`required_approving_review_count = 0`，自己可以合并
自己的 PR）、禁止 force-push 与删除、要求解决对话、合并后自动删源分支
（`delete_branch_on_merge = true`）、`enforce_admins = true`（管理员不豁免）。

「`main` 只从 `dev` 合并」只能靠评审把关：GitHub 的分支保护没有「限定来源分支」
这项设置。紧急修复可以从 `feature/*` 直接开 PR 到 `main`，但要在 PR 描述里写明
为什么跳过 `dev`；其余情况一律走 `dev`。

本节写错要就地改时，先临时关保护、改完再开回来，别用 `--force` 硬顶：

```sh
gh api -X DELETE repos/<owner>/<repo>/branches/dev/protection
# …改完推上去…
gh api -X PUT repos/<owner>/<repo>/branches/dev/protection --input -
```

最后那条的 stdin 是关闭保护前 `gh api …/branches/dev/protection` 打出来的同一份 JSON。

## 2. 代码归属

同一能力只能有一份实现，放错位置就会出现「各文件私刻副本」然后缓慢分叉。

| 代码性质 | 去处 |
|---|---|
| 纯 libc、无全局依赖的公共工具 | `src/core/nsp_util.c`（**禁止各文件私刻副本**） |
| 依赖项目全局（`g_real_root`、日志、SELinux） | `src/core/common.c` |
| 跨进程/跨模块常量 | `include/nsp_constants.h`（唯一出处） |
| 日志级别与宏 | `include/nsp_log.h`（唯一出处） |
| 规则决策、uid→包名、MONITOR 合并 | 框架侧 `src/daemon/fw_rules.c` / `fw_pkg.c` / `fw_config.c`——**不要放进模块** |
| 后端存储能力（FTP 等） | `src/modules/<名>/`，只实现 `backend_*` |

两条配套约定：

- **新增跨文件函数必须带域前缀**（`fw_*`/`vfs_*`/`nsp_*`/`common_*`/`fdq_*`/`cfg_*`/
  `ns_*`… 完整清单见 `docs/architecture.md` §7）。
- **`nsp_util` 是树内共享实现，不是模块 SDK 的公开 ABI**：第三方模块只能依赖
  `include/nsp_module.h`（及其代含的公开头），否则 ABI 链接例外保不住。

## 3. 红线（破坏即回滚）

1. **同一模块 ABI 版本内不改 `fuse_daemon` 导出表公共符号签名**——已编译模块靠
   `b_lundef=false` + `--export-dynamic` 解析它们。授权升 ABI 时允许破坏签名/删字段，
   但必须递增 `NSP_MODULE_ABI_VERSION` 让加载器拒绝旧版本
   （见 `docs/modules.md` §3/§6.5），**不得静默改变既有版本的语义**。
2. **不破坏「REDIRECT 虚拟前缀不含 user_id，FUSE 层剥离 `/0/` 后再匹配」约定。**
3. **路径合成走 `common_*` 唯一出口**：禁止裸拼 `STORAGE_BASE "/%d…"`；
   `MAX_PATH_LEN` 放不下时**返回 -1 而非截断**。截断会**放大** HIDE/RO 的命中范围
   （更短的前缀匹配更多路径），属安全缺陷而非显示问题。
4. **决策强制只在 `fw_route` 单点**：新增回调必须走
   `VFS_SETUP_CORE(path, VFS_OP_READ|VFS_OP_MUTATE)`，不得自行手写 hidden/ro 判定
   ——那正是 V3 收敛掉的漂移来源。
5. **YAGNI**：不留无调用者的预留实现。
6. **文档即契约**：文档与实现冲突时按文档改实现；文档没写清的决策列为待裁决，
   不臆断。

## 4. 提交前验收门

完整定义与证据要求见 `docs/testing.md` §4。一条命令跑完：

```bash
scripts/acceptance.sh
```

最低要求（全绿方可提交）：

| | 门 | 判据 |
|---|---|---|
| G1 | GNU 构建 | 零**新增**代码告警（基线见 `docs/testing.md` §4） |
| G2 | Android 交叉构建 | 产物齐全；`src/zygisk/*.so` 的 `readelf -d` 无 `libc++_shared.so` |
| G3 | 文档/台账一致性 | `python3 tests/test_docs_sync.py` 通过 |
| G4 | 全量测试 | `python3 tests/run.py --all --strict` 退出码 0，gap 为 0 或逐条记录原因并确认非产品缺陷 |
| G7 | **判别性** | 新增回归用例**在旧实现上失败**（见下） |
| G8 | 层级诚实 | 结论写清覆盖到哪层；L3/L4 未做就写未做 |

G5（ASan+UBSan）与 G6（宿主隔离）较重，按改动面酌情跑——碰内存/并发/挂载的改动
必跑。

### 判别性：本仓库最重要的一条

**新增回归用例必须能在旧实现上失败**，否则它只是「跑了一遍」而没有验证力。
本仓库的套路是把旧实现副本编进测试：

```bash
FTP_BACKEND_SRC=<git show HEAD:旧副本>   # FTP 后端
FW_CONFIG_SRC=<旧源码>                   # fw_config
FDQ_SRC=<旧实现>                         # 延迟 close 队列
PROBE_VARIANT=old                        # 透传探测
```

或直接 `cc` 编译旧源码副本 + `-Wl,--wrap=<函数>` 注入失败。写完用例请**实测它在旧
实现上失败**，并在提交信息或 `AGENTS.md` 映射表里写明判别信号是什么
（看 errno 还是看记账？看日志还是看标记文件？）。

两个常见陷阱：

- **别靠 grep daemon 日志判别**：daemon 日志走 UDS 交给 `log_monitor`，测试进程拿到的
  `daemon.log` 恒为空，靠它判别会把真缺陷误报成环境问题。用模块侧标记文件或套件自记
  的事件文件。
- **两侧 errno 相同不等于没区别**：例如后端越界回包被内核拒收时，新旧实现都返回
  EIO；判别要看**记账**（模块是否被熔断、`module_errors.log` 有无记录）。

## 5. 提交规范

**默认只写一行 `<type>(<scope>): <做了什么更改>`；正文仅在原因无法从标题看出时追加。** 本节是规则的权威
出处，`scripts/commit_msg.py lint` 是它**唯一**的可执行形式——改规则要同时改两边，
`tests/test_commit_msg_lint.py` 会拦住漂移。

每个 clone 装配一次（写进 `.git/config`，不随 clone 传播）：

```bash
scripts/setup-hooks.sh     # core.hooksPath=.githooks + commit.template=.gitmessage
```

- `.githooks/commit-msg` 在每次提交时校验，不合规**当场拒收**并逐条给出原因
  （`git commit --no-verify` 可绕过，评审可见，别默认用）。
- `.gitmessage` 在编辑器里预填骨架。注意 `git commit -m` **不加载模板**——模板只是
  效率优化，钩子才是约束。

### 5.1 标题

`<type>(<scope>)!: <做了什么更改>`

- **type**：`feat` / `fix` / `docs` / `style` / `refactor` / `perf` / `test` / `build` / `ci` / `chore`。
- **scope 从下表选，不得自造**；同一个文件只允许一个 scope，无明确归属可省略。
  省略或写错时，校验器会按**本次改动的文件**给出建议（如 `src/modules/ftp/…` → `ftp`）。
- 用**祈使句**写「做了什么」：目标 ≤ 50、**硬上限 72 显示列**（中文按 2 列计），中文摘要另受 ≤ 25 字限制，
  句末不加句号。口径是**显示宽度**不是字符数：40 个汉字是 40 字符却占 80 列，终端
  必然折行——按字符数计的校验器（如 commitlint 的默认口径）会把它放行。
- **不把内部计划/评审编号（`B1`/`C9`/`A26`…）写进标题**——仓库外无人知道它指什么，
  需要追溯就写进正文。
- 标题里出现 `+` / `；`，说明一个提交塞了多件事，**新提交**应按 §5.3 拆开。

| scope | 覆盖范围 |
|---|---|
| `fw` | 规则决策、uid→包名、MONITOR 合并（`src/daemon/fw_rules.c`、`fw_pkg.c`、`fw_config.c`） |
| `fuse` | `fuse_daemon.c` 与 FUSE 回调、虚拟路径、backing |
| `module` | 加载器 / ABI / 围栏 / 熔断（`src/module/`） |
| `ftp` | FTP 后端与 mux（`src/modules/ftp/`） |
| `injector` | 注入主控、挂载序列、zygote 追踪 |
| `zygisk` | Zygisk 通知模块（`src/zygisk/`，Android 双 ABI） |
| `log` | 日志链路（`src/log/`、`log_ctl`、`log_monitor`） |
| `rule` | 规则文件编辑与 `rule_server` 协议 |
| `config` | 配置解析、段头、路径变量 |
| `core` | `nsp_util` / `common` 等公共实现（`src/core/`） |
| `build` | Meson、交叉构建、打包 |
| `scripts` | `scripts/` 下的运维与验收脚本 |
| `test` | 测试夹具与驱动本身 |
| `docs` | 仅文档 |

### 5.2 正文（中文，可选，最多 3 行）

**只在「为什么」无法从标题看出时才写**：最多 3 行，每行 ≤ 72 显示列，只写原因/影响。
不写背景、解释、列表、测试计划、复述 diff、罗列文件、空话与模板词（comprehensive/
robust/seamlessly/本次提交/我们/修改了多个文件）；取舍论证与取证放 `docs/testing.md`
或 PR 描述。标题已说清改动的，正文必须省。

正文每行 **≤ 72 显示列**（含 URL 的行与 4 空格缩进的代码块豁免）——`git log` 缩进 4 列
后仍不折行。正文用真换行，**不要写字面 `\n`**（shell 里漏写 `$'…'` 就会这样，GitHub
上会渲染成一整行）。示例：

    fix(fuse): readdir 的 probe 入参补上 <uid>/ 层

    probe 与 getattr 现在走同一套前缀剥离，HIDE 条目不再出现在父目录的列举结果里。

### 5.3 粒度

- 多个功能拆多个提交，每段**逐段可编译**，被依赖的修复排在前面。不要攒一个大提交。
- 纯格式化 / 纯机械改动单独成提交，并把哈希加进 `.git-blame-ignore-revs`。

### 5.4 校验清单

`scripts/commit_msg.py lint` 逐条实现下表；任一「拒绝」项命中即退出码 1，提交被拒。

| # | 规则 | 判据 |
|---|---|---|
| 1 | 默认只写标题一行 | 有 body 时最多 3 行（footer 不计），超拒 |
| 2 | 标题 ≤ 72 显示列；中文摘要 ≤ 25 字 | 目标 50，超出仅提示；> 72 或 > 25 汉字拒绝 |
| 3 | type / scope 取自词表 | scope 只能一个；`B1` 这类内部编号单独报错 |
| 4 | 摘要用祈使句写「做了什么」 | 过去式（修复了/修改了…）与模板词、空话即拒 |
| 5 | 标题无句号、无 `+` / `；`、无内部编号、无原因/影响/测试计划字样 | 任一命中即拒 |
| 6 | 标题与正文之间空一行 | 否则拒 |
| 7 | 正文每行 ≤ 72 显示列 | 含 URL 的行与缩进代码块豁免 |
| 8 | `!` 与 `BREAKING CHANGE:` 成对；trailer 在正文末尾且空一行 | 否则拒 |
| 9 | 不得引用未入库的本地材料 | 黑名单：`.workbuddy-ai`、`review-findings-*`、`review-todo-*`、`.zcode`、`reports/` |
| — | `Merge` / `Revert "` / `fixup!` / `squash!` | git 生成，整体跳过 |

### 5.5 CHANGELOG（让规范有回报）

CHANGELOG 由提交历史生成，复用同一份 conventional 解析，不必手工整理发布说明：

```bash
python3 scripts/commit_msg.py changelog                        # 最近 tag..HEAD（无 tag 时为全部历史）→ stdout
python3 scripts/commit_msg.py changelog --output CHANGELOG.md  # 已存在则在首个标题后插入
```

`--output` 是插入新段、不覆盖旧段：重复执行会累积多个 `##` 小节。整份重建请用
stdout 重定向到 `CHANGELOG.md`；每行括号里的短哈希对应本仓库提交，
`git show <短哈希>` 可复核。

### 5.6 正文超宽了怎么办

钩子拒收时不必手工数格子，让工具折：

```bash
python3 scripts/commit_msg.py lint --fix .git/COMMIT_EDITMSG   # 先折行，再校验
python3 scripts/commit_msg.py wrap .git/COMMIT_EDITMSG         # 只折行，不校验
```

`--fix` / `wrap` 只折**正文**（标题超宽是「该重写」而不是「该折行」），并且：列表项保持
结构、URL 不拆断、4 空格缩进的代码块原样保留、结果**幂等**（再跑一次不会变）。

### 5.7 正式发布（版本 tag + GitHub Release）

`dev` 上的自动预发布（`v<提交数>`、`--prerelease`、名称带 `-Test`）只是测试包。
正式版从 `main` 出，版本号写死，资产含符号包。版本号按 `V2.x.y`：主版本 `2`
固定；`x` 只在功能性变更时递增，`y` 只在缺陷修复时递增（只含缺陷修复的版本
为 `V2.0.1`）：

1. `dev → main` 开 PR 并用**常规 merge commit** 合入（`gh pr merge --merge`），
   不要把 `dev` squash 进 `main`（§1.1）。
2. 在 `main` 上过验收门 `scripts/acceptance.sh`（G7/G8 人工确认照旧）。
3. 把 `CHANGELOG.md` 的 `## 未发布` 改成正式版本段（如 `## V2.0`），随发布提交合入。
4. 构建发布产物：主包 `scripts/android-build.sh build_android`；符号包
   `scripts/android-build.sh build_android_sym -Dbuildtype=release -Db_lto=false
   -Dstrip=false -Dc_args=-g -Dc_link_args=`（主构建已 strip，符号只能另建）。
5. 用 `module-template/` 的临时副本做骨架（静态骨架不注入产物），打包：
   `scripts/pack-module.sh -m "$SKELETON" -b build_android -s build_android_sym
   -o <输出>/Namespace-Proxy-2.0.zip --release -v 2.0`——`--release` 让
   `module.prop` 的 `version` 取 `-v`、名称去掉 `-Test`，`versionCode` 仍是
   提交数；默认同时产出 `-symbols.zip`。
6. 在 `main` 上打 annotated tag 并推送：`git tag -a v2.0 -m "…"`、
   `git push origin v2.0`。
7. 建正式 Release（**不带** `--prerelease`），资产为模块 zip 与符号包：
   `gh release create v2.0 <zip> <zip>-symbols.zip --title "Namespace-Proxy V2.0"
   --notes-file <发布说明>`。

## 6. 设备操作（生产级隔离）

**真机视为生产环境。** 设备命令一律 `adb shell 'su -c …'`，
**禁止裸 `adb shell` 做变更**。动手前完整读 `AGENTS.md`「设备操作」一节。

内核强制的部分（不靠自觉）：

- 测试 I/O 一律 `su shell` 降级执行（uid=gid=2000、`CapEff=0`）；设备脚本开头先断言
  这次确实降了级，不满足就直接退出。
- root 只用于建/卸挂载（`/dev/fuse` 0600 只能 root 开），每次提权留一行日志。
- backing 只用 `/data/local/tmp/nsp_safe` 下的合成 fixture——**生产 backing 永不进
  测试挂载**；需要真实下层行为时 `cp -a` 快照到沙盒。

靠文字与评审的部分（两个 adb 安全垫片脚本已删——shell 层影子化只能挡手误，而真正
的事故是「变量展开成空」加「在活挂载上 rm」，这两件写成下面四条硬规则，写设备脚本
时逐条对照）：

1. 写/删/卸载只落在 scratch 根（`/data/local/tmp/nsp_safe`、
   `/data/local/tmp/nsp_verify`）之下；路径用字面量拼，不得经可能为空的变量。
2. 卸载循环到 `/proc/mounts` 消失为止；失败即 die，**错误禁止用 `2>/dev/null`
   吞掉**（事故里 umount 全落空、错误被吞，紧接着的 `rm -rf` 走进活 FUSE 镜像）。
3. `set -u` 常开。
4. 生产配置 `/data/Namespace-Proxy` 只读，验证前后比对 sha256。

**唯一授权的例外**是验收器这一对：宿主编排器 `device-verify/host/run-verify.py` 与设备侧
执行器 `device-verify/device/verify-device.sh`（动作名白名单、可写路径写死在脚本里）。
两者分工固定：

- 宿主只经 adb 的非提权原语改动设备——`push` 到 `/data/local/tmp`（引导件与产物 staging）、
  `install`/`pm uninstall` 探针 APK、`reverse`、`logcat`，以及退出时删掉自己 push 的
  `/data/local/tmp/nsp_verify.sh`（`--keep` 留现场时例外）。宿主自己从不直接提权：它只经
  `adb shell 'su -c …'` 启动执行器的某个动作，提权动作全部集中在执行器里；宿主也不直接写
  scratch 的挂载点与夹具、不碰生产目录。
- 执行器经 `su -c` 做提权动作，逐项都在脚本里：在 `/data/local/tmp/nsp_verify` 下建目录、
  删本层内容；在真实 `/data/media/0` 视图里造/删自己造的固定名字探针夹具；停/起生产实例
  （四个 daemon）与探针进程；把外部存储视图上 fstype 为 `fuse` 的替换挂载卸掉、再按
  `/mnt/pass_through` 补 bind，让视图回到 vold 原生树；改 `screen_off_timeout`、
  `stay_on_while_plugged_in` 并 `KEYCODE_WAKEUP`，验完恢复原值。

已知边界：卸挂载的判据是 fstype + 视图路径，认不出「是谁做的 fuse」，同一视图点上别的
进程的 fuse 挂载也会被一并卸掉（本机只有本项目的 daemon 在该路径做替换）；停生产实例
期间视图不可用。`umount` 失败一律留痕、不吞。除这一对以外任何脚本仍受上面四条约束。

两个脚本级开关默认关闭、显式置 1 才越过 scratch，且都会先打一行警告——它们只用于测量，
不是常规测试路径：`bpf-bench.sh` 的 `USE_PROD_BACKING=1`（拿 `/data/media/0` 下的只读
workload 当 backing，测真实下层行为）与 `ALLOW_DROP_CACHES=1`（写
`/proc/sys/vm/drop_caches`，冷缓存基线）。跑之前先确认目标路径没有任何挂载。

## 7. 相关文档

- `docs/README.md` — 文档索引与各文档权威范围
- `docs/testing.md` — 测试分层、验收门、环境坑
- `docs/architecture.md` §7 — 维护规范（命名、归属、不变量）
- `AGENTS.md` — 构建陷阱、逐套件判别性细节、设备操作
