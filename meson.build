project('ultimate_fuse_system', 'c',
  version: '1.0.0',
  default_options: [
    'c_std=c23', 
    'warning_level=3', 
    'strip=true',
    'b_lundef=false'  # 允许共享库引用主程序导出的公共符号（热插拔模块经 dlopen 解析）
  ]
)

cc = meson.get_compiler('c')

# 选项配置
enable_debug = get_option('enable_debug')
with_asan = get_option('with_asan')
with_ubsan = get_option('with_ubsan')
target_os = get_option('target_os')

# ================= 目标平台定义 =================
if target_os == 'android'
  add_project_arguments('-DTARGET_ANDROID=1', language: 'c')
  target_triplet = 'aarch64-linux-android35'
  if not meson.is_cross_build()
    add_project_arguments('--target=' + target_triplet, language: 'c')
    add_project_link_arguments('--target=' + target_triplet, language: 'c')
  endif
else
  add_project_arguments('-DTARGET_GNU=1', '-D_GNU_SOURCE', language: 'c')
  target_triplet = host_machine.cpu_family() + '-' + host_machine.system()
  # release 的编译期 -flto 产出的是 slim LTO 对象，只有 GNU ld 的
  # liblto_plugin 能链接它们。collect2 按 PATH 顺序找 ld：PATH 里若有 lld
  # （本机 Hexagon SDK / NDK 的 toolchains/llvm/.../bin 就排在 /usr/bin 前），
  # 会被选中，链接报 'ld: error: undefined symbol: main'——而 meson 的链接器
  # 探测同时报 ld.bfd，日志与现场对不上，极难定位。故显式钉住 bfd，让构建
  # 结果不取决于 PATH 顺序（GNU 目标本来就依赖 binutils）。
  add_project_link_arguments('-fuse-ld=bfd', language: 'c')
endif

is_clang = cc.get_id() == 'clang'

# ================= 构建版本水印（sys.log 头 + crash 日志归因） =================
# 每个二进制编译进 NSP_GIT_HASH / NSP_BUILD_MODE / NSP_PROJECT_VERSION，
# 启动时经 nsp_log_build_info() 打进 sys.log，崩溃时 crash_handler 同样打印，
# 使线下 addr2line 可精确对应到提交。无 git 环境回退 unknown（可用
# -Dgit_hash_override=<sha> 手动指定，如 tarball 构建）。
_git_override = get_option('git_hash_override')
_git_prog = find_program('git', required: false)

# 水印必须在**构建期**取：旧实现用 add_project_arguments 在**配置期**固化哈希，
# 之后只跑 ninja 的构建会一直沿用 configure 那一刻的值（配置目录没重建就一直旧），
# 现场取证读到的是几天前的提交——曾有版本 module.prop 写 325、二进制里却是更早
# 的哈希，误判成「装的是老代码」。vcs_tag 是构建期命令，ninja 每次重跑；输出文件
# 内容变化会触发依赖它的目标重编，因此水印恒等于本次构建时的 HEAD。
_nsp_sh = find_program('sh')
if _git_override != ''
  # 显式指定（tarball / 无 git 环境）：不再询问 git
  _nsp_hash_cmd = 'echo "' + _git_override + '"'
elif _git_prog.found()
  _nsp_hash_cmd = 'h=$(git rev-parse --short HEAD) || exit 1; git diff --quiet || h="$h-dirty"; echo "$h"'
else
  _nsp_hash_cmd = 'echo unknown'
endif
_nsp_git_hash_h = vcs_tag(
  input: 'version/nsp_git_hash.h.in',
  # vcs_tag 的输出只能是不带路径的文件名（落在构建根）；构建根经下方
  # include_directories('.') 进头文件搜索路径
  output: 'nsp_git_hash.h',
  command: [_nsp_sh, '-c', _nsp_hash_cmd],
  fallback: _git_override != '' ? _git_override : 'unknown',
)
add_project_arguments('-DNSP_BUILD_MODE="' + (enable_debug ? 'debug' : 'release') + '"',
                      language: 'c')
add_project_arguments('-DNSP_PROJECT_VERSION="' + meson.project_version() + '"',
                      language: 'c')

# ================= 依赖查找 =================
# libfuse / json-c 按平台隔离，子模块随主项目一起编译（clone 后一键成功）：
#   - android(subproject，默认)：子模块 subprojects/libfuse（master-Android，
#     与 ~/libfuse 同源）NDK 交叉编译 + 子模块 subprojects/json-c（上游 0.19）
#     经 cmake 交叉编译；compat/ 转接头将 <fuse3/...>/<json-c/...> 引用映射
#     到各自平铺头文件布局；
#   - android(prebuilt)：-Dandroid_libfuse=prebuilt / -Dandroid_json_c=prebuilt
#     可分别切回 fuse3_root 预构建静态库；
#   - gnu(system)：系统主线 libfuse3（pkg-config，如本机 3.18.3）；
#   - gnu(custom)：~/libfuse 的 GNU 预构建（~/libfuse-install，3.19.0-rc0，
#     与主线双位兼容：legacy bit31 + 上游 bit37，主线内核下可正常协商），
#     由 -Dlibfuse_source=custom -Dcustom_libfuse_root=<根> 传入，静态链接；
#   - gnu(subproject)：libfuse 用项目内子模块（同 android 子模块路径）；
#   - gnu(auto，默认)：libfuse 系统库优先、缺失回退子模块；
#   - gnu json-c：系统 pkg-config 优先、缺失回退 cmake 子模块（上游即标准，
#     无 ABI 分叉，可直接回退）。
# libcurl（ftp_module，8.21.0+）同样自动处理：gnu 系统优先缺失回退子模块；
# android 默认 cmake 子模块（-Dandroid_curl=prebuilt 切回 -Dcurl_dir 预构建）。
gnu_extra_deps = []
if target_os == 'android'
  fuse3_root = get_option('fuse3_root')
  android_fuse_sp = get_option('android_libfuse') != 'prebuilt'
  android_json_sp = get_option('android_json_c') != 'prebuilt'
  # NDK 根：优先用 -Dandroid_ndk_root 显式传入（scripts/android-build.sh
  # 自动探测后传入）；留空时从交叉编译器路径反推（要求 ini 内为绝对路径，
  # 裸工具名经 PATH 解析时此处只能拿到相对路径，反推失效）。
  # 供 cmake 子项目（json-c/curl）的 Android 平台检测，不硬编码。
  _ndk_opt = get_option('android_ndk_root')
  if _ndk_opt != ''
    _ndk_root = _ndk_opt
  else
    fs_mod = import('fs')
    _ndk_bin = fs_mod.parent(cc.cmd_array()[0])
    _ndk_root = _ndk_bin
    foreach i : range(5)
      _ndk_root = fs_mod.parent(_ndk_root)
    endforeach
  endif
  if android_json_sp
    # Android + json-c 子模块：经 cmake 随主项目交叉编译（静态库、无 apps/
    # tests、-Werror 关闭防 NDK 新警告炸构建；PUBLIC 头文件路径自动透传，
    # <json-c/json.h> 经 compat/json-c 转接头解析）。
    message('json-c: 使用项目内子模块 subprojects/json-c（cmake 交叉编译）')
    json_cmake = import('cmake')
    jsonc_sp = json_cmake.subproject('json-c',
      cmake_options: ['-DBUILD_SHARED_LIBS=OFF', '-DBUILD_STATIC_LIBS=ON',
                      '-DBUILD_APPS=OFF', '-DBUILD_TESTING=OFF',
                      '-DDISABLE_WERROR=ON',
                      '-DANDROID_NDK=' + _ndk_root],
      required: true)
    json_c = jsonc_sp.dependency('json-c')
    json_c_inc = []
  else
    # json-c 静态库+头文件取自 fuse3_root 预构建
    json_c = cc.find_library('json-c', dirs: [fuse3_root + '/lib'], static: true, required: true)
    json_c_inc = include_directories(fuse3_root + '/include')
    message('json-c: 使用预构建静态库 ' + fuse3_root)
  endif
  if not android_fuse_sp
    fuse_inc = include_directories(fuse3_root + '/include')
    fuse_lib = cc.find_library('fuse3', dirs: [fuse3_root + '/lib'], static: true, required: true)
    compat_inc = []
    message('libfuse3: 使用预构建静态库 ' + fuse3_root)
  else
    # Android + 子模块：随主项目一起 NDK 交叉编译（选项与
    # ~/libfuse/build_android.sh 对齐：静态库、无 utils/examples/tests、
    # 无 usdt/io-uring、无 mtab）。注意 both_libraries 无视 default_library，
    # 其 libfuse_dep 默认链 shared——Android 设备无 libfuse3.so，必须显式取
    # 静态库并重组依赖（用法需求经 declare_dependency 透传，与预构建一致）。
    message('libfuse3: 使用项目内子模块 subprojects/libfuse（NDK 交叉编译）')
    fuse3_sp = subproject('libfuse', required: true,
      default_options: ['default_library=static', 'disable-mtab=true',
        'utils=false', 'examples=false', 'tests=false', 'useroot=false',
        'enable-usdt=false', 'enable-io-uring=false'])
    fuse_lib = declare_dependency(
      link_with: fuse3_sp.get_variable('libfuse').get_static_lib(),
      include_directories: fuse3_sp.get_variable('include_dirs'),
      dependencies: [dependency('threads'),
                     cc.find_library('dl', required: false)])
    fuse_inc = []
    compat_inc = include_directories('compat')
  endif
else
  libfuse_source = get_option('libfuse_source')
  if libfuse_source == 'custom'
    # GNU + 定制库：头文件与静态库均取自预构建根（如 ~/libfuse-install）；
    # 定制库启用 io-uring，静态链接需补 liburing（见其 fuse3.pc Requires.private）
    custom_libfuse_root = get_option('custom_libfuse_root')
    if custom_libfuse_root == ''
      error('GNU + libfuse_source=custom 需要 -Dcustom_libfuse_root=<根>（如 ~/libfuse-install，含 include/ 与 lib/）')
    endif
    fuse_inc = include_directories(custom_libfuse_root + '/include')
    fuse_lib = cc.find_library('fuse3', dirs: [custom_libfuse_root + '/lib'],
                               static: true, required: true)
    gnu_extra_deps = [dependency('liburing', required: true)]
    compat_inc = []
    message('libfuse3: 使用定制预构建 ' + custom_libfuse_root)
  else
    if libfuse_source == 'system'
      fuse3_sys_dep = dependency('fuse3', version: '>=3.6', required: true)
    else
      # auto：系统库优先、缺失回退子模块；subproject：强制子模块（仍探测
      # 系统库版本号用于日志，但不用它）
      fuse3_sys_dep = dependency('fuse3', version: '>=3.6', required: false)
    endif
    if libfuse_source != 'subproject' and fuse3_sys_dep.found()
      # GNU + 系统库：系统 pkg-config 主线 libfuse3
      message('libfuse3: 使用系统 pkg-config')
      fuse_inc = []
      fuse_lib = fuse3_sys_dep
      compat_inc = []
    else
      if libfuse_source == 'system'
        error('未找到系统 libfuse3（pkg-config），请安装 libfuse3-dev，或改用 -Dlibfuse_source=auto/subproject/custom')
      endif
      # GNU + 子模块：随主项目一起编译（libfuse 自带的 utils/examples/tests
      # 与主项目无关，一键构建时关闭，只取 libfuse_dep）
      message('libfuse3: 使用项目内子模块 subprojects/libfuse')
      fuse3_sp = subproject('libfuse', required: true,
        default_options: ['utils=false', 'examples=false', 'tests=false'])
      fuse_lib = fuse3_sp.get_variable('libfuse_dep')
      fuse_inc = []
      compat_inc = include_directories('compat')
      # GNU 子模块构建：通知源码改引子模块的 fuse_kernel.h（系统 linux/fuse.h
      # 在 Ubuntu 24.04 上太旧，缺 FUSE_DEV_IOC_BACKING_OPEN 等定义）。
      add_project_arguments('-DNSP_LIBFUSE_SUBPROJECT=1', language: 'c')
    endif
  endif

  # 系统 json-c 优先，缺失回退 cmake 子模块
  json_c_sys = dependency('json-c', required: false)
  if json_c_sys.found()
    message('json-c: 使用系统 pkg-config')
    json_c = json_c_sys
  else
    message('json-c: 使用项目内子模块 subprojects/json-c（cmake 编译）')
    json_cmake = import('cmake')
    jsonc_sp = json_cmake.subproject('json-c',
      cmake_options: ['-DBUILD_SHARED_LIBS=OFF', '-DBUILD_STATIC_LIBS=ON',
                      '-DBUILD_APPS=OFF', '-DBUILD_TESTING=OFF',
                      '-DDISABLE_WERROR=ON'],
      required: true)
    json_c = jsonc_sp.dependency('json-c')
    compat_inc = include_directories('compat')
  endif
endif

# 自动探测 libiconv
libiconv = cc.find_library('iconv', required: false)

# 项目通用依赖
project_deps = [
  dependency('threads'),
  fuse_lib,
  libiconv,
  json_c
] + gnu_extra_deps
# 构建水印头随依赖下发给所有目标：内容变化 → 目标重编，水印永不落后于 HEAD
project_deps += [declare_dependency(sources: _nsp_git_hash_h)]

# ================= 编译标志 =================
opt_flags = []
link_flags = []

# 定义需要屏蔽的标准兼容警告
disable_warnings = [
  '-Wno-gnu-zero-variadic-macro-arguments',
  '-Wno-variadic-macro-arguments-omitted',
  '-Wno-unused-parameter'
]

if enable_debug
    # sanitizer 必须同时进**编译**与**链接**：只进 link_flags 会「链接了运行时
    # 但一个函数都没插桩」——内存验收会给出错误安全感（旧实现即此缺陷）。
    # 推荐写法：-Db_sanitize=address,undefined（Meson 内建，自动双端生效）；
    # 本项目的 with_asan/with_ubsan 与之等价，二选一即可（重复叠加无害）。
    sanitize_flags = (with_asan ? ['-fsanitize=address'] : []) + \
                     (with_ubsan ? ['-fsanitize=undefined'] : [])
    opt_flags = ['-O0', '-g3', '-ggdb3', '-fno-omit-frame-pointer', '-fstack-protector-all', '-DDEBUG=1', '-DNSP_ENABLE_IO_LOG'] + sanitize_flags + disable_warnings
    link_flags = sanitize_flags
else
    if with_asan or with_ubsan
        warning('with_asan/with_ubsan 仅在 -Denable_debug=true 下生效（当前为 release，已忽略）')
    endif
    opt_flags = ['-O3', '-flto', '-fstack-protector-strong', '-ffunction-sections', '-fdata-sections'] + disable_warnings
    # Clang 特有优化
    if is_clang
        opt_flags += ['-mllvm', '-unroll-threshold=128']
    endif
    # -Dstrip=false（如符号包 build_android_sym）时不剥离，保留 addr2line 可用符号
    link_flags = (get_option('strip') ? ['-Wl,-s'] : []) + ['-Wl,--gc-sections']
endif

# 将所有 flags 应用到项目
add_project_arguments(opt_flags, language: 'c')
add_project_link_arguments(link_flags, language: 'c')

# ================= 项目头文件路径 =================
inc_dir = include_directories('include')
if target_os == 'android'
  if get_option('android_libfuse') == 'prebuilt'
    all_inc_dirs = [fuse_inc, inc_dir]
    if get_option('android_json_c') != 'prebuilt'
      # libfuse 预构建 + json-c 子模块：compat/ 只为 <json-c/json.h> 转接头
      all_inc_dirs += include_directories('compat')
    endif
  else
    # Android + 子模块：预构建根（若启用）只提供 json-c 头文件，compat/
    # 转接头将 <fuse3/...>/<json-c/...> 映射到子模块平铺头文件
    all_inc_dirs = [json_c_inc, inc_dir, compat_inc]
  endif
elif get_option('libfuse_source') == 'custom'
  # GNU + 定制库：定制头文件优先，保证 <fuse3/...> 解析到预构建根；
  # json-c 回退子模块时追加 compat/ 转接头
  all_inc_dirs = [fuse_inc, inc_dir, compat_inc]
else
  # GNU + 系统库/子模块：子模块构建时追加 compat/ 转接头
  all_inc_dirs = [inc_dir, compat_inc]
endif
# 构建根（vcs_tag 产物 nsp_git_hash.h 落在这里）必须在搜索路径上——构建水印由
# 构建期命令生成，见文件头部「构建版本水印」段
all_inc_dirs += include_directories('.')

# ================= 源码集合 =================
# 契约：common_sources 被多个二进制逐源重编译（Meson 正常行为，非错误）。
# 规则引擎已内建（fw_rules.c 随 fuse_daemon 编译，唯一的规则语义实现）——
# 修改 trie/变量静态性时跑 tests/test_rules.py 与 tests/test_path_vars.py。
common_sources = [
    'src/core/common.c',
    'src/core/build_info.c',
    # 崩溃诊断窗口（只读「本次启动后」的 fuse_crash.log）与事件通道归属快照：
    # 两者都被 injector / fuse_daemon / log_ctl 共用，不引入项目全局依赖。
    'src/core/crash_tail.c',
    'src/core/nsp_events_status.c',
    'src/core/path_trie.c',
    'src/config/config_parser.c',
    'src/config/path_vars.c',
    'src/core/fast_search.c',
    'src/core/uid_map.c',
    'src/core/sys_pkg.c'
]

fuse_daemon_sources = ['src/daemon/fuse_daemon.c', 'src/daemon/vfs_synth.c', 'src/daemon/fw_config.c', 'src/daemon/fw_pkg.c', 'src/daemon/fw_rules.c', 'src/daemon/fw_acl.c', 'src/daemon/fw_events.c', 'src/daemon/fw_ingest.c', 'src/daemon/fd_close_queue.c', 'src/daemon/cfg_watch.c', 'src/core/crash_dump.c', 'src/core/build_info.c', 'src/core/fast_pid.c', 'src/module/loader.c', 'src/module/fault_fence.c', 'src/module/module_guard.c',
  # 配置**读取**在框架侧完成（文件 I/O + inotify + 词法/段头识别，产出扁平视图
  # 经 fw_config 下发给模块），模块不再自行读文件。框架另建一份 AppConfig 索引
  # （config_build_from_view），但只用于回答 MONITOR 的三层合并——它是配置开关，
  # 不得随规则模块的可用性一起失效（fw_pkg.c 提供其 uid→包名输入）；路径决策
  # （REDIRECT/HIDE/RO）仍由模块自己的索引决定。
  'src/config/config_parser.c', 'src/config/path_vars.c', 'src/core/path_trie.c',
  'src/core/fast_search.c', 'src/core/uid_map.c', 'src/core/sys_pkg.c',
  # pthread_create 截持：libfuse worker 默认命名 fuse_worker（见文件头），
  # 仅 fuse_daemon 编入（injector/log_monitor 自有线程均已自命名，无需截持）
  'src/daemon/fuse_thread_naming.c']
injector_sources = ['src/injector/injector.c', 'src/injector/async_refresh.c', 'src/injector/reload_stage.c', 'src/injector/fuse_recover.c', 'src/injector/mount_ops.c', 'src/injector/uid_cache_writer.c', 'src/injector/audit_worker.c', 'src/injector/inject_target.c', 'src/injector/mount_manager.c', 'src/injector/ipc_server.c', 'src/injector/config_publisher.c', 'src/injector/ns_utils.c', 'src/injector/ns_mount_health.c', 'src/injector/ns_global_replace.c', 'src/injector/ns_mountinfo.c', 'src/injector/ns_mnt_watch.c', 'src/injector/ns_mnt_wait.c', 'src/injector/grepl_gate.c',
    'src/injector/data_gate.c', 'src/injector/reaped_managed.c', 'src/injector/retry_queue.c', 'src/core/fast_pid.c']

# ================= 构建可执行文件 =================
install_bin_dir = 'bin'

# fuse_daemon：框架（回调骨架 + 模块调度 + 存储原语）**并内建规则引擎**——
# V4 起 fw_rules.c / fw_pkg.c / fw_config.c 直接编进本目标（见 fuse_daemon_sources），
# 规则决策与 uid→包名、MONITOR 都不再来自模块；dlopen 的热插拔模块只剩后端存储
# 提供者（ftp_module.so）。common.c 为公共工具（日志/路径）。

# nsp_util 轻量公共库（纯 libc，无项目全局依赖）：收敛 UDS 抽象地址填充、send_all
# 全量发送、str_trim、mkdir_p、daemonize、cgroup 逃逸，供各二进制与热插拔模块
# 复用（rule_server 等未链接 common.c 的目标亦可直接用，避免私刻副本漂移）
nsp_util_lib = static_library('nsp_util',
  'src/core/nsp_util.c',
  include_directories: all_inc_dirs,
)
nsp_util_dep = declare_dependency(link_with: nsp_util_lib,
                                  include_directories: all_inc_dirs)

# nsp_comm 统一通讯线程（epoll: eventfd+timerfd）：无锁/短临界区 outbox +
# 后端 emit 表。调用线程只 nsp_comm_post，永不阻塞；各二进制按需 register。
nsp_comm_lib = static_library('nsp_comm',
  'src/core/nsp_comm.c',
  include_directories: all_inc_dirs,
)
nsp_comm_dep = declare_dependency(link_with: nsp_comm_lib,
                                  include_directories: all_inc_dirs)

# nsp_rule_file 规则配置文件行级读写（纯 libc，零项目全局依赖）：合并
# log_ctl 与 rule_server 中两份逐字同构的私有行数组原语与段编辑逻辑，
# 语义基准取 rule_server（权威控制面）。两处编辑同一个 injector.conf，
# 共享后落盘一律原子写，避免 inotify 监听端读到半截配置。
nsp_rule_file_lib = static_library('nsp_rule_file',
  'src/core/nsp_rule_file.c',
  include_directories: all_inc_dirs,
)
nsp_rule_file_dep = declare_dependency(link_with: nsp_rule_file_lib,
                                       include_directories: all_inc_dirs)

# INI 文件编辑仅由 rule_server 使用，不属于模块 V2 运行时 ABI。
nsp_ini_store_lib = static_library('nsp_ini_store',
  'src/core/nsp_ini_store.c',
  include_directories: all_inc_dirs,
  dependencies: nsp_util_dep,
)
nsp_ini_store_dep = declare_dependency(link_with: nsp_ini_store_lib,
                                       dependencies: nsp_util_dep)

executable('fuse_daemon',
  fuse_daemon_sources + ['src/core/common.c'],
  include_directories: all_inc_dirs,
  # libdl：fuse_thread_naming 经 dlsym(RTLD_NEXT) 取真实 pthread_create
  #（bionic 自带，GNU 经此显式链接；required=false 兼容无独立 libdl 的工具链）
  dependencies: project_deps + [nsp_util_dep, nsp_comm_dep,
                                cc.find_library('dl', required: false)],
  c_args: ['-DFUSE_USE_VERSION=317'],
  link_args: ['-Wl,--export-dynamic'],  # 导出公共符号，供 dlopen 的热插拔模块解析
  install: true,
  install_dir: install_bin_dir
)

if target_os == 'android'
  executable('injector',
    injector_sources + common_sources,
    include_directories: all_inc_dirs,
    dependencies: project_deps + [nsp_util_dep, nsp_comm_dep],
    install: true,
    install_dir: install_bin_dir
  )
else
  # injector GNU 测试目标（test-only，不 install）：injector 本体只随 Android 模块
  # 分发，但同一份源码在 GNU 下可编译，供 tests/test_inject_mount_env.py 在 rootless
  # 容器沙箱（unshare user+mount+pid ns）里真实跑挂载/卸载流程。Android 分支不改动。
  executable('injector',
    injector_sources + common_sources,
    include_directories: all_inc_dirs,
    dependencies: project_deps + [nsp_util_dep, nsp_comm_dep],
    install: false
  )
  # 全局替换式挂载方案测试驱动（仅 GNU 构建）：injector 本体仅 Android 交叉构建，
  # GNU 测试无法直接运行它；本驱动链接 ns_utils 的全局替换原语并以 CLI 暴露，
  # 供 tests/test_global_replace.py 在私有挂载命名空间中模拟安卓视图验证。
  executable('global_replace_ctl',
    ['src/injector/global_replace_ctl.c', 'src/injector/ns_utils.c', 'src/injector/ns_global_replace.c',
     'src/injector/ns_mountinfo.c', 'src/injector/ns_mount_health.c',
     'src/injector/inject_target.c', 'src/injector/mount_manager.c',
      # mount_manager 挂载前要问存储门：控制工具也链真实 TU，否则
      # nsp_data_gate_ready / nsp_data_why_name 无定义。
      'src/injector/data_gate.c',
      # inject_target 的 uid 表写回走后台落盘线程：控制工具也要链真实 TU，
      # 否则 update_uid_map_locked 的 uid_cache_write_request 无定义。
      'src/injector/uid_cache_writer.c',
      'src/core/fast_pid.c'] + common_sources,
    include_directories: all_inc_dirs,
    dependencies: project_deps + [nsp_util_dep, nsp_comm_dep],
    install: false
  )
endif

executable('log_monitor',
  ['src/log/log_monitor.c'] + common_sources,
  include_directories: all_inc_dirs,
  dependencies: project_deps + [nsp_util_dep, nsp_comm_dep],
  install: true,
  install_dir: install_bin_dir
)

executable('log_ctl',
  ['src/log/log_ctl.c'] + common_sources,
  include_directories: all_inc_dirs,
  dependencies: project_deps + [nsp_util_dep, nsp_comm_dep, nsp_rule_file_dep],
  install: true,
  install_dir: install_bin_dir
)

# rule_server：规则控制守护进程（前端经 nsp_rule_socket 抽象 UDS 以 JSON 行协议
# 动态增删/启停规则、重载配置、停止注入，还管 ftp.conf 服务器账号）。
# 纯文件级操作，仅依赖 json-c，不链接 libfuse3；Android/GNU 均构建
# （路径经 CONFIG_DIR 宏适配）。INI 编辑由私有静态库提供。
# 日志统一走 comm 线程（common.c 的 log_init/log_internal，sys.log 显 [rule_server]），
# 与 injector/fuse_daemon 同通道，不再各写 stderr。
executable('rule_server',
  ['src/rule/rule_server.c', 'src/core/common.c',
   'src/core/build_info.c'],
  include_directories: all_inc_dirs,
  dependencies: [json_c, dependency('threads'), nsp_util_dep, nsp_comm_dep, nsp_rule_file_dep, nsp_ini_store_dep],
  install: true,
  install_dir: install_bin_dir
)

# ================= 热插拔模块 =================
# V4 起模块只剩「后端存储提供者」形态：规则决策引擎已编入 fuse_daemon
# （src/daemon/fw_rules.c），故不再有 basic_rules.so。

# ftp_module：FTP 存储后端模块（BACKEND 类型，dlopen 共享库，无 FUSE 实现）。
# 使用 libcurl（8.21.0+）处理所有 FTP 协议操作，模块仅负责转发。
ftp_module_sources = [
    'src/modules/ftp/ftp_module.c',
    'src/modules/ftp/ftp_conf.c',
    'src/modules/ftp/ftp_mux.c',
    'src/modules/ftp/ftp_backend_libcurl.c',
]

# ftp_module：远程存储后端模块（FTP / SFTP，dlopen 共享库，无 FUSE 实现）。
# libcurl（8.21.0+）默认经子模块自动构建，无需手动指定：
#   - gnu：系统 pkg-config（版本门槛 >=8.21.0）优先，缺失回退 cmake 子模块
#    （pin curl-8_22_0，门槛天然满足）；系统库**不含 SFTP** 时也回退子模块
#    以便把 libssh2 编进去（见下方 -Dsftp）；
#   - android(subproject，默认)：cmake 子模块随主项目交叉编译（静态库，
#     仅 FTP/HTTP/SFTP、无 TLS 及可选外部依赖，CURL::libcurl 别名透传头文件）；
#   - android(prebuilt)：-Dandroid_curl=prebuilt 切回 -Dcurl_dir 预构建。
# 最小构建集与 ftp 代码用法对齐（FTP 用明文 FTP，CURLOPT_USE_SSL=CURLUSESSL_NONE；
# SFTP 经 libssh2；认证/代理/MIME/NETRC 保持默认，禁掉的均为未引用协议与特性
# ——误禁会在编译期以 CURLE_NOT_BUILT_IN 相关符号缺失暴露，而非静默降级）。
curl_cmake_opts = ['-DBUILD_SHARED_LIBS=OFF', '-DBUILD_STATIC_LIBS=ON',
  '-DCMAKE_POSITION_INDEPENDENT_CODE=ON',
  '-DBUILD_CURL_EXE=OFF', '-DBUILD_TESTING=OFF',
  '-DCURL_DISABLE_INSTALL=ON',
  '-DCURL_ENABLE_SSL=OFF',
  '-DCURL_ZLIB=OFF', '-DCURL_BROTLI=OFF', '-DCURL_ZSTD=OFF',
  '-DUSE_NGHTTP2=OFF', '-DUSE_LIBIDN2=OFF',
  '-DCURL_USE_LIBPSL=OFF',
  '-DCURL_DISABLE_DICT=ON', '-DCURL_DISABLE_FILE=ON',
  '-DCURL_DISABLE_GOPHER=ON', '-DCURL_DISABLE_IMAP=ON',
  '-DCURL_DISABLE_LDAP=ON', '-DCURL_DISABLE_MQTT=ON',
  '-DCURL_DISABLE_POP3=ON', '-DCURL_DISABLE_RTSP=ON',
  '-DCURL_DISABLE_SMTP=ON', '-DCURL_DISABLE_TELNET=ON',
  '-DCURL_DISABLE_TFTP=ON', '-DCURL_DISABLE_WEBSOCKETS=ON',
  '-DCURL_DISABLE_IPFS=ON', '-DCURL_DISABLE_DOH=ON',
  '-DCURL_DISABLE_ALTSVC=ON', '-DCURL_DISABLE_HEADERS_API=ON',
  '-DCURL_DISABLE_HSTS=ON']

# ================= SFTP（proto=sftp）依赖：libssh2 =================
# SFTP 由 libcurl 的 SSH 后端（libssh2）提供；libssh2 自己需要一个密码学库。
# 本仓库不替用户决定密码学库，只消费「已构建好的 libssh2」：
#   - gnu：pkg-config libssh2（发行版包，链接其密码学库）；
#   - android：-Dlibssh2_dir=<根>（含 include/libssh2.h 与 lib/），
#     NDK 既不带 libssh2 也不带 OpenSSL/mbedTLS，必须外部交叉编译。
#     lib/ 下除 libssh2.a 外还须放其密码学库（mbedtls/mbedx509/mbedcrypto 或
#     ssl/crypto 等），meson 按已知名探测并随模块一起静态链接。
# -Dsftp：auto（默认，能拿到就启用、拿不到退回仅 FTP）/ enabled（硬要求）/
#         disabled（与历史行为一致，不引入任何新依赖）。
sftp_opt = get_option('sftp')
sftp_enabled = false
libssh2_cmake_opts = []
libssh2_link_deps = []

if target_os == 'gnu'
  _l2 = dependency('libssh2', required: false)
  if _l2.found()
    libssh2_link_deps = [_l2]
  endif
else
  _l2root = get_option('libssh2_dir')
  if _l2root != ''
    # 约束：libssh2 预构建**不能放在项目源码树内**。meson 的 cmake 子项目转换会把
    # 「在根项目里、但不在子项目里」的 include 路径判为不可用并静默忽略
    # （cmake/interpreter.py 的 rel_path），症状是 curl 编译到 libssh2.h 才报
    # file not found——错误信息指不到真正原因。这里提前给出可操作的错误。
    # （构建目录内是允许的，故只拒绝「源码树内且构建树外」。）
    if _l2root.startswith(meson.project_source_root()) and \
       not _l2root.startswith(meson.project_build_root())
      error('libssh2_dir（' + _l2root + '）位于项目源码树内：meson 的 cmake 子项目会忽略源码树内、子项目外的 include 路径，curl 会以「libssh2.h not found」失败。请把预构建放到源码树之外（如 $HOME/.cache/fuse-proxy-android/sftp，见 scripts/build-libssh2-android.sh）')
    endif
    # 直接给 curl 的 FindLibssh2 绝对路径，绕开 pkg-config（交叉构建下不可用）
    libssh2_cmake_opts = ['-DLIBSSH2_INCLUDE_DIR=' + _l2root + '/include',
                          '-DLIBSSH2_LIBRARY=' + _l2root + '/lib/libssh2.a']
    libssh2_link_deps = [cc.find_library('ssh2', dirs: [_l2root + '/lib'],
                                         static: true, required: true)]
    foreach _n : ['mbedtls', 'mbedx509', 'mbedcrypto', 'ssl', 'crypto', 'gcrypt', 'wolfssl']
      _d = cc.find_library(_n, dirs: [_l2root + '/lib'], static: true, required: false)
      if _d.found()
        libssh2_link_deps += _d
      endif
    endforeach
  endif
endif
libssh2_available = (libssh2_link_deps.length() > 0)

# 把 libssh2 编进 libcurl 的 cmake 选项（未启用时显式关掉，保持最小构建集）
if libssh2_available
  curl_sftp_opts = ['-DCURL_USE_LIBSSH2=ON'] + libssh2_cmake_opts
else
  curl_sftp_opts = ['-DCURL_USE_LIBSSH2=OFF']
endif

if target_os == 'gnu'
  ftp_curl_dep = dependency('libcurl', version: '>=8.21.0', required: false)
  system_curl_has_sftp = false
  if ftp_curl_dep.found() and not meson.is_cross_build()
    # 运行期探测系统 libcurl 是否含 sftp：curl 8.x 已删除 CURL_VERSION_LIBSSH2
    # 特性位，编译期无从判断，只能查 version_info 的协议表（本机可执行）。
    _sftp_probe = cc.run('''
#include <curl/curl.h>
#include <string.h>
int main(void) {
  curl_version_info_data *v = curl_version_info(CURLVERSION_NOW);
  for(const char * const *p = v->protocols; p && *p; p++)
    if(strcmp(*p, "sftp") == 0) return 0;
  return 1;
}''', dependencies: ftp_curl_dep, name: 'libcurl-sftp-probe')
    system_curl_has_sftp = (_sftp_probe.returncode() == 0)
  endif
  _use_system_curl = ftp_curl_dep.found()
  if sftp_opt != 'disabled' and _use_system_curl and not system_curl_has_sftp
    # 系统库不含 SFTP：若 libssh2 可得则改走子模块把它编进去（否则维持系统库）
    if libssh2_available
      message('libcurl: 系统库无 SFTP，改用项目内子模块 subprojects/curl + libssh2')
      _use_system_curl = false
    endif
  endif
  if _use_system_curl
    message('libcurl: 使用系统 pkg-config' + (system_curl_has_sftp ? '（含 SFTP）' : ''))
    sftp_enabled = system_curl_has_sftp
  else
    if not libssh2_available and sftp_opt == 'enabled'
      error('sftp=enabled 需要 libssh2：GNU 下请安装 libssh2 开发包（pkg-config libssh2）')
    endif
    # GNU + curl 子模块：经 cmake 随主项目编译（静态库，见上；取实 target
    # libcurl_static——cmake ALIAS 不在 meson target 列表，见构建验证）
    message('libcurl: 使用项目内子模块 subprojects/curl（cmake 编译）')
    curl_cmake = import('cmake')
    curl_sp = curl_cmake.subproject('curl',
      cmake_options: curl_cmake_opts + curl_sftp_opts, required: true)
    ftp_curl_dep = curl_sp.dependency('libcurl_static')
    sftp_enabled = libssh2_available
  endif
  ftp_curl_inc = []
else
  if get_option('android_curl') == 'prebuilt'
    curl_root = get_option('curl_dir')
    if curl_root == ''
      error('android_curl=prebuilt 需要 -Dcurl_dir=<根目录>（含 lib/.libs/libcurl.a 与 include/，如 ~/curl-8.21.0）')
    endif
    curl_a_dir = curl_root + '/lib/.libs'
    curl_inc_dir = curl_root + '/include'
    ftp_curl_dep = meson.get_compiler('c').find_library('curl',
      dirs: [curl_a_dir], required: true, static: true)
    ftp_curl_inc = include_directories(curl_inc_dir)
    # 编译期校验：确认预构建 libcurl 头文件含代码使用的新 API
    # （CURLINFO_CONTENT_LENGTH_DOWNLOAD_T，curl >= 7.55.0），防止误用旧库
    if not meson.get_compiler('c').has_header_symbol('curl/curl.h',
        'CURLINFO_CONTENT_LENGTH_DOWNLOAD_T', include_directories: ftp_curl_inc)
      error('预构建 libcurl（' + curl_root + '）头文件缺少 CURLINFO_CONTENT_LENGTH_DOWNLOAD_T，请确认使用 curl >= 8.21.0')
    endif
    message('libcurl: 使用预构建静态库 ' + curl_root + '（SFTP 取决于该库是否编入 libssh2，运行时自检）')
    sftp_enabled = (sftp_opt != 'disabled') # 无法在配置期探测预构建库，交由运行时
  else
    if not libssh2_available and sftp_opt == 'enabled'
      error('sftp=enabled 需要 -Dlibssh2_dir=<含 include/ 与 lib/ 的 libssh2 预构建根>（NDK 不带 libssh2 与密码学库）')
    endif
    message('libcurl: 使用项目内子模块 subprojects/curl（cmake 交叉编译）')
    curl_cmake = import('cmake')
    curl_sp = curl_cmake.subproject('curl',
      cmake_options: curl_cmake_opts + curl_sftp_opts + ['-DANDROID_NDK=' + _ndk_root],
      required: true)
    ftp_curl_dep = curl_sp.dependency('libcurl_static')
    ftp_curl_inc = []
    sftp_enabled = libssh2_available
  endif
endif

if sftp_enabled
  message('SFTP: 已启用（libcurl 编入 libssh2）')
elif sftp_opt != 'disabled'
  warning('SFTP 未启用：未找到 libssh2（GNU 装 libssh2 开发包；Android 传 -Dlibssh2_dir=）。' +
          '模块仍会构建，但 proto=sftp 的段在运行时会按 fail-closed 跳过。')
endif

shared_library('ftp_module',
  ftp_module_sources,
  include_directories: [all_inc_dirs, ftp_curl_inc],
  dependencies: [dependency('threads'), ftp_curl_dep, cc.find_library('dl', required: false), nsp_util_dep] + libssh2_link_deps,
  c_args: ['-DNSP_MODULE_BUILD'],  # 模块独立 ABI：仅模块激活 nsp_module.h 运行时段
  name_prefix: '',
  install: true,
  install_dir: install_bin_dir + '/modules/ftp_module'
)

# 模块声明文件：rule_server 扫描合并
#   - [TYPE] 段：动态规则类型（格式见 nsp_module.h）
#   - [conf]  段：模块配置 schema（MODCONF_* 字段契约，供控制面校验与前端渲染）
# 两者同文件，打包/安装只需同步这一个（scripts/pack-module.sh 同理）。
install_data('src/modules/ftp/ftp_module.rules',
  install_dir: install_bin_dir + '/modules/ftp_module'
)

# ================= Zygisk 应用创建通知模块（仅 Android，双 ABI） =================
# 新应用经 preAppSpecialize → companion → nsp_ipc_socket 通知 injector，
# injector 收到后转入被动模式停止周期扫描（src/injector/ipc_server.c）。
if target_os == 'android'
  subdir('src/zygisk')
endif

# ================= 测试 =================
# 测试流程由 Python 脚本完成（tests/ 目录），详见 AGENTS.md“测试流程”
message('========================================')
message('构建配置信息:')
message('  目标平台: ' + target_os)
message('  CPU/系统: ' + target_triplet)
message('  Debug 模式: ' + (enable_debug ? '启用' : '禁用'))
message('========================================')
