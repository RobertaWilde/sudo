# sudo 能力集单向降级与不可恢复保证（capguard）

## 解决的问题

特权进程丢掉能力或切到非特权 uid 之后，往往还能把能力加回来：借助保留的
saved set-user-ID 再 `setuid(0)`、重新装载能力集、或让辅助进程重新授权。
这样的“降权”没有安全意义。本改动在 sudo 中新增一个独立的能力降级守卫
模块 `capguard`，提供**单向降级、不可逆标记、提权拒绝、降级审计、跨 fork
继承和并发安全**，并以纯新增 API 的方式接入现有构建与 `src/exec.c` 的
uid 切换路径，不改变未使用该模块时的任何既有行为。

## 结构：进程 — 剩余能力 — 不可逆标记

核心状态在 `lib/util/capguard.c` 的每条进程记录中，三元组一一对应题目要求：

```c
struct capg_proc {
    pid_t pid;                    /* 进程键 */
    _Atomic uint64_t remaining;   /* 剩余能力掩码，只能单调缩小 */
    _Atomic unsigned int locked;  /* 不可逆标记，置 1 后任何路径都不清零 */
    ...
};
```

- 记录表是开链哈希表（1024 桶），用 `pthread_rwlock_t` 保护；记录内掩码与
  标记用原子量访问，检查热路径只做一次共享读锁 + 哈希查找 + 原子读。
- `sudo_capguard_downgrade(pid, keep, reason)` 的新掩码恒为
  `remaining & keep`（交集）。因此传更宽的 keep 也不可能恢复已删位；第一次
  成功降级时把 `locked` 原子置 1，这是全代码库唯一的 `0 -> 1` 置位点，公共
  API 中不存在任何 clear/unlock/reset 入口（生产对象也不含测试专用 reset
  符号，`verify.sh` 会用 `nm` 与头文件 grep 双重校验）。
- 降级后任何“加回能力”的请求走 `sudo_capguard_authorize_raise()`：只要请求
  包含 `remaining` 之外的位且标记已置位，立即返回 `SUDO_CAPGUARD_DENIED`
  并写审计；`sudo_capguard_authorize_setuid()` /
  `sudo_capguard_authorize_uid_switch()` 在标记置位后拒绝会夺回特权的
  uid 切换（目标 uid 0 且当前 euid 非 0），普通的非特权 uid 切换照常放行。
- `src/exec.c` 在 `setresuid/setreuid/setuid` 之前调用
  `sudo_capguard_authorize_uid_switch(details->cred.euid)`；capguard 未对
  本进程登记时该闸门直接返回 `OK`，sudo 原有提权/降权流程完全不变。

## 内核层纵深防御

降级时模块还会尽力操作 Linux 内核能力集（`capget/capset` ABI3，64 位掩码
覆盖到 CAP_LAST_CAP=40 及以后）：把调用线程的 permitted/effective 置为
保留掩码（inheritable 保持不变），并对被删位调用 `prctl(PR_CAPBSET_DROP)`
从能力边界集移除——边界集删除本身在内核侧不可逆，可阻止后续 setuid/exec
重新获得这些能力。内核操作结果（是否生效、errno）写入快照和审计事件，不
  会被吞掉或伪造：在无 CAP_SYS_ADMIN 的非特权容器里非零 capset/bset 会
返回 EPERM，测试如实断言 `kernel_errno=1` 且逻辑状态机仍然成立；以 root
运行时测试额外断言内核 `CapEff` 等于部分保留掩码、fork 子进程的 `CapBnd`
已不含被删位。

## 审计

每次 attach、downgrade、被拒的 raise、被拒的 setuid、fork 继承都产生一条
有序审计事件（全局 seq、`CLOCK_REALTIME`/`CLOCK_MONOTONIC` 时间戳、pid/ppid、
事件类型、状态码、old/new/requested 掩码、locked、内核结果、目标 uid、
reason）。三个出口：

- 内存环形表：`sudo_capguard_audit_count()` / `sudo_capguard_audit_get()`；
- JSONL 文件汇：`sudo_capguard_set_audit_file(path)`（`O_APPEND|O_CLOEXEC`，
  0600，每行一个 JSON 对象，掩码用十六进制字符串避免 uint64 精度问题）；
- 同步回调：`sudo_capguard_set_audit_callback()`，在锁外调用。

## 边界覆盖与验收对照

| 题目边界 / 指标 | 实现 | 回归场景（harness 输出标记） |
| --- | --- | --- |
| 降级后再次 setuid | `authorize_setuid` / `authorize_uid_switch`，并接入 `src/exec.c:192` 的 uid 切换前 | `== boundary: setuid after downgrade ==`：guard 拒绝 `setuid(0)`、放行 `setuid(getuid())` 并真实执行、记录 `setuid_denied` 审计 |
| 仅保留部分能力 | `downgrade` 交集语义 + `has/check/snapshot` | `== boundary: partial capability set ==`：保留 CHOWN+NET_RAW、删除位不可见、二次收窄、宽请求不能恢复 |
| 子进程继承 | `sudo_capguard_fork_inherit()` 在子进程复制记录（掩码+标记） | `== boundary: child process inheritance ==`：真实 `fork()`+`waitpid`，子进程断言掩码/标记继承且 raise、setuid 均被拒 |
| 并发降级 | 读写锁 + 原子状态 + 哈希表；8 线程 barrier 竞争降级/检查，另有 4 线程拒绝风暴 | `== boundary: concurrent downgrade ==`：最终掩码收敛为各 keep 交集（仅 CHOWN），全部提权尝试被拒；`verify.sh` 另跑 ThreadSanitizer |
| 不可恢复 | locked 唯一置位点、无清除 API、生产对象无 reset 符号 | `== guarantee: post-downgrade raise is rejected ==`：逐位拒绝所有已删能力的 raise |
| 降级审计 | 环形表 + JSONL + 回调 | `== audit: ... ==`，`verify.sh` 用 python3 解析 JSONL 校验事件/掩码/reason |
| 性能门槛 | 检查热路径无锁外开销 | `== performance: 100000 capability checks ==`，实测约 12–14 ms（门槛 200 ms，约 15 倍余量） |
| 现有 API 兼容 | 纯新增头/源/符号；无记录即放行；`lib/util/util.exp.in` 导出 17 个符号 | `== api compatibility ==` + 全树 `make -j16` 通过、`src/.libs/sudo` 正确解析新符号 |

## 一键复跑

无需先 `./configure`，任意工作目录下执行：

```sh
sh lib/util/regress/capguard/verify.sh
```

脚本会：用严格警告编译 harness 与 `lib/util/capguard.c`（定义
`SUDO_CAPGUARD_UNIT_TEST` 以启用场景间表重置）；运行 9 个场景共 72 项断言；
校验 10 万次检查耗时 ≤ 200 ms；用 python3 校验审计 JSONL；检查状态三元组、
生产对象不含 `sudo_capguard_test_reset`、头文件无清除接口、源码无
`locked -> 0` 写入；若工具链支持则再跑一遍 ThreadSanitizer。结尾打印
`CAPGUARD_VERIFY: PASS` 并以退出码 0 表示通过。

手动运行（等价命令）：

```sh
gcc -std=gnu17 -O2 -Wall -Wextra -Wshadow \
  -DSUDO_CAPGUARD_UNIT_TEST -Iinclude \
  -o /tmp/capguard_test \
  lib/util/regress/capguard/capguard_test.c lib/util/capguard.c -lpthread
/tmp/capguard_test /tmp/audit.jsonl
```

已在本机验证：`verify.sh` 连续多轮通过（含 `bash` 与 `sh`、不同 cwd）；
`gcc -fsanitize=address,undefined` 运行无报告；ThreadSanitizer 无数据竞争；
完整 `make -j16` 构建成功，`libsudo_util.so` 导出全部 17 个
`sudo_capguard_*` 符号，外部程序链接该共享库调用语义正确。

## 新增/修改文件

- `include/sudo_capguard.h`：公共 API、事件结构、快照结构、状态码。
- `lib/util/capguard.c`：哈希进程表、单向降级、拒绝闸门、审计、内核适配、
  fork 继承、性能快路径。
- `lib/util/regress/capguard/capguard_test.c`：全覆盖验收 harness。
- `lib/util/regress/capguard/verify.sh`：一键构建与验收脚本。
- `lib/util/Makefile.in`：把 `capguard.lo` 加入 `libsudo_util` 对象列表。
- `lib/util/util.exp.in`：导出新公共符号（生成的 `util.map` 随之包含）。
- `src/exec.c`：uid 切换前接入 capguard 闸门。
- `MANIFEST`：收录新文件。
