# sudoers 参数匹配严格性分析 — 验收说明

本目录是“sudo 命令参数通配/正则越权风险分析”特性的验收夹具与端到端
验证脚本。核心实现位于：

- `plugins/sudoers/pattern_audit.h` / `pattern_audit.c`：与解析器无关的
  严格性分析引擎（风险分级、稳定风险码、收紧写法生成，建议结果会自检）。
- `plugins/sudoers/pattern_audit_tree.c`：遍历已解析的 sudoers 语法树
  （含 `Cmnd_Alias` 展开）并收集每条命令规则的分析结果。
- `plugins/sudoers/sudoers_audit.c`：独立工具 `sudoers-audit(1)`，支持
  sudoers 文件 / stdin / 单规则（`--command/--args`）输入，文本与
  `--json` 输出，`--fail-level` 退出码门槛。
- `plugins/sudoers/visudo.c`：新增 `visudo -A/--audit`，复用同一报告。
- `plugins/sudoers/check_pattern_audit.c`：C 单元契约测试（已接入
  `make check`）。

## 威胁模型（与 sudo 实际匹配语义一致）

sudoers 把 argv 用单个空格拼接成字符串，再对整串做 `fnmatch(3)`（glob）
或 `^...$` 形式的 POSIX 扩展正则匹配。因此：

- 裸 `*`（如 `/usr/bin/vim *`）匹配整个参数串，编辑器可用 `:!cmd`
  逃逸为 root shell；
- 嵌入的 `*`（如 `/var/log -name *.log`）中的 `*` 可匹配空格，把
  `-exec`/`--checkpoint-action=exec=` 等危险选项“偷渡”进匹配范围；
- 正则里的 `.*`/`.+` 可跨越参数边界，等价于不限制参数（如
  `^-f /usr/local/bin/.*\.awk$` 还存在路径穿越）。

## 三组必判越权规则（`risky.sudoers`）

| 组 | 规则 | 风险码 | 收紧写法（工具输出） |
| --- | --- | --- | --- |
| 1 | `webadmin ALL=(ALL) NOPASSWD: /usr/bin/vim *` | `GLOB_STAR_ANY` + `DANGEROUS_COMMAND_CAPABILITY` | `/usr/bin/vim ^/srv/www/[A-Za-z0-9_./-]+\.(conf\|ini\|cfg\|txt\|md\|log\|yaml\|yml)$`（并建议改用 `sudoedit` 或加 `NOEXEC`） |
| 2 | `ops ALL=(ALL) /usr/bin/find /var/log -name *.log` | `GLOB_STAR_CROSS_ARGUMENTS` + `DANGEROUS_COMMAND_CAPABILITY` | `/usr/bin/find ^/var/log -name [^ ]+\.log$` |
| 3 | `auditor ALL=(ALL) NOPASSWD: /usr/bin/awk ^-f /usr/local/bin/.*\.awk$` | `REGEX_BROAD_ANY` + `DANGEROUS_COMMAND_CAPABILITY` | `/usr/bin/awk ^-f /usr/local/bin/[^ ]*\.awk$` |

## 零误报安全规则（`safe.sudoers`，10 条）

覆盖：全字面量参数列表（`systemctl restart nginx`、`find ... -name app.log`
等）、`""` 无参数习语（`htop ""`）、严格锚定正则且字符类排除空格
（`tar ^-xzf /var/backups/[A-Za-z0-9_.-]+\.tgz$`、vim 目录白名单、
rsync 路径白名单）、定宽字符类（`/var/log/app[0-9].log`，仅 INFO）。
这些规则的严重度均低于 `warn`，`sudoers-audit` 退出码为 0。

## 复现方式

```sh
# 1. 构建（仓库根目录，已配置过 ./configure 时可直接 make）
make -C plugins/sudoers sudoers-audit check_pattern_audit visudo

# 2. 端到端验收（12 项断言：3 组风险判定 + 收紧建议 + 安全集零误报 + JSON）
plugins/sudoers/regress/pattern_audit/verify.sh \
    plugins/sudoers/sudoers-audit

# 3. C 单元契约（也由 make -C plugins/sudoers check 自动执行）
plugins/sudoers/check_pattern_audit -v

# 4. 直接查看报告 / JSON
plugins/sudoers/sudoers-audit --verbose \
    plugins/sudoers/regress/pattern_audit/risky.sudoers
plugins/sudoers/sudoers-audit --json \
    plugins/sudoers/regress/pattern_audit/safe.sudoers

# 5. visudo 集成（原有 visudo -c 行为不变）
plugins/sudoers/visudo --audit -f \
    plugins/sudoers/regress/pattern_audit/risky.sudoers
```

预期 `verify.sh` 输出 `Result: 12 passed, 0 failed`；
`make -C plugins/sudoers check` 中既有套件
（sudoers 174 / testsudoers 70 / visudo 24 / cvtsudoers 88 等）
全部 `0 errors`。

## 兼容性

分析器只读取已解析的规则与模式字符串，不参与、不改变 sudo 的实际匹配；
不使用新语法，所有现有 sudoers 文件仍按原方式解析与执行。新增选项均为
opt-in（`sudoers-audit` 为独立工具，`visudo --audit` 需显式指定）。
