# SSH IPBan Security Monitor

基于 Fail2ban 的轻量级中文 Linux 安全监控及 IP 封禁管理工具。

当前版本：**v1.0.7（预发布测试版）**。使用 Bash 和 Python 3，无独立 Web 面板。

## 功能

- 交互式安装，自定义面板主机名称（不修改系统 hostname）。
- 自动识别 SSH 监听端口、日志后端及可用的防火墙工具。
- 已有 Fail2ban 时可选择仅更新面板（模式1），或应用推荐 SSH 策略（模式2，默认）；模式2 会备份原配置并保留已有白名单、过滤器、日志后端及动作。
- 支持多个 Jail 的状态查看、当前封禁、历史异常认证统计。
- `ban live` 提供每 5 秒刷新、自适应终端大小的彩色监控；区分事件发生时间与检测时间。
- 手动封禁、解封、重载均需交互确认。

## 支持环境

- Debian 12/13、Ubuntu 22.04/24.04：目标环境，需 systemd、Python 3 和 root 权限。
- PVE、飞牛 fnOS：需已有 Fail2ban；模式2仅对已运行的 sshd Jail 应用策略，保留 PVE Web 等其他 Jail。

v1.0.1 已有 VPS 实际运行反馈；不同发行版、递增封禁及重启恢复尚未全面实机验证。建议先在非关键机器测试，保留当前 SSH 会话及服务商控制台访问能力。

## 安装

在 root SSH 交互终端执行。先下载，不使用 `curl | bash`，因为安装过程需要用户输入。

```bash
t=$(date +%s)
curl -fL "https://raw.githubusercontent.com/XiaoZzya/SSH-IPBan-Security-Monitor/main/install-ban.sh?t=$t" -o install-ban.sh && \
curl -fL "https://raw.githubusercontent.com/XiaoZzya/SSH-IPBan-Security-Monitor/main/SHA256SUMS?t=$t" -o SHA256SUMS && \
sha256sum -c SHA256SUMS && bash -n install-ban.sh && bash install-ban.sh
```

请先检查脚本内容，确认来源可信。校验文件用于检查下载完整性，不是独立的发布者签名。

主机名称直接回车使用当前系统名称；更新时则默认保留已有面板名称。新安装时需确认 SSH 端口、白名单以及安装计划。仅将固定可信 IP 加入白名单。

安装提示支持行内编辑。全新安装和已有 Fail2ban 的模式2使用相同的确认流程：长期白名单默认 N（识别到 SSH 来源时），确认安装并启用 SSH 防护默认 Y，刷新 APT 索引默认 Y。选择 N 可跳过索引刷新，不影响后续安装或策略应用。

## 主菜单与自动修复

运行安装器后，主菜单为 `1. 安装/升级`（默认）、`2. 卸载并恢复原有配置`、`0. 退出`。安装/升级内部仍保留已有 Fail2ban 的模式1（仅面板）与模式2（默认应用策略）。

模式2先检查现有服务与配置。当服务未运行、配置语法正确，或检测到已知的 `jail.local` 中 `ignoreip` 和 `[sshd] enabled = true` 拼接错误时，询问是否一键修复并重新尝试安装（默认 Y）。修复前备份，只修复可明确识别的格式问题并校验；修复语法失败会还原文件。服务仍运行但磁盘配置错误、未知语法故障、socket 异常等不盲目重启或修改；直接显示错误。修复成功后继续安装流程一次，后续失败不循环重试。若已有 sshd Jail 未启用，仍须先人工检查。

失败时展示 `BEGIN BAN ERROR` / `END BAN ERROR` 之间的诊断，并尽可能保存到 `/var/lib/xiaoz-ban/backups/ban-error-*.log`（权限 600）。复制给维护者前请脱敏。修复前原文件备份在 `/var/lib/xiaoz-ban/backups/ban-repair-backup-*/`。

主菜单和安装模式数字选项及输入提示使用终端默认颜色。其他内容使用青色标记 IP/CIDR 与标题、黄色标记重要参数和确认提示、绿色标记成功、红色标记故障；`NO_COLOR=1` 可关闭安装器颜色。所有既有安装确认默认值不变。所有 Y/N 确认均不区分大小写，接受 Y/y、N/n、yes/no；无效输入重新提示。

## 卸载与恢复

重新运行安装脚本，选择主菜单 `2`，查看计划并确认（默认 N）。

- 原来已有 Fail2ban：根据可验证的策略备份链逐级恢复本项目覆盖前的配置，移除 ban 面板和面板名称配置；保留其他 Jail、软件包及历史数据库。若文件后来被手工修改、备份不完整或运行时不一致，停止自动恢复，不猜测原配置。
- 由本工具全新安装：仅在确认没有其他已配置/运行 Jail 时停止并禁用 Fail2ban、移除本工具生成的防护配置和面板。保留 Fail2ban 软件包和数据库，不自动 purge 或 autoremove。若确实不再需要软件，可在检查后自行卸载。
- 仅安装过面板：只移除管理面板，不修改原有防护配置。
- 自动修复过的错误格式不会被故意重新引入；原始损坏文件仍保存在修复备份中。恢复策略不回滚封禁数据库或已过期记录，也不保证恢复原服务启停状态。

卸载前仅备份本次涉及的文件到 `/var/lib/xiaoz-ban/backups/ban-uninstall-backup-*/`，失败时尝试恢复卸载前状态。请保留当前 SSH 会话和服务商控制台。尚未在真实服务器验证 v1.0.6 的卸载流程。

## 备份目录整理

从 v1.0.6 起，备份统一保存在 `/var/lib/xiaoz-ban/backups/`（目录权限 700）。选择安装/升级或卸载后，程序自动迁移能识别的旧版 `/root/ban-backup-*`、`/root/ban-policy-backup-*`、`/root/ban-repair-backup-*`、`/root/ban-uninstall-backup-*` 目录，不删除原有备份内容。策略备份迁移前验证清单和文件摘要；目标冲突、跨文件系统移动失败、损坏或无法识别的备份保持原位置，并继续兼容旧路径。迁移是独立整理步骤，即使后来取消安装，也不会自动移回；之前记下的恢复命令需改用新路径。

- 面板备份固定为 `panel-previous/`，仅在面板或名称配置发生变化时更新，保留上一版；旧版迁移来的备份原样保存。
- 策略真正变更时才保存必要的前后文件、清单和独立恢复程序；已有项目策略的内容及可核对运行参数一致时跳过重复备份和重载，但安装及 APT 确认仍然显示。
- 已有旧版完整配置快照不自动删除；卸载恢复仍依赖有效的最初备份及连续的策略变更链。不要手动删除链上的备份。
- 修复、卸载及新诊断日志也统一写入集中目录。旧诊断日志不自动搬动。

查看备份：

```bash
ls -lah /var/lib/xiaoz-ban/backups/
du -sh /var/lib/xiaoz-ban/backups/
```

## 手动更新

重复执行上面的下载、校验和安装步骤即可。已安装 Fail2ban 的服务器会询问安装模式。**只更新面板请明确输入 1**；直接回车选择 2，将检查并应用推荐 SSH 策略，另需确认。已有项目覆盖文件及可检查参数一致时不重复备份或重载。

```bash
ban version
ban
ban live
```

## 常用命令

| 命令 | 用途 |
| --- | --- |
| `ban` | 完整中文防护面板 |
| `ban live` | 实时监控，Ctrl+C 退出 |
| `ban history` | 历史异常认证统计 |
| `ban list [JAIL]` | 当前封禁列表 |
| `ban info IP` | 指定 IP 的状态与数据库记录 |
| `ban ip IP [JAIL]` | 手动封禁，需确认 |
| `ban unban IP [JAIL]` | 手动解封，需确认 |
| `ban log` | 实时日志 |
| `ban status` | 原始防护状态 |
| `ban reload` | 检查并重载现有配置，需确认 |
| `ban version` | 面板版本 |
| `ban help` | 完整帮助 |

多个 Jail 时，手动封禁与解封必须明确指定目标 Jail。手动解封可能清除递增封禁历史。历史异常认证日志条数不等同于独立攻击次数，也不代表成功入侵。

## 默认新安装策略

- 24 小时内匹配 5 次失败，首次封禁 10 分钟。
- 递增封禁预设：10 分钟 → 1 天 → 7 天 → 14 天 → 28 天 → 56 天 → 112 天 → 224 天 → 365 天（上限）。实际行为取决于 Fail2ban 版本、历史数据库和运行状态。
- 历史数据库保留参数：730 天。
- 仅针对确认的 SSH TCP 端口创建防护规则，不修改 SSH 认证方式或清空现有防火墙规则。

已有 Fail2ban 选择模式1时不修改参数；模式2应用以下说明。

## 修改封禁策略

全新安装编辑 `/etc/fail2ban/jail.d/99-xiaoz-ban-ssh.local`；已有 Fail2ban 选择模式2后优先编辑 `/etc/fail2ban/jail.d/zz-xiaoz-ban-policy.local`。修改前备份配置；已有自定义规则请先确认对应 Jail 的配置位置。

- `maxretry`：失败计数阈值。
- `findtime`：统计窗口。
- `bantime`：首次封禁时长。
- `bantime.increment`：是否递增。
- `bantime.factor`、`bantime.multipliers`：递增系数和倍率；修改首次时长时应同步调整。
- `bantime.maxtime`：最长封禁时长。
- `bantime.rndtime`：额外随机时长。

执行 `ban reload` 并确认后检查语法、重载配置，再用 `ban` 查看。已封禁 IP 的时长不保证立即改变。完整说明也可通过 `ban help` 查看。

## 已有 Fail2ban：安装模式与恢复

- `1`：仅安装或更新面板，不触碰 Fail2ban。
- `2`（回车默认）：针对**已运行的 sshd Jail**应用推荐策略，保留原有 SSH 监听端口配置、日志后端、过滤器及防火墙动作；已有白名单默认保留，可追加固定可信地址。不会将原有全端口动作自动改成按端口动作。若服务未运行，将先执行上述预检与修复引导；若 sshd Jail 未运行或持久数据库不可确认，停止应用；可重新运行选择模式1，或先人工修复。
- `0`：取消。

模式2不重复安装软件；与全新安装一样，确认安装后询问是否刷新 APT 索引（默认 Y）。选 Y 只执行 `apt-get update`，不升级软件；刷新失败时在改动 Fail2ban 配置之前停止。模式1仅更新面板，不刷新 APT。若全局数据库保留时间不足730天，会单独询问是否延长（默认是），该参数涉及所有 Jail；不会缩短较长的现有设置。原历史数据库不被清空，但已经过期清理的记录无法恢复。

安装时先显示计划并确认，再创建独立覆盖文件 `/etc/fail2ban/jail.d/zz-xiaoz-ban-policy.local`（如选择延长全局保留时间，另写入 `/etc/fail2ban/fail2ban.d/zz-xiaoz-ban-history.local`）。先检查配置语法和合并结果，再定向重载 `sshd`，检查运行参数。如发现更高优先级配置覆盖或其他配置变化，会停止并尝试恢复。

备份在 `/var/lib/xiaoz-ban/backups/ban-policy-backup-日期时间/`，仅保存本次改动的覆盖文件前后内容、校验清单及恢复程序，不再反复复制整个 `/etc/fail2ban`。安装结束显示实际恢复命令：

```bash
ls -dt /var/lib/xiaoz-ban/backups/ban-policy-backup-*/
# 将下方路径换为安装时显示的真实备份目录
python3 /var/lib/xiaoz-ban/backups/ban-policy-backup-具体时间/restore.py
```

恢复需要确认，仅恢复该次管理覆盖文件及该次修改的全局保留参数；若文件已经被后续修改，拒绝直接覆盖。恢复会定向重启 sshd Jail（不是 sshd 服务），可能短暂影响防火墙封禁；不回滚数据库，不保证恢复已经变化的封禁期限或已清理的历史。保留 SSH 会话和服务商控制台。全新安装没有原有 Fail2ban 配置可恢复。

## 文件位置

| 路径 | 用途 |
| --- | --- |
| `/usr/local/bin/ban` | 管理工具 |
| `/etc/xiaoz-ban/panel.json` | 面板名称 |
| `/etc/fail2ban/jail.d/99-xiaoz-ban-ssh.local` | 新安装 SSH Jail |
| `/etc/fail2ban/fail2ban.d/99-xiaoz-ban-history.local` | 新安装历史保留参数 |
| `/etc/fail2ban/filter.d/sshd.local` | 新安装采用 systemd 后端时的日志匹配配置 |
| `/etc/fail2ban/jail.d/zz-xiaoz-ban-policy.local` | 模式2 SSH 策略覆盖 |
| `/etc/fail2ban/fail2ban.d/zz-xiaoz-ban-history.local` | 模式2可选全局历史保留覆盖 |
| `/var/lib/xiaoz-ban/backups/ban-policy-backup-*` | 模式2原配置与恢复程序 |
| `/var/lib/xiaoz-ban/backups/panel-previous/` | 已有面板及配置备份（若存在） |

## 问题反馈

提交 Issue 时请提供操作系统版本、`ban version`、Fail2ban 版本、脱敏后的报错与复现步骤。不要上传 SSH 私钥、密码、令牌或完整未脱敏的服务器日志。

更新记录见 [CHANGELOG.md](CHANGELOG.md)。
