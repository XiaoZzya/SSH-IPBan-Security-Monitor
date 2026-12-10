# SSH IPBan Security Monitor

基于 Fail2ban 的轻量级中文 Linux 安全监控及 IP 封禁管理工具。

当前版本：**v1.0.2（预发布测试版）**。使用 Bash 和 Python 3，无独立 Web 面板。

## 功能

- 交互式安装，自定义面板主机名称（不修改系统 hostname）。
- 自动识别 SSH 监听端口、日志后端及可用的防火墙工具。
- 已有 Fail2ban 时仅安装或更新管理工具，不覆盖其封禁规则、数据库或服务状态。
- 支持多个 Jail 的状态查看、当前封禁、历史异常认证统计。
- `ban live` 提供每 5 秒刷新、自适应终端大小的彩色监控；区分事件发生时间与检测时间。
- 手动封禁、解封、重载均需交互确认。

## 支持环境

- Debian 12/13、Ubuntu 22.04/24.04：目标环境，需 systemd、Python 3 和 root 权限。
- PVE、飞牛 fnOS：仅在已有 Fail2ban 时安装管理面板，不自动部署底层防护。

v1.0.1 已有 VPS 实际运行反馈；不同发行版、递增封禁及重启恢复尚未全面实机验证。建议先在非关键机器测试，保留当前 SSH 会话及服务商控制台访问能力。

## 安装

在 root SSH 交互终端执行。先下载，不使用 `curl | bash`，因为安装过程需要用户输入。

```bash
curl -fL https://raw.githubusercontent.com/XiaoZzya/SSH-IPBan-Security-Monitor/main/install-ban.sh -o install-ban.sh
curl -fL https://raw.githubusercontent.com/XiaoZzya/SSH-IPBan-Security-Monitor/main/SHA256SUMS -o SHA256SUMS
sha256sum -c SHA256SUMS
bash -n install-ban.sh && bash install-ban.sh
```

请先检查脚本内容，确认来源可信。校验文件用于检查下载完整性，不是独立的发布者签名。

主机名称直接回车使用当前系统名称；更新时则默认保留已有面板名称。新安装时需确认 SSH 端口、白名单以及安装计划。仅将固定可信 IP 加入白名单。

安装提示支持行内编辑。直接回车时，长期白名单默认 N，确认安装和刷新 APT 索引默认 Y。

## 手动更新

重复执行上面的下载、校验和安装步骤即可。已安装 Fail2ban 的服务器只更新 `ban` 面板和面板名称配置，保留原有规则及封禁记录，不自动重载或重启 Fail2ban。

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

已有 Fail2ban 不会被强制切换至这些参数。

## 修改封禁策略

对于本工具新安装的 SSH 防护，编辑 `/etc/fail2ban/jail.d/99-xiaoz-ban-ssh.local`。修改前备份配置；已有自定义规则请先确认对应 Jail 的配置位置。

- `maxretry`：失败计数阈值。
- `findtime`：统计窗口。
- `bantime`：首次封禁时长。
- `bantime.increment`：是否递增。
- `bantime.factor`、`bantime.multipliers`：递增系数和倍率；修改首次时长时应同步调整。
- `bantime.maxtime`：最长封禁时长。
- `bantime.rndtime`：额外随机时长。

执行 `ban reload` 并确认后检查语法、重载配置，再用 `ban` 查看。已封禁 IP 的时长不保证立即改变。完整说明也可通过 `ban help` 查看。

## 文件位置

| 路径 | 用途 |
| --- | --- |
| `/usr/local/bin/ban` | 管理工具 |
| `/etc/xiaoz-ban/panel.json` | 面板名称 |
| `/etc/fail2ban/jail.d/99-xiaoz-ban-ssh.local` | 新安装 SSH Jail |
| `/etc/fail2ban/fail2ban.d/99-xiaoz-ban-history.local` | 新安装历史保留参数 |
| `/etc/fail2ban/filter.d/sshd.local` | 新安装采用 systemd 后端时的日志匹配配置 |
| `/root/ban-backup-*` | 已有面板及配置备份（若存在） |

## 问题反馈

提交 Issue 时请提供操作系统版本、`ban version`、Fail2ban 版本、脱敏后的报错与复现步骤。不要上传 SSH 私钥、密码、令牌或完整未脱敏的服务器日志。

更新记录见 [CHANGELOG.md](CHANGELOG.md)。
