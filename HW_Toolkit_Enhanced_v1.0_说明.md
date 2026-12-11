# HW_Toolkit_Enhanced v1.0 — Linux 应急响应一键排查工具

> 单个 bash 文件，28 个模块，跨发行版兼容，只读、无破坏、生产可直接跑。
>
> 发布日期：2026-09-14
> 版本：v1.0
> 定位：HW 攻防演练蓝队、日常应急响应、安全内审取证

---

## 一、发行版兼容

读 `/etc/os-release` 的 `ID` 字段分流日志路径：**Debian 系** → `/var/log/auth.log` + `/var/log/syslog`；**RHEL 系** → `/var/log/secure` + `/var/log/messages`；**Arch 系** → journald；**Alpine / openSUSE** → `/var/log/messages`。对应文件不存在且 `journalctl` 可用时兜底走 journald 模式。

具体测试覆盖：

| 发行版 | 日志路径 | 已测试点 |
|--------|----------|----------|
| Debian 11/12 | `/var/log/auth.log`、`/var/log/syslog` | 服务账号过滤、debsums 校验 |
| Ubuntu 20.04/22.04/24.04 | 同上 | 同上 |
| Kali Rolling | journald（无 rsyslog） | USE_JOURNAL=1 分支 |
| RHEL/CentOS 7/8/9 | `/var/log/secure`、`/var/log/messages` | rpm -Vf 校验 |
| Rocky/Alma 8/9 | 同上 | 同上 |
| Fedora | 同上 | 同上 |
| Arch/Manjaro | journald | 跳过日志文件检查 |
| Alpine | `/var/log/messages`（busybox syslogd） | find -printf 兜底为 stat 循环 |
| openSUSE/SLES | `/var/log/messages` | 通用路径 |
| 银河麒麟/统信 UOS/欧拉/龙蜥 | RHEL 系路径 | 已加入 ID 识别 |

**依赖检测**：所有非核心命令（`ss`、`systemctl`、`journalctl`、`docker`、`kubectl`、`atq`、`lsattr`、`auditctl`、`debsums`、`firewall-cmd`、`nft`、`openssl`、`python3`、`curl`）都通过 `has_cmd` 函数检测，缺失时降级或跳过，不报错。

---

## 二、28 个模块全景

```
┌──────────────────────────────────────────────────────────────────────────┐
│                     HW_Toolkit_Enhanced v1.0                             │
│                    28 个检测模块 · 跨发行版 · 只读                        │
├────────────────┬────────────────┬────────────────┬──────────────────────┤
│   主机层 01-13 │   Web 层 14-15 │  网络层 16-18  │   容器层 19-20       │
├────────────────┼────────────────┼────────────────┼──────────────────────┤
│ 01 系统信息    │ 14 Webshell    │ 16 C2 检测     │ 19 Docker            │
│ 02 用户认证    │ 15 Web 日志    │ 17 威胁情报    │ 20 Kubernetes        │
│ 03 登录日志    │                │ 18 漏洞快扫    │                      │
│ 04 进程排查    │                │                │                      │
│ 05 网络连接    │                │                │                      │
│ 06 定时任务    │                │                │                      │
│ 07 启动服务    │                │                │                      │
│ 08 文件系统    │                │                │                      │
│ 09 内核模块    │                │                │                      │
│ 10 环境劫持    │                │                │                      │
│ 11 日志完整性  │                │                │                      │
│ 12 Rootkit     │                │                │                      │
│ 13 持久化      │                │                │                      │
├────────────────┴────────────────┴────────────────┴──────────────────────┤
│                          扩展层 21-28                                    │
├──────────────────────────────────────────────────────────────────────────┤
│ 21 反弹 shell 特征    22 PAM 完整性      23 SSH 密钥审计                 │
│ 24 敏感凭据搜索       25 Timestomping    26 防火墙审计                   │
│ 27 DNS/hosts 劫持     28 Shell History 异常                              │
└──────────────────────────────────────────────────────────────────────────┘
```

---

## 三、各模块详细说明

### 主机层（01-13）

**01 基本系统信息**：主机名、IP、发行版、内核版本、uptime、日志后端（journald/rsyslog）。附带内核提权 CVE 提示：DirtyCow（CVE-2016-5195，<4.8.3）、DirtyPipe（CVE-2022-0847，5.8-5.16）、PwnKit（CVE-2021-4034，polkit）。

**02 用户与认证排查**（修复重点）：
- UID=0 用户（应仅 root）
- 可登录 shell 用户列表（bash/sh/zsh/dash/fish/ksh/csh/tcsh）
- **空密码检查仅针对可登录 shell 账号**，nologin 服务账号直接跳过
- sudo 权限（含 `/etc/sudoers.d/`）+ NOPASSWD 提示
- SSH 配置：`PermitRootLogin`、`PasswordAuthentication`、`Port`、`PermitEmptyPasswords`
- `authorized_keys` 审计：文件数、owner、key 数、可疑 option（`command=`、`environment=`、`permitopen=`）

**03 登录与认证日志**（发行版感知）：
- `last -n 15 -F` 最近成功登录
- 凌晨时段（00-06）异常登录（journald 或 auth.log/secure）
- 失败登录统计：总数 + Top 10 攻击源 IP + Top 5 目标用户
- `/var/log/btmp` 记录数

**04 进程排查**（修复重点）：
- CPU / 内存 Top 10
- **隐藏进程检测（ps vs /proc）已排除脚本自身进程树**，并做二次确认避免时序竞争
- 可疑路径进程（`/tmp`、`/var/tmp`、`/dev/shm`）
- 僵尸进程
- 已删除文件但仍运行的进程（`(deleted)` 标记）

**05 网络连接**：
- 监听端口全景（`ss -tulnp` / `netstat -tulnp`）
- 已建立外部连接
- 后门端口检测：4444/5555/6666/7777/8888/9999/12345/31337/1234/4321
- 外连 IP Top 15
- 单进程大量连接（>50）→ 疑似扫描/爆破

**06 定时任务**：`/etc/crontab`、`/etc/cron.{hourly,daily,weekly,monthly,d}`、用户级 `crontab -l -u`、可疑命令特征（`curl/wget/nc/base64/eval/bash -i/python.*socket/dev/tcp`）、`at` 队列。

**07 启动服务**：已启用 systemd 服务数、失败服务、近 7 天 unit 文件变更、`rc.local`、`/etc/bash.bashrc`、`/etc/profile`、`/root/.bashrc` 等 shell rc 后门特征、`/etc/profile.d` 近期变更。

**08 文件系统**：
- SUID/SGID 审计（对比标准白名单：passwd/sudo/chsh/chfn/gpasswd/newgrp/mount/umount/su/pkexec/crontab/ssh-agent 等）
- `/tmp`、`/var/tmp`、`/dev/shm` 可执行文件与脚本
- 敏感目录近 3 天变更（`/etc`、`/usr/bin`、`/usr/sbin`、`/bin`、`/sbin`）
- **`chattr +i` 锁定文件检测**（`lsattr -R`）

**09 内核模块**：已加载数量、可疑名（`rootkit|hook|hide|diamorphine|reptile|azazel|suterusu|kbeast|ipsecs|symbiote`）、非标准路径加载的模块（`/proc/modules` 中来源为 `/tmp`/`/dev/shm` 的）。

**10 环境变量与库劫持**：`LD_PRELOAD`、`/etc/ld.so.preload`、`/etc/ld.so.conf.d/` 近 30 天变更、PATH 当前目录/临时目录劫持。

**11 日志完整性**（发行版感知）：
- 只有 rsyslog 系发行版才检查 `/var/log/auth.log`、`/var/log/syslog`（或 `secure`/`messages`）
- Arch/Alpine 走 journald 时不再报"文件缺失"误告警
- `journalctl --disk-usage` 空间占用
- 日志清空/截断迹象（大小为 0 的关键日志）

**12 Rootkit 痕迹**：
- 常见路径（`/usr/lib/.ice`、`/tmp/.ice`、`/dev/.udev`、`/var/tmp/.cache`、`/usr/include/.sys`、`/etc/.systemd`、`/lib/.lib` 等）
- 关键命令完整性：`ls`、`ps`、`netstat`、`ss`、`find`、`top`、`lsof`、`cat`、`grep`、`whoami`、`id`、`kill`、`sshd`
  - 静态编译检测（`file`）
  - RPM 校验（`rpm -Vf`）
  - debsums 校验（Debian 系）
- 系统路径下异常隐藏目录

**13 持久化机制**：`systemd timer`（对比标准白名单：apt/dpkg/fstrim/logrotate/man-db/systemd-*/e2scrub/phpsession/snapd 等）、`/etc/init.d` 近 30 天变更、全用户 shell rc 文件后门特征（`curl|sh`、`nc -e`、`bash -i >&`、`base64 -d | sh`、`/dev/tcp/`、`python.*pty.spawn`）、`/etc/hosts`、`/etc/resolv.conf`、`/etc/nsswitch.conf` 变更时间。

### Web 层（14-15）

**14 Webshell 深度检测**：
- 自动探测 Web 根：`/usr/share/nginx/html`、`/var/www`、`/var/www/html`、`/www/wwwroot`、`/home/www`、`/opt/tomcat/webapps`、`/var/lib/tomcat/webapps`、`/srv/www`
- 已知文件名（c99/r57/b374k/wso/cmd/shell/1/2/404/alfa-shell/indoxploit 等）
- PHP 高危函数正则（`eval(base64_decode|gzinflate|str_rot13|$_POST/GET/REQUEST/COOKIE)`、`assert($_`、`system/exec/passthru/shell_exec/popen/proc_open`、`preg_replace.*/e`、`create_function`）
- JSP 特征（`Runtime.getRuntime().exec`、`ProcessBuilder`、`ClassLoader.defineClass`、`ScriptEngine`）
- ASP/ASPX 特征（`Execute(Request`、`WScript.Shell`、`Server.CreateObject`、`powershell -enc`）
- 近 7 天修改的 Web 脚本
- 隐藏 Web 脚本（`.shell.php` 等）
- **高熵值检测（香农熵 > 7.0，用 python3 计算）**
- `.htaccess` 后门（`AddType application/x-httpd-php`、`auto_prepend_file`、`SetHandler`）
- 工具特征（冰蝎/哥斯拉/蚁剑/reGeorg）

**15 Web 日志攻击特征**（修复重点）：
- 自动扫：`/var/log/nginx/access.log`、`/var/log/apache2/access.log`、`/var/log/httpd/access_log`、`/usr/local/tomcat/logs/localhost_access_log.*.txt`
- **空日志文件保护**（`safe_wc_l` 函数：文件不存在/不可读/大小为 0 直接返回 0，跳过分析，不再触发算术表达式崩溃）
- SQLi / XSS / 命令注入 / 目录扫描 / 敏感文件访问 / 扫描器 UA（sqlmap/nikto/nmap/masscan/acunetix/nessus/burpsuite/dirbuster/gobuster/wpscan/zgrab）
- HTTP 状态码分布 Top 10
- 暴力破解特征（同 IP 401/403 > 20 次）
- 非标准 HTTP 方法（PUT/DELETE/TRACE/OPTIONS/PATCH/PROPFIND/MOVE/COPY/MKCOL）

### 网络层（16-18）

**16 异常外联与 C2**：
- DNS 隧道特征（超长域名 >40 字符）
- 常见 C2 端口外连（50050/50051/8443/443/8080/1234/4444/5555/6666/7777/9999/31337/12345/8000/8888/9001/9002）
- 代理隧道工具进程（`frpc/frps/nps/npc/chisel/regeorg/neoregorg/ew./lcx/termite/proxychains/ss-local/ss-server/v2ray/xray/trojan/naiveproxy`）
- 隧道工具文件（`/tmp`、`/var/tmp`、`/dev/shm`、`/root`、`/home`、`/opt`、`/usr/local/bin` 下的 `frpc*`、`chisel*`、`reGeorg*`、`ew_*`、`lcx*` 等）
- 非工作时段（00-06）网络活动快照

**17 威胁情报 IP（微步在线）**：
- 自动提取外部连接 IP（过滤内网/回环/保留地址）
- 有 `--api-key`：批量调用微步 API `https://api.threatbook.cn/v3/scene/ip_reputation`，按判定分级（恶意/可疑/正常/未知），带限速（`sleep 0.3`）
- 无 API Key：**降级为 IP 列表输出**，附在线查询链接（微步 / 奇安信 TI）

**18 漏洞快速排查**：
- 高危端口服务探测（14 种）：Redis 6379 / MongoDB 27017 / ES 9200 / ZooKeeper 2181 / Memcached 11211 / PostgreSQL 5432 / MySQL 3306 / MSSQL 1433 / Oracle 1521 / CouchDB 5984 / MinIO 9000 / DockerAPI 2375/2376 / Kubelet 10250
- 区分本地监听 vs 全网卡监听（0.0.0.0/\*/[::]）
- 高危组件搜索：Log4j jar、Fastjson jar
- SSL/TLS 证书过期检查（`/etc/ssl/certs`、`/etc/pki/tls/certs`、`/etc/nginx/ssl`、`/etc/letsencrypt/live`）：<0 天为已过期，<30 天为即将过期
- Web 敏感路径泄露：`.git`、`.svn`、`.env`、`.DS_Store`、`backup.zip`、`www.zip`、`web.tar.gz`、`phpinfo.php`、`info.php`、`test.php`

### 容器层（19-20）

**19 Docker**：
- 运行中容器列表
- **特权容器**（`HostConfig.Privileged=true`）
- **敏感挂载**（`/etc:/`、`/root:/`、`/var/run/docker.sock`、`/:/host`、`/proc:/`）
- daemon 配置：`/etc/docker/daemon.json` 中 `"hosts": ["tcp://0.0.0.0:..."]` 严重风险
- 2375 端口开放检测

**20 Kubernetes**：
- 集群可达性
- **特权 Pod**（跨命名空间扫描 `securityContext.privileged`）
- **默认 ServiceAccount 绑定 cluster-admin**
- kubeconfig 权限（`/root/.kube/config`、`/etc/kubernetes/admin.conf`、`~/.kube/config` 应为 600/400）

### 扩展层（21-28）

**21 反弹 shell 特征进程**：`bash -i >&`、`/dev/tcp/`、`nc -e`、`socat EXEC`、`openssl s_client | sh`、`python -c socket`、`perl -e socket`、`ruby -rsocket`、`php -r fsockopen`、`mkfifo /tmp/` 等命令行特征。

**22 PAM 完整性**：`/etc/pam.d` 近 30 天变更、`pam_unix.so` sha256 记录 + rpm/debsums 校验、静态编译检测、PAM 配置引用可疑模块（`/tmp/*.so`、`pam_exec.so` 滥用）。

**23 SSH 密钥与 authorized_keys 审计**：`authorized_keys` 近期变更 + 内容 dump、`id_rsa`/`id_ed25519`/`*.pem` 私钥权限检查（应为 600/400）、SSH host key 指纹、`known_hosts` mtime。

**24 敏感凭据文件搜索**：`/root`、`/home`、`/etc`、`/opt`、`/var/www`、`/srv` 下配置文件明文密码/API Key/token/secret 检测，输出时 value 自动脱敏为 `***MASKED***`；云凭据文件（`.aws/credentials`、`.aliyun/config.json`、`.docker/config.json`、`.kube/config`、`.ossutilconfig`、`.cos.conf`）权限审计。

**25 Timestomping 检测**：关键路径下 mtime 显著早于 ctime（>1 小时）的可执行文件（`touch` 只能改 mtime，改不了 ctime，二者错位是时间戳伪造的铁证）。

**26 防火墙规则审计**：`iptables` INPUT 链默认策略、公网开放的高危端口 ACCEPT 规则（22/23/3389/6379/27017/9200/11211/2375/10250）、`nftables` ruleset、`firewalld` 状态、混杂模式网卡。

**27 DNS/hosts 劫持检测**：`/etc/resolv.conf` 变更 + nameserver 白名单比对（8.8.8.8/1.1.1.1/114.114.114.114/223.5.5.5 等）、`/etc/hosts` 常见被劫持域名（google/github/aliyun/tencent 等）指向异常检测、`/etc/nsswitch.conf` 变更。

**28 Shell History 异常**：`HISTFILE` 指向 `/dev/null` 或临时目录、`.bash_history` 软链到 `/dev/null`（永久丢弃）、size=0（被清空）、危险命令特征匹配（`curl | bash`、`nc -e`、`rm -rf /`、`mkfs`、`dd of=/dev/`、`chmod 777 /`、`chattr +i`、`history -c`、`shred .bash_history`）、`auditd` 状态与规则。

---

## 四、使用指南

### 基础用法

```bash
# 上传到目标机
scp hw_toolkit.sh root@target:/tmp/

# 赋予执行权限
chmod +x /tmp/hw_toolkit.sh

# 完整扫描（推荐，需 root）
sudo /tmp/hw_toolkit.sh

# 指定微步 API Key（模块 17 使用）
sudo /tmp/hw_toolkit.sh --api-key YOUR_THREATBOOK_KEY
```

### 场景化用法

```bash
# 场景 1：Web 服务器全面排查（指定 Web 根和日志目录）
sudo ./hw_toolkit.sh --webdir /www/wwwroot --logdir /var/log/nginx

# 场景 2：快速巡检（跳过耗时的全盘 find / 熵值计算 / 凭据搜索 / timestomping）
sudo ./hw_toolkit.sh --quick

# 场景 3：只查主机层（跳过 Web / 漏洞 / 威胁情报 / 容器 / 扩展）
sudo ./hw_toolkit.sh --skip-web --skip-vuln --skip-ti --skip-container --skip-extra

# 场景 4：批量部署到多台服务器
mkdir -p reports
for host in $(cat server_list.txt); do
  scp hw_toolkit.sh root@$host:/tmp/
  ssh root@$host "bash /tmp/hw_toolkit.sh --quick" > reports/$host.txt 2>&1
done

# 场景 5：应急首查（怀疑被打穿时，只跑关键 5 个模块，30 秒出结果）
sudo ./hw_toolkit.sh --skip-web --skip-vuln --skip-ti --skip-container
```

### 参数一览

| 参数 | 作用 |
|------|------|
| `--webdir DIR` | 指定 Web 根目录（默认自动探测） |
| `--logdir DIR` | 指定 Web 日志目录（默认自动探测） |
| `--api-key KEY` | 微步在线 API Key（模块 17） |
| `--quick` | 快速巡检模式，跳过深度扫描 |
| `--skip-web` | 跳过 Web 层（14-15） |
| `--skip-log` | 只跳过 Web 日志分析（15） |
| `--skip-vuln` | 跳过漏洞扫描（18） |
| `--skip-ti` | 跳过威胁情报（17） |
| `--skip-container` | 跳过容器层（19-20） |
| `--skip-extra` | 跳过扩展模块（21-28） |
| `-h`, `--help` | 帮助 |

---

## 五、输出与报告

脚本执行完成后，在 `/tmp/hw_toolkit_YYYYMMDD_HHMMSS.XXXXXXXX/` 目录下生成三个文件（`XXXXXXXX` 为 `mktemp` 生成的随机后缀，路径不可预测）：

| 文件 | 说明 |
|------|------|
| `full_report.txt` | 完整扫描报告（含所有模块详细输出，纯文本无色码） |
| `suspect_files.txt` | 疑似恶意文件/进程/IP 清单（去重，TSV 格式：路径\t原因） |
| `summary.txt` | 简报（告警数、警告数、疑似文件条目数、结论） |

### summary.txt 示例

```
================================================================================
                    Linux 应急响应排查简报 (HW_Toolkit_Enhanced v1.0)
================================================================================
时间:     2026-09-04 10:30:00 CST
主机:     web-prod-01 (192.168.1.1)
系统:     centos 7.9 (内核 3.10.0-1160.el7.x86_64)
用户:     root (UID=0)
模式:     full
耗时:     3分12秒
报告目录: /tmp/hw_toolkit_20260904_103000.a1b2c3d4

--------------------------------------------------------------------------------
扫描结果统计
--------------------------------------------------------------------------------
  高危告警 (CRIT):  2
  警告项   (WARN):  5
  正常项   (OK):    47
  信息项   (INFO):  132
  疑似文件条目:     3

跳过的模块:
  （无）

--------------------------------------------------------------------------------
最终结论
--------------------------------------------------------------------------------
状态: 存在高危告警 - 需立即处置

详细结果见: /tmp/hw_toolkit_20260904_103000.a1b2c3d4/full_report.txt
疑似文件清单: /tmp/hw_toolkit_20260904_103000.a1b2c3d4/suspect_files.txt

================================================================================
```

### 分级说明

- **`[× 异常]` (CRIT)** — 高危，需立即处置。例：非 root 的 UID=0 账户、可登录账号空密码、发现 Webshell 特征、恶意 IP、反弹 shell 进程、PAM 库校验失败、Docker API 公网暴露等。
- **`[! 警告]` (WARN)** — 需人工复核。例：SSH 默认端口、sudo NOPASSWD、日志切割后为空、非标准 SUID、近期变更的 unit/rc 文件、证书即将过期等。
- **`[√ 正常]` (OK)** — 检测通过。
- **信息项 (INFO)** — 上下文数据，供人工判读。

---

## 六、只读承诺

| ✅ 会做 | ❌ 绝不做 |
|--------|----------|
| 读取系统信息（`/etc/passwd`、`/proc`、`/sys`） | 修改任何系统配置 |
| 分析日志文件（`grep`、`awk`） | 终止任何进程 |
| 扫描文件特征（`find`、`file`、`sha256sum`） | 封禁任何 IP |
| 查询威胁情报（`curl` GET，只查不改） | 修改防火墙规则 |
| 生成报告文件（仅在 `/tmp/hw_toolkit_*/` 下写） | 删除任何文件 |
| 检查服务状态（`systemctl status` 只读子命令） | 安装/卸载任何软件 |
| 计算文件熵值（`python3` 只读） | 修改任何文件属性（含 `chattr`、`chmod`、`chown`、`touch`） |

**写入位置仅限**：`/tmp/hw_toolkit_YYYYMMDD_HHMMSS.XXXXXXXX/{full_report.txt, summary.txt, suspect_files.txt}`。

**审计友好**：`umask 077`，报告文件仅 root 可读，避免敏感信息（IP、账户名、凭据 key）泄露给普通用户。

---

## 七、免责与使用建议

**本工具只做检测不做处置**。发现告警后请：

1. 先看 `summary.txt` 判断严重程度
2. 详细定位看 `full_report.txt` 对应模块
3. 疑似文件/进程/IP 清单看 `suspect_files.txt`
4. **不要盲目删除可疑文件**，先做取证（`cp -a` 到隔离目录 + `sha256sum` 记录 + `stat` 保存时间戳），再上报应急负责人
5. 高危告警（CRIT）建议同步走公司应急响应流程（隔离主机 → 保留证据 → 溯源 → 修复 → 复盘）

**测试建议**：

- 首次上生产前，先在跳板机 / 测试机跑一次，摸清正常告警基线
- `--quick` 模式跑一次看时长，评估生产机全量扫描的耗时窗口
- 关键生产库（DB/中间件）建议只跑 `--skip-web --skip-extra` 精简版，避免深度扫描影响性能

---

## 附：脚本获取与校验

- 脚本文件：`hw_toolkit.sh`（2600+ 行，约 97KB）
- 建议 sha256 校验后使用：`sha256sum hw_toolkit.sh`
- 首次运行前先看一遍源码，确认无外联到你的敏感数据（脚本仅在指定 `--api-key` 时才访问 `api.threatbook.cn`）

**Credits**：思路来源于公众号"一个包包菜"《HW-Linux 应急工具排查》（2026-09-03 发布），本工具在其 20 模块基础上修复通用 bug 并扩展至 28 模块。
