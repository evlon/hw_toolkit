# hw_toolkit

Linux 应急响应一键排查脚本。单个 bash 文件，28 个模块，跑一遍把主机翻个底朝天，出一份分级报告。

只做检测不做处置，全程只读，生产环境可以直接跑。

---

## 这脚本解决什么问题

被打穿的时候，最烦的不是查不出来，是**要查的东西太散**——账户后门要翻 `/etc/passwd`，Webshell 要扫 web 目录，反弹 shell 要看进程，Rootkit 要校验命令 hash，持久化要查 systemd timer 和 profile.d，凭据泄露要 grep 配置文件……

一个个手敲，一是慢，二是容易漏，三是查完没个统一报告，回头写事件复盘还得重新组织材料。

所以写了这个脚本，一条命令跑完，28 个模块串起来，输出三个文件：完整报告、疑似清单、简报。

---

## 快速开始

```bash
# 拉下来
wget https://raw.githubusercontent.com/GoghOrz/hw_toolkit/main/hw_toolkit.sh
chmod +x hw_toolkit.sh

# 校验（推荐，防止传输被替换）
sha256sum hw_toolkit.sh

# 先快速跑一遍摸基线
sudo ./hw_toolkit.sh --quick

# 全量扫描
sudo ./hw_toolkit.sh
```

需要 root，因为要读 `/etc/shadow`、`/proc/*/exe`、其他用户的 home 目录。

**第一次上生产前建议**：先在跳板机或测试机跑一遍，把正常告警记下来当基线，不然真出事的时候你分不清哪些是新出现的、哪些是本来就有的。

---

## 28 个模块

按功能分了五层。

**主机层 (01-13)**：系统信息、用户认证、登录日志、进程排查、网络连接、定时任务、启动服务、文件系统、内核模块、环境变量与库劫持、日志完整性、Rootkit 痕迹、持久化机制。

**Web 层 (14-15)**：Webshell 深度检测（8 项特征）、Web 日志攻击特征分析（SQLi/XSS/命令注入/目录扫描/暴力破解/扫描器 UA）。

**网络层 (16-18)**：C2 通信检测、威胁情报 IP 查询（微步在线）、漏洞快速排查（14 种高危端口服务 + 组件版本 + 证书过期 + 敏感路径泄露）。

**容器层 (19-20)**：Docker 特权容器与敏感挂载、K8s 特权 Pod 与 SA 绑定。

**扩展层 (21-28)**：反弹 shell 特征、PAM 完整性、SSH 密钥审计、敏感凭据搜索、Timestomping、防火墙审计、DNS/hosts 劫持、Shell History 异常。

具体每个模块查什么，展开看下面。

<details>
<summary>主机层 01-13</summary>

**01 系统信息**：主机名、IP、发行版、内核版本、uptime、日志后端（journald 还是 rsyslog）。顺手对了下几个常见内核提权 CVE 的版本区间（DirtyCow、DirtyPipe、PwnKit），命中就提示。

**02 用户与认证**：
- UID=0 的账户（应该只有 root）
- 可登录 shell 的用户列表
- **空密码检查**——这里踩过坑，只查 shell 是 bash/sh/zsh/dash/fish 之类的真登录账号，`nologin` 的系统服务账号（mysql/redis/sshd/dhcpcd/tcpdump 那些）自动跳过。不然一跑就是三十多个红色告警，全是误报
- sudo 权限配置，包括 `/etc/sudoers.d/` 下的附加文件，NOPASSWD 单独提示
- SSH 配置：PermitRootLogin / PasswordAuthentication / Port / PermitEmptyPasswords
- authorized_keys：谁的、几条 key、有没有 `command=` `environment=` `permitopen=` 这种受限选项

**03 登录日志**：
- `last -n 15` 最近成功登录
- 凌晨 00-06 的登录（近 7 天），运维正常不会这个点登
- 失败登录总数 + Top 10 攻击源 IP + Top 5 目标用户
- 兼容 journald 和 rsyslog 两种日志源

**04 进程排查**：
- CPU / 内存 Top 10
- 隐藏进程检测（`ps` 输出和 `/proc` 目录对比）——**这里也踩过坑**，脚本自己 fork 出来的子进程在采集瞬间可能已退出，会被误判成隐藏进程。所以先递归收集自己的整个进程树 PID，检测时排除掉，再做一次二次确认
- 可疑路径进程：`/tmp`、`/var/tmp`、`/dev/shm` 下的
- 僵尸进程
- 已删除但仍在运行的进程（`ls -l /proc/*/exe` 带 `(deleted)` 标记）——恶意程序常用手段

**05 网络连接**：
- 监听端口全景
- 已建立的外部连接
- 后门端口：4444、5555、6666、7777、8888、9999、12345、31337 等
- 外连 IP Top 15
- 单进程连接数 >50 的（可能是扫描或爆破）

**06 定时任务**：`/etc/crontab`、`/etc/cron.{hourly,daily,weekly,monthly,d}`、所有用户的 `crontab -l -u`、`at` 队列。可疑命令特征匹配：`curl`、`wget`、`nc`、`base64`、`eval`、`bash -i`、`python.*socket`、`/dev/tcp/`。

**07 启动服务**：已启用的 systemd 服务、失败服务、近 7 天修改过的 unit 文件。`rc.local` 和 shell rc（`/etc/profile`、`/etc/bash.bashrc`、`/root/.bashrc`）里的后门命令。`/etc/profile.d` 近 30 天变更。

**08 文件系统**：
- SUID/SGID 审计，对比一个标准白名单（passwd/sudo/chsh/mount/su/pkexec 这些），非标准的单独列出来
- `/tmp`、`/var/tmp`、`/dev/shm` 下的可执行文件和脚本
- 敏感目录近 3 天变更（`/etc`、`/usr/bin`、`/usr/sbin`、`/bin`、`/sbin`）
- **`chattr +i` 锁定文件**——Rootkit 常用的自我保护手段，正常业务基本不会用

**09 内核模块**：加载数量、可疑模块名（`rootkit|hook|hide|diamorphine|reptile|azazel|suterusu|kbeast|ipsecs|symbiote`）、非标准路径加载的模块（`/proc/modules` 里来源是 `/tmp` 或 `/dev/shm` 的）。

**10 环境变量与库劫持**：`LD_PRELOAD`、`/etc/ld.so.preload`、`/etc/ld.so.conf.d/` 近 30 天变更、PATH 里有没有 `.` 或 `/tmp` 之类的当前目录劫持。

**11 日志完整性**：**这里做了发行版感知**——Debian/Ubuntu 查 `auth.log`+`syslog`，RHEL 系查 `secure`+`messages`，Arch/Alpine 走 journald 就不查文件了。不然在 Kali 或 Arch 上跑会报一堆"日志文件缺失"的误告警。顺便查 `journalctl --disk-usage` 和关键日志被清空（大小为 0）的情况。

**12 Rootkit 痕迹**：
- 常见路径：`/usr/lib/.ice`、`/tmp/.ice`、`/dev/.udev`、`/var/tmp/.cache`、`/usr/include/.sys`、`/etc/.systemd`、`/lib/.lib` 这些
- 关键命令完整性：`ls`、`ps`、`netstat`、`ss`、`find`、`top`、`lsof`、`cat`、`grep`、`whoami`、`id`、`kill`、`sshd`——先 `file` 看是不是静态编译（正常发行版都是动态链接），再 `rpm -Vf` 或 `debsums` 校验 hash
- 系统路径下的隐藏目录（点开头，排除 `.cache`/`.local`/`.config` 这种正常的）

**13 持久化机制**：
- systemd timer，对比一个标准白名单（apt/dpkg/fstrim/logrotate/man-db/systemd-* 这些），非标准的单独列
- `/etc/init.d` 近 30 天变更
- 全用户的 shell rc 文件后门特征：`curl|sh`、`nc -e`、`bash -i >&`、`base64 -d|sh`、`/dev/tcp/`、`python.*pty.spawn`
- `/etc/hosts`、`/etc/resolv.conf`、`/etc/nsswitch.conf` 变更时间

</details>

<details>
<summary>Web 层 14-15</summary>

**14 Webshell 深度检测**：自动探测 web 根目录（`/usr/share/nginx/html`、`/var/www`、`/var/www/html`、`/www/wwwroot`、`/home/www`、`/opt/tomcat/webapps`、`/var/lib/tomcat/webapps`、`/srv/www` 这些常见位置），也可以 `--webdir` 手动指定。

八项检测：

- 已知文件名：c99、r57、b374k、wso、cmd、shell、alfa-shell、indoxploit 等 100+ 变种
- PHP 高危函数正则：`eval(base64_decode|gzinflate|str_rot13|$_POST)`、`assert($_`、`system/exec/passthru/shell_exec/popen/proc_open`、`preg_replace.*/e`、`create_function`
- JSP 特征：`Runtime.getRuntime().exec`、`ProcessBuilder`、`ClassLoader.defineClass`、`ScriptEngine`
- ASP/ASPX 特征：`Execute(Request`、`WScript.Shell`、`Server.CreateObject`、`powershell -enc`
- 近 7 天修改的 web 脚本
- 隐藏 web 脚本（点开头的 `.shell.php` 之类）
- **高熵值检测**：香农熵 > 7.0 的疑似加密/混淆 webshell，需要 python3
- `.htaccess` 后门：`AddType application/x-httpd-php`、`auto_prepend_file`、`SetHandler`
- 工具特征码：冰蝎、哥斯拉、蚁剑、reGeorg

**15 Web 日志攻击特征分析**：自动扫 `/var/log/nginx/access.log`、`/var/log/apache2/access.log`、`/var/log/httpd/access_log`、Tomcat 的 `localhost_access_log.*.txt`，也可以 `--logdir` 指定。

检测项：SQL 注入、XSS、命令注入、目录扫描、敏感文件访问、扫描器 UA（sqlmap/nikto/nmap/masscan/acunetix/nessus/burpsuite/dirbuster/gobuster/wpscan/zgrab）、HTTP 状态码分布、暴力破解特征（同 IP 401/403 超过 20 次）、非标准 HTTP 方法。

**空日志文件保护**：这里之前踩过坑——`wc -l` 拿到空值直接扔进算术表达式会崩，报 `syntax error in expression (error token is '0')`。所以封了个 `safe_wc_l()`，文件不存在/不可读/大小为 0 时直接返回 0 并跳过分析。新装的 nginx、logrotate 刚切完的场景就不会挂了。

</details>

<details>
<summary>网络层 16-18</summary>

**16 异常外联与 C2 检测**：
- DNS 隧道特征（子域名超过 40 字符的查询）
- 常见 C2 端口外连：50050、50051、8443、443、8080、1234、4444、5555、6666、7777、9999、31337、12345、8000、8888、9001、9002
- 代理隧道工具进程：frpc/frps、nps/npc、chisel、reGeorg、neoregorg、ew、lcx、termite、proxychains、ss-local/ss-server、v2ray、xray、trojan、naiveproxy
- 隧道工具文件（`/tmp`、`/var/tmp`、`/dev/shm`、`/root`、`/home`、`/opt`、`/usr/local/bin` 下的可疑文件）
- 非工作时段（00-06）网络活动快照

**17 威胁情报 IP 查询**：自动提取外部连接 IP（过滤内网、回环、保留地址），有 `--api-key` 就批量调微步在线的 API 查信誉，按判定分级（恶意/可疑/正常/未知），带 `sleep 0.3` 限速保护。**没 Key 也不影响使用**，会降级为纯 IP 列表输出，附在线查询链接（微步、奇安信 TI），你复制到浏览器手工查也行。

**18 漏洞快速排查**：
- 14 种高危端口服务探测：Redis 6379、MongoDB 27017、ES 9200、ZooKeeper 2181、Memcached 11211、PostgreSQL 5432、MySQL 3306、MSSQL 1433、Oracle 1521、CouchDB 5984、MinIO 9000、Docker API 2375/2376、Kubelet 10250。区分本地监听和全网卡监听（0.0.0.0 或 `[::]`），后者告警级别更高
- 高危组件搜索：Log4j jar（Log4Shell）、Fastjson jar
- SSL/TLS 证书过期检查：`/etc/ssl/certs`、`/etc/pki/tls/certs`、`/etc/nginx/ssl`、`/etc/letsencrypt/live`。已过期是 CRIT，30 天内过期是 WARN
- Web 敏感路径泄露：`.git`、`.svn`、`.env`、`.DS_Store`、`backup.zip`、`www.zip`、`web.tar.gz`、`phpinfo.php`、`info.php`、`test.php`

</details>

<details>
<summary>容器层 19-20</summary>

**19 Docker**：
- 运行中容器列表
- 特权容器（`HostConfig.Privileged=true`），存在逃逸风险
- 敏感挂载：`/etc:/`、`/root:/`、`/var/run/docker.sock`、`/:/host`、`/proc:/`——这几个都是可以逃逸到宿主机的
- daemon 配置：`/etc/docker/daemon.json` 里如果有 `"hosts": ["tcp://0.0.0.0:..."]` 是严重风险（公网可直接接管宿主机）
- 2375 端口是否对外开放

**20 Kubernetes**：
- 集群可达性
- 特权 Pod（跨命名空间扫 `securityContext.privileged`）
- 默认 ServiceAccount 有没有绑到 cluster-admin
- kubeconfig 权限：`/root/.kube/config`、`/etc/kubernetes/admin.conf`、`~/.kube/config` 应该是 600 或 400，宽了就告警

</details>

<details>
<summary>扩展层 21-28</summary>

**21 反弹 shell 特征进程**：ps 命令行匹配下面这些特征——`bash -i >&`、`/dev/tcp/IP/PORT`、`nc -e /bin/sh`、`ncat -c`、`socat ... EXEC`、`openssl s_client | sh`、`python -c 'import socket...'`、`perl -e 'use Socket...'`、`ruby -rsocket`、`php -r 'fsockopen...'`、`mkfifo /tmp/xxx`、`telnet ... | /bin/sh`。命中就是 CRIT。

**22 PAM 完整性**：
- `/etc/pam.d` 下近 30 天变更的文件
- `pam_unix.so` 的 sha256（记录下来供后续对比）、mtime、`rpm -Vf` 或 `debsums` 校验、静态编译检测
- PAM 配置里有没有引用可疑模块：`/tmp/*.so`、`/dev/shm/*.so`、`pam_exec.so`（这个模块合法用途少，容易被滥用执行任意命令）

**23 SSH 密钥与 authorized_keys 审计**：
- `authorized_keys` 近 30 天变更的文件 + 完整内容 dump（方便你核对每一条 key 是不是都认识）
- 私钥文件权限检查：`id_rsa`、`id_ed25519`、`id_ecdsa`、`id_dsa`、`*.pem`、`*.key`，正常应该 600 或 400，宽了就 CRIT
- SSH host key 指纹（`ssh-keygen -lf`），供你后续核对
- `known_hosts` 的 mtime 和条目数

**24 敏感凭据搜索**：
- 在 `/root`、`/home`、`/etc`、`/opt`、`/var/www`、`/srv` 下找 `*.conf`、`*.cfg`、`*.ini`、`*.yaml`、`*.yml`、`*.json`、`*.properties`、`*.env`、`.env*`、`config.php`、`wp-config.php`、`application.yml`、`application.properties`、`database.yml`、`settings.py` 这些配置文件
- 用正则匹配 `password|passwd|pwd|secret|api[_-]?key|access[_-]?key|token|credential` 后跟 `:` 或 `=` 再跟一段非空值
- 排除掉 hash、encrypted、`***`、`xxx`、`placeholder`、`example`、`changeme`、`your_`、`<...>`、`dummy` 这种明显的占位符
- **输出的时候 value 会自动脱敏成 `***MASKED***`**，只保留 key 名，防止报告泄露凭据
- 云凭据文件权限审计：`.aws/credentials`、`.aws/config`、`.aliyun/config.json`、`.docker/config.json`、`.kube/config`、`.ossutilconfig`、`.cos.conf`
- 全盘 SSH 私钥文件扫描（`find / -xdev -name 'id_rsa' -o ...`）

**25 Timestomping 检测**：关键路径（`/usr/bin`、`/usr/sbin`、`/bin`、`/sbin`、`/usr/local/bin`、`/opt`）下 mtime 显著早于 ctime（差 1 小时以上）的可执行文件。原理是 `touch` 命令只能改 mtime 和 atime，改不了 ctime（inode 变更时间），如果 mtime 比 ctime 早很多，说明有人故意伪造时间戳想让文件看起来"很老"。GNU find 走 `-printf`，BusyBox 兜底走 `stat` 循环。

**26 防火墙规则审计**：
- `iptables` INPUT 链默认策略：ACCEPT 就告警（应该是 DROP + 白名单）
- 公网开放的高危端口 ACCEPT 规则：22、23、3389、6379、27017、9200、11211、2375、10250。**用词边界匹配避免 22 误命中 2200**
- `nftables` 的 ruleset
- `firewalld` 状态：默认区域、允许的服务、允许的端口
- 混杂模式网卡（`ip link show` 里带 PROMISC 标记的），可能是被装了嗅探器

**27 DNS/hosts 劫持检测**：
- `/etc/resolv.conf` 的 mtime 和 nameserver 列表，比对白名单：8.8.8.8、8.8.4.4、1.1.1.1、9.9.9.9、114.114.114.114、223.5.5.5、119.29.29.29、180.76.76.76 是常见公共 DNS，10./192.168./172.16-31. 是内网 DNS，其他都会告警让你核对
- `/etc/hosts` 里如果有常见域名（google/facebook/twitter/github/apple/amazon/microsoft/windowsupdate/aliyun/tencent/baidu/qq/taobao/jd）指向非 127.0.0.1 或 ::1 的地址，就是可疑劫持
- `/etc/nsswitch.conf` 近 7 天变更

**28 Shell History 异常**：
- 当前 shell 的 `HISTFILE` 环境变量：指向 `/dev/null` 就是 CRIT（历史被丢弃），指向 `/tmp` 或 `/dev/shm` 就是 WARN
- `.bash_history` / `.zsh_history` 文件：如果是软链到 `/dev/null`（永久丢弃）、大小为 0（被清空）、包含危险命令特征（`curl|sh`、`nc -e`、`bash -i >&`、`rm -rf /`、`mkfs`、`dd of=/dev/`、`chmod 777 /`、`chattr +i`、`history -c`、`shred .bash_history`）都会告警
- `auditd` 状态和规则清单——如果关键路径没配审计规则也会提示你补

</details>

---

## 参数

```
--webdir DIR       指定 Web 根目录（默认自动探测）
--logdir DIR       指定 Web 日志目录（默认自动探测）
--api-key KEY      微步在线 API Key（模块 17 用）
--quick            快速模式，跳过全盘 find、熵值计算、凭据搜索、timestomping
--skip-web         跳过 Web 层（14-15）
--skip-log         只跳过 Web 日志分析（15）
--skip-vuln        跳过漏洞扫描（18）
--skip-ti          跳过威胁情报（17）
--skip-container   跳过容器层（19-20）
--skip-extra       跳过扩展模块（21-28）
-h, --help         帮助
```

**几个常用组合**：

```bash
# 应急首查，30 秒出结果，只看主机层核心
sudo ./hw_toolkit.sh --skip-web --skip-vuln --skip-ti --skip-container --skip-extra

# Web 服务器被打，重点看 webshell 和日志
sudo ./hw_toolkit.sh --webdir /www/wwwroot --logdir /var/log/nginx

# 内审取证，全量 + 威胁情报
sudo ./hw_toolkit.sh --api-key YOUR_KEY

# 批量部署
for host in $(cat server_list.txt); do
  scp hw_toolkit.sh root@$host:/tmp/
  ssh root@$host "bash /tmp/hw_toolkit.sh --quick" > reports/$host.txt 2>&1
done
```

---

## 输出

跑完在 `/tmp/hw_toolkit_YYYYMMDD_HHMMSS.XXXXXXXX/` 下有三个文件（`XXXXXXXX` 是 `mktemp` 生成的随机后缀，路径不可预测，避免 `/tmp` 下被符号链接劫持）：

- **full_report.txt** — 完整报告，所有模块的详细输出，纯文本无色码
- **suspect_files.txt** — 疑似恶意文件/进程/IP 清单，去重后 TSV 格式（`路径\t原因`）
- **summary.txt** — 简报，告警数、警告数、疑似文件数、最终结论

告警分四级：

- `[× 异常]` CRIT — 高危，立即处置
- `[! 警告]` WARN — 需人工复核
- `[√ 正常]` OK — 通过
- 无标记 INFO — 上下文数据

**summary.txt 长这样**：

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

--------------------------------------------------------------------------------
扫描结果统计
--------------------------------------------------------------------------------
  高危告警 (CRIT):  2
  警告项   (WARN):  5
  正常项   (OK):    47
  信息项   (INFO):  132
  疑似文件条目:     3

--------------------------------------------------------------------------------
最终结论
--------------------------------------------------------------------------------
状态: 存在高危告警 - 需立即处置

详细结果见: /tmp/hw_toolkit_20260904_103000.a1b2c3d4/full_report.txt
疑似文件清单: /tmp/hw_toolkit_20260904_103000.a1b2c3d4/suspect_files.txt
================================================================================
```

---

## 兼容性

跑过的发行版：

- **Debian 系** — Debian 10/11/12、Ubuntu 18.04/20.04/22.04/24.04、Kali Rolling、Deepin、UOS
- **RHEL 系** — RHEL 7/8/9、CentOS 7/8/Stream、Rocky 8/9、Alma 8/9、Fedora 36+、Anolis、openEuler、Kylin
- **其他** — Arch/Manjaro（走 journald）、Alpine 3.15+（BusyBox find 兼容）、openSUSE Leap 15+

依赖：bash 4.0+ 和一堆标准 Linux 工具（`ps`、`find`、`grep`、`awk`、`sed`、`stat`、`file`）。可选增强：`python3`（熵值计算、K8s JSON 解析）、`curl`（威胁情报 API）、`docker`、`kubectl`、`ss`、`systemctl`、`journalctl`、`lsattr`、`auditctl`、`debsums`、`firewall-cmd`、`nft`、`openssl`。

缺什么都无所谓，脚本里都做了 `has_cmd` 检测，缺失就跳过或降级，不会报错退出。

---

## 只读承诺

会做的事：读文件、`grep` 日志、`find` 扫描、`sha256sum` 算 hash、`curl` GET 查情报、生成报告到 `/tmp/hw_toolkit_*/`。

不会做的事：改任何系统配置、kill 任何进程、封任何 IP、动防火墙规则、删任何文件、装/卸任何软件、改任何文件属性（`chmod`/`chown`/`touch`/`chattr` 一个都不碰）。

**唯一写入位置**就是 `/tmp/hw_toolkit_YYYYMMDD_HHMMSS.XXXXXXXX/` 下的三个报告文件。`umask 077`，报告只有 root 能读，防止普通用户看到里面的 IP、账户、凭据 key 名。

---

## 一些实战建议

**别盲目删可疑文件**。发现 CRIT 告警先做取证：

```bash
# 隔离到取证目录（保留原文件属性）
mkdir -p /root/ir_evidence
cp -a /path/to/suspect /root/ir_evidence/
sha256sum /root/ir_evidence/suspect > /root/ir_evidence/hashes.txt
stat /path/to/suspect > /root/ir_evidence/stat.txt
```

再走应急流程：隔离主机 → 保留证据 → 溯源 → 修复 → 复盘。

**生产库上跑要谨慎**。深度扫描模块（14 Webshell、24 凭据搜索、25 timestomping）会大量 find，DB 服务器上跑可能影响 IO。建议：

```bash
# 数据库/中间件机器只跑主机层核心
sudo ./hw_toolkit.sh --skip-web --skip-extra
```

**告警会有误报**。SUID 白名单可能不全，某些业务的定时任务会被匹配到"可疑命令"，某些云主机的 nameserver 不在公共 DNS 白名单里……遇到误报先自己核对，觉得规则该改的欢迎提 issue 或 PR。

**没告警不代表安全**。这脚本只能查已知特征，0day、内存马、无文件攻击、加密流量 C2 都查不出来。真出事还得靠 EDR/NDR + 人工研判。

---

## 更新记录


**v1.0** — 初始版本，28 个模块。

---

## Contributing

有 bug 或者想加模块，直接提 issue 或 PR。

**开发环境**：

```bash
git clone https://github.com/GoghOrz/hw_toolkit.git
cd hw_toolkit

# 语法检查
bash -n hw_toolkit.sh

# 静态分析（推荐）
shellcheck hw_toolkit.sh

# 本地测试
sudo ./hw_toolkit.sh --quick
```

**Commit message 格式**：`[模块] 描述`，比如 `[mod_04] 修复隐藏进程检测的时序竞争`。

**新模块要求**：
- 加 `has_cmd` 检测依赖，缺失时降级不报错
- 用 `log_ok` / `log_warn` / `log_crit` / `log_info` 输出，不要自己 echo
- 涉及外部命令用 `2>/dev/null` 兜底，防止权限问题刷屏
- 更新 README 的模块清单和 `--help`

---

## 免责

**只供授权的安全评估、应急响应、内审取证场景使用**。你自己确保在合法授权范围内跑。用出问题作者不负责。

---

## License

MIT
