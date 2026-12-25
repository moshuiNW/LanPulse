# LanPulse v2.0.0

现代、极速、零外部依赖的单文件局域网 IP 扫描器（Rust + egui，Windows 原生 API，支持 GUI + 无头 CLI 双模式）。

## v2.0.0 核心升级
- **五档全链路扫描预设（Scan Profile）**：
  - **⚡ 极速 (Turbo)**：邻居表预读 + 异步 `IcmpSendEcho2Ex` + 并行组播（零前置阻塞），不扫端口，`/24` 约 0.5–1.2s。
  - **⚖️ 基础 (Standard，默认)**：异步 ICMP + 有界 `SendARP` 补漏 + Top-20 局域网常用端口 + 全协议指纹 + SRTT/RTTVAR 自适应超时。
  - **🔬 全面 (Deep)**：Top-100 端口 + ICMP 重试 + 全 Banner / TLS 证书健康度 / SMB NTLM / UPnP XML / 可选 SNMP v2c 深度审计。
  - **🌐 大网段 (Large Subnet)**：自动禁用 ARP 与组播，高并发异步 ICMP + Top-5 快速定性 + 确定性目标打散，适配 `/22~/16` 跨路由扫描。
  - **🤫 低干扰 (Quiet)**：令牌桶限速 ≤20 pps + 被动组播优先，避免触发企业 IDS 或冲击脆弱 IoT / 工控设备。
  - **🛠️ 自定义 (Custom)**：完整接管设置面板中的并发、限速、超时与自定义端口列表。
- **零驱动高性能异步引擎**：
  - 彻底消除前置组播屏障：SSDP / mDNS / WSD 与阶段 1 存活发现完全并发流式回填；多网卡环境通过 `IP_MULTICAST_IF` 显式绑定。
  - Windows `IcmpSendEcho2Ex` 异步可中断 Ping + 扫描后置 `GetIpNetTable2` MAC/IPv6 收割，支持 ARP 冲突与 Proxy-ARP / Wi-Fi AP 隔离诊断。
  - `WSAPoll` 单批上限提升至 128 端口、复用 `WSAPOLLFD` 缓冲、`SO_LINGER {1,0}` RST 秒回收临时端口避免 `TIME_WAIT` 耗尽，并将阶段 1 存活 `TcpStream` 直接移交阶段 2 并发抓取 Banner。
  - 固定 8 线程有界 rDNS 池彻底根除 `getnameinfo` 游离线程泄漏；UI 表格改为零克隆按引用渲染 + 120ms 视图排序节流 + 单次遍历 KPI 统计。
- **升级指纹、只读安全卫生体检与 OUI v2**：
  - 内置最新 Wireshark `manuf` 编译的 `LPO2` 离线 OUI 库（`MA-L 40,538 + MA-M 6,750 + MA-S 11,932`）。
  - 30+ 局域网 Web 管理界面指纹（OpenWrt / Proxmox / Synology / QNAP / UniFi / MikroTik / Hikvision / Home Assistant / Grafana / Portainer 等）+ 设备角色自动分类 + 禁 Ping (`Stealth`) 标识。
  - 纯只读安全卫生提示（绝无弱口令爆破或攻击载荷，零 Defender 误报）：明文 Telnet/FTP/SMB1、未加密管理口、高危数据库/Docker/ADB 暴露、TLS 自签名/过期/即将过期证书、ARP 冲突提示。
- **跨会话自动基线与 HTML5 审计报告**：
  - 按 `(网关 MAC, 网段)` 自动隔离并持久化历史基线，杜绝不同办公/家庭同网段 `192.168.1.0/24` 串扰。
  - 一键导出单文件响应式 **HTML5 审计与 Diff 报告**、UTF-8 BOM CSV（Excel 中文无乱码）与 JSON。

## CLI 命令行用法
```powershell
# 使用预设快速扫描当前网段
.\LanPulse.exe --profile turbo
.\LanPulse.exe --cidr 192.168.1.0/24 --profile standard

# 全面审计并同时导出 HTML 报告、JSON 与 CSV
.\LanPulse.exe -t 192.168.1.0/24 --profile deep --html audit.html --json scan.json --csv scan.csv

# 与历史基线快照对比（发现变更时返回退出码 3，适合计划任务/自动化巡检）
.\LanPulse.exe -t 192.168.1.0/24 --profile standard --diff baseline.json --html diff.html

# 大网段与低干扰扫描
.\LanPulse.exe -t 10.10.0.0/20 --profile large --max-pps 800
.\LanPulse.exe -t 192.168.1.0/24 --profile quiet

# 查看全部参数
.\LanPulse.exe --help
```

## 编译与测试
```bash
# 运行全部单元测试
cargo test

# Windows 本地编译
cargo build --release

# Linux 交叉编译 Windows 64 位单文件
rustup target add x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu
```

## 更新离线 OUI 厂商库（LPO2：MA-L / MA-M / MA-S）
```bash
python3 scripts/build_oui.py wireshark_manuf -o src/oui_data.bin
```
