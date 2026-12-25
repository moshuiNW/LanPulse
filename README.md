# LanPulse v1.2.0

现代、极速、零外部依赖的单文件局域网 IP 扫描器（Rust + egui，Windows 原生 API，支持 GUI + 无头 CLI 双模式）。

## v1.2.0 核心特性
- **真·单文件零依赖**：静态链接，仅依赖 Windows 系统原生 DLL，内嵌多分辨率 `.ico`（16–128px）、`VS_VERSION_INFO` 版本资源与 Per-Monitor V2 高分屏清单；免安装、免 .NET、免 Npcap、免管理员权限。
- **WSAPoll 非阻塞扫描引擎**：消除多层嵌套线程放大，单 worker 复用 `WSAPoll` 批量并发探测 32 端口并毫秒级响应 `Esc` 中断；结合 `GetIpNetTable2` 读取系统 ARP / IPv6 邻居缓存；内置 RFC 5737 保留地址透明代理/安全软件拦截检测，自动排除误报端口。
- **多协议深度识别**：
  - 扫描前并发组播发现：**SSDP / UPnP**（含设备 XML 型号/名称）、**组播 mDNS / DNS-SD**、**WS-Discovery**（ONVIF 摄像头 / Windows WSD）。
  - 单机并发协议探针：**HTTPS TLS 证书 CN/O 提取**（无需 OpenSSL）、**SMB2 NTLM 主机名/域名探测**、**HTTP Server/`<title>`（含 Windows CP936 GBK 自动解码与 UTF-8 安全解析）**、**SSH/FTP/SMTP/RTSP Banner**、**可选只读 SNMP v2c**（仅使用用户显式输入的 community，绝不猜弱口令）。
  - 离线 OUI 厂商库兼容 MA-L (24-bit) / MA-M (28-bit) / MA-S (36-bit) 最长前缀匹配，并支持 VMware / Hyper-V / VirtualBox / QEMU / Docker / Proxmox 虚拟化识别。
- **高级运维与安全 Diff**：
  - **右侧设备详情抽屉**：集中展示协议指纹、IPv6、OS 评分依据、延迟历史折线图、端口变更与一键 **Top 100 深度端口扫描**。
  - **跨会话基线快照与异常告警**：支持保存/加载 JSON 基线快照，自动标记 `★ 新增`、`○ 离线`、`⚠ MAC 变更`（DHCP 抢占/ARP 异常）及 `+新开/-关闭` 端口 Diff。
  - **定时轮询监控（Watch Mode）**：可配置间隔自动复扫，发现新增设备或 MAC 变更时提示音告警。
  - **无头 CLI 模式**：同一个 `LanPulse.exe` 支持命令行直接扫描并导出 JSON/CSV。

## CLI 命令行用法
```powershell
# 自动扫描当前活跃网卡网段并输出结果表
.\LanPulse.exe --cidr 192.168.1.0/24 --ports common

# 扫描运维常用端口并同时导出 JSON 和 CSV
.\LanPulse.exe -t 192.168.1.0/24 -p devops -c 128 --json scan.json --csv scan.csv

# 查看全部参数
.\LanPulse.exe --help
```

## 编译与测试
```bash
# 运行单元测试
cargo test

# Windows 本地编译
cargo build --release

# Linux 交叉编译 Windows 64 位单文件
rustup target add x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu
```

## 更新离线 OUI 厂商库（支持 MA-L / MA-M / MA-S）
```bash
python3 scripts/build_oui.py oui.csv mam.csv mas.csv -o src/oui_data.bin
```
