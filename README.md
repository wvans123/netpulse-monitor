# NetPulse · 极简本机出口流量统计与异常特征审计台

面向 **Windows 工作电脑** 的单文件、零运行时依赖、极简风本机网络出口监控工具（内嵌本地 Web 仪表盘，同时兼容 macOS 预览与开发）。

设计灵感汲取自 GitHub 高星开源项目 **[Sniffnet](https://github.com/GyulyVGC/sniffnet)**（清晰克制的流量可视化与重点目标关注）、**[TrafficMonitor](https://github.com/zhongyang219/TrafficMonitor)**（极轻量的顶部硬件状态栏）以及 **[RITA](https://github.com/activecm/rita)**（基于统计学的周期心跳与异常外发审计规则）。

---

## 核心功能

### 1. 出口通道统计（流量都往哪个口出去了）
- **本机出口网卡 / 隧道统计**：按实际出口接口（有线内网 `Ethernet` / `WLAN` / `VPN-TUN`）拆分外发字节与占比
- **目标端口与协议分布**：清晰展示 `:443` / `:80` / `:53` / `:8443` 及**非标准高端口**外发占比，以及 `TLS / HTTP / QUIC / DNS` 协议构成
- **简约三列流量流向图 (Sankey)**：`本地进程 ──▶ 目标域名 / IP ──▶ 归属地 / 云商组织`，点击任意节点即刻定位对应数据包

### 2. 重点目标追踪（Ferry Server / 指定内网或外部服务器）
- 内置置顶的 **Ferry Server** 追踪卡片，在页面点击 **「编辑地址」** 即可填入真实 IP、CIDR 网段（如 `10.88.0.0/16`）、域名关键字或端口，规则自动保存在同目录 `netpulse-targets.json`
- 单独统计发往该目标的 **外发总字节 / 接收总字节 / 外发占比 / 实时速率 / 平均包大小**，以及 **协议构成、目标端口、参与进程**，支持一键查看全部发往该目标的抓包

### 3. 异常流量特征自检（NDR / DLP 审计视角）
参考 RITA / Zeek 常见监测规则，客观评估当前本机出口流量是否包含容易引起公司边界监测关注的特征：
- **周期性规律心跳 (Beaconing)**：计算重复外连间隔的离散系数（CV < 0.22）
- **单向上传比例过高**：检测高占比持续外发流（Out / Total ≥ 85%）
- **非标准出口端口**：识别 80/443/53 等常规端口之外的外发通信
- **裸公网 IP 直连**：无 DNS 解析记录及 TLS SNI 直接连接公网 IP
- **明文 HTTP 外发**：标注请求头与载荷未加密的明文外发流
- **高熵 / 超长 DNS 子域名**：基于香农熵识别可疑编码查询

### 4. 底层出口抓包 & 极简顶部硬件条
- **免装驱动、免装 HTTPS 证书**：Windows 管理员模式下通过系统原生 Winsock `SIO_RCVALL` 监听全部活跃网卡，并通过 `iphlpapi.dll` 关联源进程 PID 与 `.exe` 路径；内置 IPv4/IPv6、TCP/UDP、DNS、TLS SNI、HTTP 解码及 UTF-8 / Hex+ASCII 载荷检查，支持一键导出标准 **`.pcap`**（Wireshark 直接打开）或 `.json`
- **不挑显卡的极简硬件条**：顶部一行常驻显示 CPU / GPU（通过 Windows 原生 PDH 计数器同时支持 **Intel 核显 / AMD / NVIDIA**）/ 内存 / 温度与头号占用进程，平时不占空间，风扇响时一键展开查看 Top 进程；右上角支持深色/浅色极简主题切换

---

## Windows 快速使用（零环境依赖）

拷贝 `dist/` 目录到 Windows 电脑：

- **完整抓包模式（推荐）**：双击 `dist\start-windows-admin.bat`（弹出 UAC 提权确认后自动打开 `http://127.0.0.1:8765`）
- **普通权限轻量模式**：双击 `dist\start-windows-normal.bat`（无需管理员权限，监控硬件状态与进程连接）
- **离线演示模式**：双击 `dist\start-windows-demo.bat`（含模拟 Ferry Server、多网卡与审计信号，方便快速预览）

### 常用启动参数

```powershell
.\NetPulse-Windows-amd64.exe                  # 默认启动并自动打开浏览器
.\NetPulse-Windows-amd64.exe --port 9090      # 自定义端口
.\NetPulse-Windows-amd64.exe --capture tshark # 若系统防火墙拦截 SIO_RCVALL，可切换 Wireshark/Npcap
.\NetPulse-Windows-amd64.exe --demo           # 演示预览模式
```

---

## 从源码编译

```bash
# macOS / Linux 交叉编译 Windows amd64 / arm64 与本机二进制
./build.sh

# Windows PowerShell 本地编译
.\build.ps1
```
