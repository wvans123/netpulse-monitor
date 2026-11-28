# NetPulse · 极简本机出口流量统计与异常特征审计台

面向 **Windows 工作电脑** 的单文件、零运行时依赖、极简风本机网络出口监控工具（内嵌本地 Web 仪表盘，同时兼容 macOS 预览与开发）。

设计灵感汲取自 GitHub 高星开源项目 **[Sniffnet](https://github.com/GyulyVGC/sniffnet)**（清晰克制的流量可视化与重点目标关注）、**[TrafficMonitor](https://github.com/zhongyang219/TrafficMonitor)**（极轻量的顶部硬件状态栏）以及 **[RITA](https://github.com/activecm/rita)**（基于统计学的周期心跳与异常外发审计规则）。

---

## 核心功能

### 1. 代理链路与出口去向（适合全流量走代理 → Ferry 的办公环境）
- **自动识别本机代理**：自动读取 Windows 系统代理设置、PAC、环境变量及本机监听的代理进程（如 Clash / Mihomo / v2ray / 公司客户端）
- **三步清晰链路**：**① 本机软件（含走 `127.0.0.1` 代理的应用）→ ② 本地代理 / 出口网卡 → ③ 外部目标 / Ferry 上游**
- **防火墙拦截自动回退**：管理员模式下若公司防火墙拦截了 `SIO_RCVALL` 原始抓包，4 秒内自动切换为 **Windows 内核 `TCP EStats` 精确字节统计**，同样获取每条连接的真实外发/接收字节（绝不显示假 `64 B`）

### 2. 一键标记 Ferry Server 重点追踪
- 在首页「③ 外部目标」或统计表中找到代理连向的 Ferry 服务器 IP，直接点击 **「设为 Ferry」** 即可立即归入 Ferry 统计（自动保存到 `netpulse-targets.json`），无需手填规则
- 单独统计发往 Ferry 的外发/接收总量、实时速率、外发占比、协议构成、出口端口与涉及进程

### 3. 安全退出按钮 & 异常流量特征自检
- 网页右上角提供 **「退出」** 按钮，点击确认后安全停止后台监控与抓包并自动关闭程序窗口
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
