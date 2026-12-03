# HydraMux

Windows 桌面端多线网络聚合与虚拟接口编排助手（Rust + Win32 WebView2 + React + Tailwind CSS）。

## 核心功能

- **多网卡连接级聚合引擎**：监听本地 `127.0.0.1:10800`（SOCKS5 TCP `CONNECT` + `UDP ASSOCIATE`）与 `127.0.0.1:10801`（HTTP/HTTPS `CONNECT`），通过 Win32 `IP_UNICAST_IF`（网络字节序）与源 IP 双绑定调度有线网卡、Wi-Fi、手机 USB 共享（RNDIS/NCM）及虚拟网卡流量。
- **单网口虚拟网卡裂变（双后端）**：
  - **Npcap + `smoltcp` 无 Hyper-V 方案（推荐）**：在有线物理口上开启混杂模式与动态 BPF 过滤，通过用户态协议栈构造随机单播 MAC 虚拟实例并完成 DHCP 取址与 HTTP/SRun 认证，支持 Win10/11 家庭版且无需重启。
  - **Hyper-V `-ManagementOS` 方案（可选）**：通过独立提权 Helper 创建外部虚拟交换机与虚拟网卡并隔离跃点（`InterfaceMetric=500`）。
- **校园网门户独立认证**：内置深澜 SRun 协议适配器（`xencode`、打乱字母表 Base64、`HMAC-MD5`、`SHA-1`），支持 Windows DPAPI 凭据加密与多账号槽位防互踢。
- **Clash / Mihomo 零冲突联动**：一键生成 Clash Verge Rev / Mihomo Party 全局 JS 扩展脚本与 YAML 片段，注入 `HydraMux-Fallback` 回落组与 `dialer-proxy`；独立接管模式支持 WinINet 注册表原子备份与还原。

## 项目结构

```text
HydraMux/
├── crates/
│   ├── hydramux-core/     # 聚合调度、IP_UNICAST_IF、Npcap+smoltcp、SRun 认证、Hyper-V、Clash 联动
│   ├── hydramux-cli/      # 命令行聚合与 --npcap-test / --bench 验证工具
│   ├── hydramux-helper/   # 独立提权 Named Pipe Helper
│   └── hydramux-app/      # 原生 Win32 + WebView2 桌面端主程序
└── frontend/              # React + TypeScript + Tailwind CSS 遥测界面
```

## 构建与测试

```powershell
# 1. 构建前端资源
cd frontend
npm install
npm run build

# 2. 运行 Rust 单元测试
cd ..
cargo test --workspace

# 3. 编译 Release 可执行文件
cargo build --workspace --release
```

## 许可证

MIT
