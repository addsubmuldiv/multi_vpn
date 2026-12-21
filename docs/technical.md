# 诊断与开发指南

[返回 Multi VPN 使用说明](../README.md)

## 连接诊断

连接事件与每秒流量、发送队列、接收队列及网卡重试计数保存在配置目录的
`logs/multi-vpn.log`，使用 UTF-8 JSON Lines。每个文件上限 2 MiB，保留三个备份。
界面会显示日志位置；程序退出或重新连接不会清空磁盘日志。
日志不记录密码、令牌、证书、原始报文、网关地址或账号；分享日志前仍应检查内容。

检测到发往内网的数据后，如果 30 秒内没有收到内网数据，连接仍显示「已连接」，日志会记录这次接收间隔。之后收到内网数据时，日志会再记录一条。
网卡短暂繁忙时先排队重试，接收队列有界；长时间无法投递导致队列耗尽时会明确报错。

## 长时间运行

健康的空闲连接没有固定寿命，也不会为了“保活”定时断线重登。TCP keepalive
用于辅助操作系统发现失效连接，不代表已验证网关应用层心跳应答。

发送连续 30 秒无进展、同一发送报文排队超过 120 秒、同一网卡待投递报文积压
超过 60 秒或同一隧道帧超过 120 秒仍不完整时，会明确报错并清理本次连接，
而不是无限积压旧数据。短暂拥塞在限额内自动重试；超时后需用户重新连接。

诊断写入与网络转发分离。磁盘很慢或不可写时可能丢失日志，但不会因此阻塞
隧道；`log_dropped` 与界面“日志未保存”可用于识别该情况。退出时最多等待
日志线程两秒，不保证突然关机或磁盘故障时最后一批日志完整。

可按以下字段排查异常。`run_id`（每次连接）、`rx_queue_age` / `tx_queue_age`（秒）、
`last_receive_age`（内网数据）、`last_gateway_age`（隧道任意接收）、
`partial_frame_bytes`（尚未拼完整的帧）及 `log_dropped`。
`SendStallError`、`SendQueueAgeError`、`AdapterStallError`、`FrameStallError`
分别表示发送无进展、发送积压、网卡投递积压和帧不完整。

离线测试包含模拟 72 小时的报文处理及重复队列周转，不代表已完成真实 VPN
的 72 小时测试。部署前建议验证持续 SSH/VS Code、下载、双连接并行、短时断网
恢复以及睡眠唤醒；网关要求重新认证、短信或证书确认时仍需用户参与。

## 数据通道与 MTU

旧版协议默认优先尝试 UDP 数据通道，协商或探测失败时回退到 TLS。可在连接配置中关闭 UDP 优先。V1 协议使用 TLS 数据通道。

运行中的 UDP 通道失效时，程序尝试在当前认证会话中重建数据通道，探测失败后切回 TLS。连接配置中的隧道 MTU 默认为 1400，可为大包传输不稳定的线路调低。诊断日志分别记录入队数据、隧道 socket 收发、网卡交付和 UDP 恢复次数。TLS 的 socket 计数按应用层帧字节计算。

启用实验性路径 MTU 探测后，旧版 UDP 在连接时发送禁止分片的不同尺寸探测包。网关回显探测标识后才采用测得的发送方向上限，未确认时使用配置值。旧版 UDP 的 AES-CBC 优先使用系统加密 API 在会话内复用密钥，每个数据报仍使用独立的 IV。系统 API 不可用时使用随应用提供的加密库。

## 验证范围

Windows 已在真实网关上验证同一窗口双账号登录、共享网卡、通过系统路由访问不同账号的 SSH 服务，以及重复连接时复用选路结果。TCP 端口可达不保证主机登录成功。测试覆盖的网关不能代表所有厂商和固件。

macOS 的构建和打包检查覆盖 Apple Silicon 和 Intel。真实 Mac 上的管理员授权、网卡创建和双账号网络访问仍需验证。

## 源码运行

要求 Python 3.11+。Windows：

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -e .
.venv\Scripts\python scripts/install_wintun.py
.\start_windows.cmd
```

macOS：

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e .
chmod +x start_macos.command
./start_macos.command
```

开发启动脚本的配置位于忽略的 `local-user/`；可用 `--data-dir` 或 `MULTIVPN_DATA_DIR` 指定目录。Windows Wintun 从官方站点下载并校验固定 SHA256，许可证见 [Wintun 许可证](../vendor/WINTUN-LICENSE.txt)。

## 测试与构建

在目标系统上激活虚拟环境后运行以下命令。

```sh
python -m pip install -e '.[dev]'
python -m pytest -q
python scripts/make_icons.py
```

- Windows 先按上文准备 Wintun，执行 `python scripts/build_app.py --version <版本号>`，再用 Inno Setup 6 编译 `packaging/windows.iss`，通过 `/DAppVersion=<版本号>` 传入相同版本。
- macOS 执行 `bash packaging/build_macos.sh <版本号>`，为当前架构生成 PKG 和 DMG。
- 图标源文件为 [icon.svg](../assets/icon.svg)，可重复导出 PNG、ICO 和 ICNS。

[发布工作流](../.github/workflows/release.yml) 在 Windows x64、macOS Apple Silicon 和 macOS Intel 上分别构建。PR 或手动运行会保留安装包供下载。推送 `v*` 标签后，所有构建成功才会创建 GitHub Release 并上传安装包和 `SHA256SUMS.txt`。

Windows CI 验证虚拟网卡、安装、快捷方式、打包后的依赖加载和卸载。macOS CI 检查架构、应用签名和打包后的依赖加载。CI 不包含账号配置，不连接真实 VPN。
