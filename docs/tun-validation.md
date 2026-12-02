# 第三方 TUN 处理验证记录

验证日期为 2026-11-30。宿主为 Windows 10 x64。主机有在线的 Mihomo（Meta Tunnel）网卡和优先 IPv4 默认路由。测试使用各自的便携目录与 Profile。

## 实现

- 启动前核对在线网卡、代理 TUN 特征或 Fake-IP 地址、IPv4 路由。交互启动默认取消，确认后沿现有路由启动。无头 `--auto` 记录告警并启动。
- 等待用户处理 TUN 冲突时暂停自动测速，正在进行的测速会取消。应用启动完成、切换应用页的分组时，自动测速该组全部节点。配置处于停止状态也可以测速。
- 检测到第三方 TUN 时，常驻和临时测速 Mihomo 使用在线的非 TUN IPv4 默认路由接口出站，避免外层代理连接再次进入 TUN。出站接口变化或 TUN 关闭时重新应用配置。
- 代理运行时通过 Windows 的接口和路由变更通知触发 500 ms 防抖复检。PRC 每个会话首次遇到 Fake-IP 时也触发复检。拒绝重开时保持停止，接受时按运行时快照恢复原配置和节点。
- 确认按 Windows 网卡标识去重。另一个网卡接管路由时重新询问，即使显示名相同。
- 确认继续后显示可忽略、可停止代理的顶部警示条。TUN 关闭后更新界面，回收旧 PRC 连接以及 DoH 和 SSH 会话状态。托管 Mihomo 会检查健康状态、重选订阅节点并清理连接，必要时复用原端口和认证信息重启。
- `NOPROXY` 跳过检测及监听。热切换进入 `NOPROXY` 时解除监听，从 `NOPROXY` 切回代理前重新检查。退出时保存运行状态、已选配置和同一订阅的已选节点。

## 覆盖范围

| 环境 | 验证 |
| --- | --- |
| 真实的 Mihomo TUN | 启动弹窗、取消时 PRC 未启动、同意后启动及显示警示条、退出状态恢复、`NOPROXY`、`--auto` 无模态阻塞。VMESS 用例检查确认前及取消后都没有托管核心或测速核心进程，确认后核心和 PRC 正常启动。 |
| 受控路由快照 | 模拟运行中开启并从托盘唤起、保持停止或恢复、同名网卡替换后重新询问、重复事件防抖、关闭 TUN 后恢复、警示条停止和忽略，以及直连与代理热切换。受控测试使用单独构建的程序，发布构建使用 Windows IP Helper 数据。 |
| Win32 和 x64 单元测试 | 普通虚拟网卡、离线 Wintun、默认路由优先级、同一网卡两条 /1 路由、Fake-IP 条件、恢复时保留节点和会话凭据。 |
| Chrome 和 Edge 回归 | 在 x64 Release 上通过窗口启动、两页时区状态同步、手动时区与关闭模式、无效时区回退、冬夏令时和 UTC 检查。 |
| 工程检查 | 两个架构的 Release 编译、两套单元测试、语言资源、Hook 静态 TLS 和 ICMP 导入检查，以及主程序 Vista 通知 API 动态导入检查。另一个正在运行的 ProxyLane 占用原 x64 可执行文件，验证产物放在 `build/qa/tun-release/bin`。 |

本次保留了宿主正在使用的网络。真实 Mihomo 的运行中开关与托盘恢复组合、Windows XP 和 ARM64 实机仍待验证。

## 复跑

```powershell
python tests/TunConflictUiE2ETests.py --bin build/qa/tun-release/bin
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests/build-tun-ui-fixture.ps1 -HookBin build/qa/tun-release/bin
python tests/TunConflictUiE2ETests.py --bin build/qa/tun-fixture/bin --fixture
```

GUI 测试需要 64 位 Python 和 `psutil`。真实 TUN 用例还需要发布目录中的 `core/mihomo.exe` 和哈希文件。`-HookBin` 指向包含同次发布构建的 `ProxyLaneHook32.dll` 的目录。
