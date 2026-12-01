# 进程级代理时区验证记录

验证日期为 2026-11-30。宿主为 Windows 10 企业版 LTSC x64，内部版本 19044。宿主对照时区为 `America/Chicago`。构建和原生 Hook 用例覆盖 Win32 和 x64。

## Chrome 启动

最初故障的 Windows 事件记录指向 `ProxyLaneHook64.dll` 的动态时区入口。Hook 在浏览器初始化期间读取宿主对象状态时发生访问冲突。动态时区入口现从注入时取得的进程快照读取数据。历史夏令时回归另复现了 Windows 时区入口之间的重入，现根据 UTC 时间和目标规则计算当前夏令时状态，避免再次进入已挂接的时区入口。

Chrome 158.0.8127.37 和 Edge 158.0.4370.45 均用独立用户数据目录测试。手动东京模式报告 `Asia/Tokyo`，冬夏偏移均为 `-540` 分钟。自动模式通过本地 SOCKS5 代理经 HTTPS 备用源报告 `America/Los_Angeles`。两种模式均创建可见浏览器窗口。关闭、无效手动键和无缓存探测失败时，新启动浏览器使用宿主时区。无效键仍保存在配置中。强制刷新失败时，状态栏保留同路由可信缓存并显示失败状态。各次浏览器 UTC 读数都与宿主时钟一致。

## 时区与代理

| 检查 | 实测结果 |
| --- | --- |
| Win32 / x64 原生 Hook | 禁用、手动东京、太平洋时区和恢复宿主均通过。覆盖 2006 / 2007 年规则变化、跨本地年边界、秋季重复小时、注册表相对打开、32 / 64 位视图和缓冲区语义。 |
| 时区 IPC 和分享码 | 测试拥有的命名管道覆盖正常、旧宿主断开、空响应、短响应、过长响应、部分响应和超时。实际 Hook 验证了无效偏移和错误版本时继续初始化。分享码测试覆盖 v3 功能声明与旧格式拒绝。 |
| 两页联动 | 从应用页切为关闭后，配置页取消勾选。配置页重新勾选并保存后，应用页进入自动模式。应用页的时区变更保留了未保存的子进程过滤草稿，INI 中对应字段保持原值。 |
| PowerShell 5.1.19041.7725 | 宿主 `Central Standard Time` / UTC−06:00。手动模式下，`Get-Date` 和 `[TimeZoneInfo]::Local` 报告东京 / UTC+09:00。 |
| Python 3.12.9 | `datetime.now().astimezone()` 从 UTC−06:00 变为 UTC+09:00。 |
| Node.js 24.21.0 | `Intl` 从 `America/Chicago` 变为 `Asia/Tokyo`，本地时间偏移为 UTC+09:00。 |
| 原生程序自动模式 | 选择真实新加坡出口后，新启动的 PowerShell、Python、Node.js 均报告 UTC+08:00。PowerShell 报告 `Singapore Standard Time`，Node.js 报告 `Asia/Singapore`。独立启动的对照进程仍使用宿主时区。 |
| SOCKS5、HTTP CONNECT 和两跳链 | 桩代理记录到了预期域名和端口，拒绝转发时返回探测失败。SOCKS5、HTTP CONNECT 及 SOCKS5 → HTTP CONNECT 两跳链均完成了真实 HTTPS 查询。 |
| SSH、gonc TLS-PSK、Mihomo | SSH 通过本地服务的 `direct-tcpip` 转发，gonc v2.6.10 验证正确 PSK 下的 HTTPS 查询和错误 PSK 拒绝。Mihomo 从受控出站 A 切到 B 后，两个出站分别收到了对应请求。 |
| 工程 | Win32 / x64 Release、单元测试、语言资源、静态 TLS 和静态导入检查通过。 |
| 真实订阅出口 | 使用独立便携配置验证美国洛杉矶、日本东京、新加坡三个出口，应用页依次报告 `America/Los_Angeles`、`Asia/Tokyo`、`Asia/Singapore`。洛杉矶用例另经受控的本地 TCP 中转，确认中转进程实际向上游转发。应用页、配置页和托盘菜单切换后均更新了时区，快速切换后重选也通过。测试使用已有节点缓存的临时副本，报告省略节点名称、凭据和出口 IP。 |
| 缓存和延迟响应 | 在 30 秒缓存测试构建中，Chrome 验证刷新失败时保留有效缓存、缓存过期后回退系统时区，以及切换到手动模式后迟到的自动探测无法覆盖设置。发布构建的缓存有效期为 30 分钟。 |

自动探测采用 Schannel 和 HTTP/1.1，主源为 ipwho.is，HTTPS 备用源为 IPinfo。手动列表和出口映射采用 Unicode CLDR 48 的映射及别名。Hook 在每个注入会话中缓存最近解析的年度规则，保留 Vista 及以上的原生查询和旧系统的注册表读取。外部 HTTPS 测试只记录通过状态和时区，测试报告未保存出口 IP。

## 复跑

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/build-release.ps1 -Architecture x86-x64
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests/run-timezone-hook-tests.ps1
python tests/TimezoneTransportE2ETests.py --online --mihomo bin/core/mihomo.exe
python tests/HookStaticTlsTests.py
git diff --check
```

在缓存专项测试构建中复跑过期和迟到响应场景。

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests/build-tun-ui-fixture.ps1 -HookBin build/qa/tun-release/bin -FastTimezoneCache
python tests/TimezoneBrowserE2ETests.py --bin build/qa/tun-fixture/bin --online --short-cache 'C:/Program Files/Google/Chrome/Application/chrome.exe'
```

浏览器脚本接收 Chrome 和 Edge 可执行文件路径，需 64 位 Python 和 `psutil`。加 `--online` 可测试 HTTPS 备用源和缓存。传输脚本的 `--ssh` 还需 Paramiko 和放在 Python 可执行文件同目录的 `ProxyLaneSsh64.dll`。`--gonc <path>` 需把 `ProxyLaneSecureTransport64.dll` 放在同一目录。可使用独立复制的 Python 执行测试。

## 待验收

- Windows XP、ARM64 实机及其他直接使用 NTDLL 注册表接口的运行库。ARM64 交叉构建预检缺 v142 ARM64、ATL/MFC、Rust 目标和 Clang。
