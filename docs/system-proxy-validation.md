# 进程级系统代理隔离验证记录

2026-11-30 在 Windows 10 企业版 LTSC x64（19044）上验证。测试使用独立便携目录和测试配置。

## 实现

- 设置页默认开启 `IsolateSystemProxy`。启动协议沿用既有 DWORD 扩展，通过独立位下发。旧客户端忽略该位，旧宿主没有该位时隔离关闭。
- 普通启动和提权启动传入过滤后的目标环境块。注入初始化清理目标环境，子进程同时处理继承和调用方提供的 ANSI、Unicode 环境块。
- 复用注册表句柄跟踪处理 HKCU Internet Settings 和 Connections。WinHTTP、WinINet 在模块可用时挂接，支持已加载和运行中加载。注册表写入和其他值查询继续使用系统 API。

## 验证结果

| 场景 | 实测 |
| --- | --- |
| Windows 系统 PAC | Chrome 和 Edge 的普通启动使用测试 PAC。经 ProxyLane 启动时，浏览器在 PAC 已开启和运行中开启两种场景均继续通过配置的 SOCKS5 中继。测试 PAC 只匹配测试地址，结束后检查了原注册表值恢复。 |
| 命令行和环境变量 | 使用带冲突代理环境的宿主启动 curl、Git、Python requests、cmd 派生的 Python 和 WinHTTP 请求探针。中继收到各程序请求。Python 检查确认代理变量已清除，其他环境变量仍在。目标进程运行期间读取其 ProxyLane 宿主环境，确认宿主保留原有 `HTTP_PROXY`。 |
| 原生 Win32 和 x64 | 私有注册表测试覆盖 A/W、相对路径、RegCreateKeyEx、缓冲区、类型检查和二进制代理标志；WinINet 预加载和 WinHTTP 延迟加载的查询测试通过。另覆盖关闭开关、注入后清理环境、子进程自定义环境和卸载。 |
| 工程 | Win32 和 x64 Release、两套单元测试、语言资源、Hook 静态 TLS 和 ICMP 导入检查通过。 |

Windows 打包应用由系统激活，激活接口没有环境块参数。清洗从成功注入时生效。UAC 实际提权、打包应用真实激活、Windows XP 和 ARM64 实机仍待实测。 [Windows 激活接口](https://learn.microsoft.com/en-us/windows/win32/api/shobjidl_core/nf-shobjidl_core-iapplicationactivationmanager-activateapplication)

## 复跑

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests/run-timezone-hook-tests.ps1 -Bin build/qa/tun-release/bin -Test SystemProxyIsolation
python tests/SystemProxyIsolationCliTests.py --bin build/qa/tun-release/bin
python tests/SystemProxyIsolationBrowserTests.py --bin build/qa/tun-release/bin 'C:/Program Files/Google/Chrome/Application/chrome.exe' 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe'
```

命令行用例需要 curl、Git 和 Python requests。浏览器用例需要 64 位 Python、psutil 以及当前用户未开启手工代理或配置 PAC。
