"""Verify automatic group latency and single-node refresh in an isolated window."""
import argparse
from contextlib import ExitStack
import ctypes
from ctypes import wintypes
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic

import psutil

from ExitWarningE2ETests import CALLBACK, USER, owned_pipe, settings_page, text, wait_for, windows
from ManagedProxyChainE2ETests import select, subscribe_setting
from TimezoneTransportE2ETests import Fixture


class ComboBoxInfo(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.DWORD), ("item", wintypes.RECT), ("button", wintypes.RECT),
        ("button_state", wintypes.DWORD), ("combo", wintypes.HWND),
        ("edit", wintypes.HWND), ("list", wintypes.HWND),
    ]


USER.GetComboBoxInfo.argtypes = [wintypes.HWND, ctypes.POINTER(ComboBoxInfo)]
USER.GetDpiForWindow.argtypes = [wintypes.HWND]
USER.SendMessageTimeoutW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM,
                                     wintypes.UINT, wintypes.UINT, ctypes.POINTER(ctypes.c_size_t)]
USER.SendMessageTimeoutW.restype = ctypes.c_ssize_t


def node_combo(window):
    matches = []

    @CALLBACK
    def visit(child, _):
        combo = USER.GetDlgItem(child, 0x2416)
        if combo:
            matches.append(combo)
        return True

    USER.EnumChildWindows(window, visit, 0)
    return next(iter(matches), None)


def run(products):
    with (TemporaryDirectory(prefix="pl-node-refresh-", ignore_cleanup_errors=True) as directory,
          ExitStack() as fixtures):
        selected, other, east, west, last_a, last_b = [
            fixtures.enter_context(Fixture(b"SOCKS5")) for _ in range(6)]
        first = fixtures.enter_context(Fixture(b"SOCKS5", [last_a.server_address, last_b.server_address]))
        root = Path(directory)
        for filename in ("ProxyLane64.exe", "ProxyLaneHook32.dll", "ProxyLaneHook64.dll", "ProxyLaneMitm64.dll"):
            shutil.copy2(products / filename, root / filename)
        (root / "core").mkdir()
        shutil.copy2(products / "core/mihomo.exe", root / "core")
        (root / "portable.flag").touch()
        (root / "subscriptions").mkdir()
        config = "[options]\nlanguage=en-US\nlastselected=Refresh test\nLastProxyRunning=0\nCustomGroupName=Fixture custom\n"
        for digit, group, nodes in (("1", "Refresh test", (("Selected", selected), ("Other", other))),
                                    ("2", "Another subscription", (("East", east), ("West", west)))):
            identity = digit * 32
            entries = [{"name": name, "type": "socks5", "server": "127.0.0.1", "port": server.server_address[1]}
                       for name, server in nodes]
            (root / "subscriptions" / (identity + ".yaml")).write_text(
                json.dumps({"proxies": entries}), encoding="utf-8")
            setting = subscribe_setting(identity, "http://127.0.0.1:1/sub", nodes[0][0])
            config += f"[proxy_{group}]\nType=SUBSCRIPTION\nSubscriptionData={setting}\n"
        for name, server in (("First", first), ("Last A", last_a), ("Last B", last_b)):
            config += f"[proxy_{name}]\nType=SOCKS5\nHost=127.0.0.1\nPort={server.server_address[1]}\n"
        chain_id = "3" * 32
        config += f"[chain_group_{chain_id}]\nName=Fixture chains\n"
        for last in ("Last A", "Last B"):
            config += f"[proxy_Chain via {last}]\nType=CHAIN\nChainGroup={chain_id}\nHop1=First\nHop2={last}\n"
        config += "[proxy_Direct]\nType=NOPROXY\n"
        (root / "ProxyLane.ini").write_text(config, encoding="utf-16")
        process = subprocess.Popen([str(root / "ProxyLane64.exe")], cwd=root)
        try:
            main = wait_for(lambda: next((w for w in windows(process.pid) if settings_page(w)), None), "main window")
            combo = wait_for(lambda: node_combo(main), "node combo")
            wait_for(lambda: USER.SendMessageW(combo, 0x146, 0, 0) == 2, "two subscription nodes")
            runtime = root / "core-runtime"

            def probe_finished():
                assert process.poll() is None, f"ProxyLane exited after refreshing: {process.returncode:#x}"
                return not any(runtime.glob(f"probe_{process.pid}_*.yaml"))

            wait_for(lambda: selected.targets and other.targets, "startup automatically probes both subscription nodes")
            wait_for(probe_finished, "startup probes finished")
            assert not owned_pipe(process.pid), "probing must not enable the proxy configuration"
            assert not east.targets and not west.targets and not first.targets
            print("PASS: startup automatically probes the selected subscription in full")
            other_requests = len(other.targets)
            info = ComboBoxInfo(size=ctypes.sizeof(ComboBoxInfo))
            label = ctypes.create_unicode_buffer("Selected")
            dpi = USER.GetDpiForWindow(combo)

            for _ in range(2):
                assert USER.SendMessageW(combo, 0x14F, 1, 0)  # CB_SHOWDROPDOWN
                assert USER.GetComboBoxInfo(combo, ctypes.byref(info)) and USER.IsWindowVisible(info.list)
                initial_selection = USER.SendMessageW(combo, 0x147, 0, 0)  # CB_GETCURSEL
                row = USER.SendMessageW(combo, 0x158, -1, ctypes.addressof(label))  # CB_FINDSTRINGEXACT
                assert row >= 0
                rect = wintypes.RECT()
                assert USER.SendMessageW(info.list, 0x198, row, ctypes.addressof(rect)) != -1  # LB_GETITEMRECT
                x = rect.right - round(41 * dpi / 96)
                y = (rect.top + rect.bottom) // 2
                assert x > 0 and y > 0, (x, y)
                point = (y << 16) | x
                previous_requests = len(selected.targets)
                assert USER.PostMessageW(info.list, 0x200, 0, point)  # WM_MOUSEMOVE
                assert USER.PostMessageW(info.list, 0x201, 1, point)  # WM_LBUTTONDOWN
                assert USER.PostMessageW(info.list, 0x202, 0, point)  # WM_LBUTTONUP

                def received_probe():
                    assert process.poll() is None, f"ProxyLane exited after clicking refresh: {process.returncode:#x}"
                    return len(selected.targets) > previous_requests

                wait_for(received_probe, "selected node received a new latency probe")
                wait_for(probe_finished, "single-node refresh finished")
                assert USER.SendMessageW(combo, 0x147, 0, 0) == initial_selection
                assert len(other.targets) == other_requests, "refresh also probed another node"
            print("PASS: two clicks each probe only the requested subscription node and ProxyLane stays running")

            page = USER.GetParent(combo)

            def switch_and_probe(group, *servers, dropdown=False):
                counts = [len(server.targets) for server in servers]
                group_combo = USER.GetDlgItem(page, 0x2415)
                if dropdown:
                    assert USER.SendMessageW(group_combo, 0x14F, 1, 0)
                select(page, 0x2415, group)
                if dropdown:
                    USER.SendMessageW(group_combo, 0x14F, 0, 0)
                wait_for(lambda: all(len(server.targets) > count for server, count in zip(servers, counts)),
                         f"switching to {group} probes every node")
                wait_for(probe_finished, f"{group} probes finished")

            switch_and_probe("Another subscription", east, west, dropdown=True)
            switch_and_probe("Refresh test", selected, other)
            switch_and_probe("Fixture custom", first, last_a, last_b)
            switch_and_probe("Fixture chains", last_a, last_b)
            select(page, 0x2415, "Direct")
            wait_for(lambda: not USER.IsWindowVisible(combo), "Direct has no nodes to probe")
            print("PASS: switching groups probes every node, including revisits, custom proxies and each chain")

            switch_and_probe("Refresh test", selected, other)
            settings = settings_page(main)
            assert USER.PostMessageW(settings, 0x111, 1, 0)  # start the selected profile

            def proxy_started():
                for window in windows(process.pid):
                    if text(window) == "Third-party TUN detected":
                        button = USER.GetDlgItem(window, 6)
                        USER.PostMessageW(window, 0x111 if button else 0x0400 + 102, 6, button or 0)
                return owned_pipe(process.pid)

            pipe = wait_for(proxy_started, "selected subscription enabled")
            wait_for(probe_finished, "startup of active subscription finished")
            stalled = Event()
            release = Event()

            def hold_probe(*_):
                stalled.set()
                release.wait(15)
                raise EOFError

            selected.allowed = set(selected.targets)
            selected.before_forward = hold_probe
            try:
                east_requests, west_requests = len(east.targets), len(west.targets)
                assert USER.PostMessageW(page, 0x111, 0x2417, USER.GetDlgItem(page, 0x2417))
                assert stalled.wait(10), "active subscription did not start a delay request"
                assert probe_finished(), "the stalled request should use the active core"

                group_combo = USER.GetDlgItem(page, 0x2415)
                label = ctypes.create_unicode_buffer("Another subscription")
                assert USER.SendMessageW(group_combo, 0x14D, -1, ctypes.addressof(label)) >= 0
                result = ctypes.c_size_t()
                switched_at = monotonic()
                assert USER.SendMessageTimeoutW(page, 0x111, 0x2415 | (1 << 16), group_combo,
                                                2, 3000, ctypes.byref(result)), \
                    "switching subscriptions blocked the window while the old delay request was stalled"
                wait_for(lambda: len(east.targets) > east_requests and len(west.targets) > west_requests,
                         "both nodes in the new active subscription are probed")
                assert monotonic() - switched_at < 8, "new probes waited for the old delay request to time out"
                assert text(group_combo) == "Another subscription"
                assert owned_pipe(process.pid) == pipe, "the proxy listener changed during the hot switch"
                session = json.loads((root / "vmess-session.json").read_text(encoding="utf-8"))
                assert session["last_profile"] == "Another subscription" and session["was_core_running"]
                print("PASS: switching active subscriptions stays responsive during a stalled delay request")
            finally:
                release.set()
        finally:
            if process.poll() is None:
                for child in psutil.Process(process.pid).children(recursive=True):
                    try:
                        child.terminate()
                    except psutil.NoSuchProcess:
                        pass
                process.terminate()
                process.wait(timeout=10)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=Path("bin"))
    run(parser.parse_args().bin.resolve())
