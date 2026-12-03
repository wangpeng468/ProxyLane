"""Verify app bindings and shortcut routing with two disposable SOCKS5 exits and real Mihomo."""
import argparse
import base64
import configparser
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
from threading import Thread

import psutil
import win32com.client
import win32gui
import win32process

from BrowserReuseE2ETests import drop
from ApplicationPreloadE2ETests import open_picker, search
from ExitWarningE2ETests import CALLBACK, USER, settings_page, text, wait_for, windows
from HookRebindE2ETests import exact
from LaunchShortcutE2ETests import stage_python
from ManagedProxyChainE2ETests import dialogs, dpapi, select, subscribe_setting
from ProfileCommandReuseE2ETests import instances_for, stop_process
from ProcessListE2ETests import Item, allocate, close, open_process, release, send, write
from TimezoneTransportE2ETests import Fixture


CLIENT = """import ctypes, json, os, socket, subprocess, sys, time
from pathlib import Path
pid = os.getpid()
def request(token):
    try:
        with socket.create_connection((sys.argv[2], int(sys.argv[3])), timeout=10) as client:
            client.sendall(f"GET /{token} HTTP/1.0\\r\\nHost: fixture.test\\r\\n\\r\\n".encode())
            reply = client.makefile("rb").read()
            prefix = "DIRECT" if str(token).endswith("/direct") else "PROXY"
            assert f"{prefix}:/{token}".encode() in reply, reply
    except Exception as exc:
        return repr(exc)
    return None
(Path(sys.argv[1]) / f"{pid}.json").write_text(json.dumps({
    "pid": pid, "hooked": bool(ctypes.windll.kernel32.GetModuleHandleW("ProxyLaneHook64.dll")), "error": request(pid)
}), encoding="utf-8")
root = Path(sys.argv[1])
mailbox = root / f"{pid}.request"
held = []
end = time.monotonic() + 100
while time.monotonic() < end:
    if mailbox.exists():
        token = mailbox.read_text(encoding="utf-8")
        mailbox.unlink()
        if token == "spawn-child":
            subprocess.Popen([str(Path(sys.executable).with_name("pythonw.exe")), *sys.argv])
            continue
        if token.startswith("show-window"):
            create = ctypes.windll.user32.CreateWindowExW
            create.argtypes = [ctypes.c_ulong, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_ulong,
                               ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                               ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
            create.restype = ctypes.c_void_p
            top = 315 if token.endswith("lower") else 75
            window = create(0, "STATIC", f"Fixed proxy fixture {pid}", 0x10CF0000, 550, top, 420, 220,
                            None, None, None, None)
            assert window
            continue
        if token == "keep":
            conn = socket.create_connection((sys.argv[2], int(sys.argv[3])), timeout=10)
            conn.sendall(f"GET /{pid}/keep HTTP/1.1\\r\\nHost: fixture.test\\r\\n\\r\\n".encode())
            response = conn.makefile("rb")
            assert response.readline().startswith(b"HTTP/1.1 200")
            for line in response:
                if line == b"\\r\\n":
                    break
            assert response.read(len(f"PROXY:/{pid}/keep")) == f"PROXY:/{pid}/keep".encode()
            held.append((conn, response))
            continue
        result = root / f"{pid}-{token}.result"
        result.write_text(request(f"{pid}/{token}") or "PASS", encoding="utf-8")
    time.sleep(.05)
"""


def serve(listener, observations, destination):
    def connection(client):
        try:
            with client:
                client.settimeout(5)
                version, methods = exact(client, 2)
                assert version == 5 and 0 in exact(client, methods)
                client.sendall(b"\x05\x00")
                header = exact(client, 4)
                assert header[:3] == b"\x05\x01\x00", header
                if header[3] == 1:
                    address = socket.inet_ntoa(exact(client, 4))
                else:
                    assert header[3] == 3, header
                    address = exact(client, exact(client, 1)[0]).decode("ascii")
                port = int.from_bytes(exact(client, 2), "big")
                assert (address, port) == destination, (address, port)
                client.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
                request = client.makefile("rb").readline()
                token = request.split(b" ", 2)[1].decode("ascii")
                observations.append(("PROXY", token))
                body = ("PROXY:" + token).encode()
                if token.endswith("/keep"):
                    client.sendall(b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: " +
                                   str(len(body)).encode() + b"\r\n\r\n" + body)
                    client.settimeout(90)
                    try:
                        closed = not client.recv(1)
                    except ConnectionResetError:
                        closed = True
                    if closed:
                        observations.append(("CLOSED", token))
                    return
                client.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
        except (AssertionError, EOFError, OSError, IndexError) as error:
            observations.append(("ERROR", repr(error)))
    while True:
        try:
            client, _ = listener.accept()
        except OSError:
            return
        Thread(target=connection, args=(client,), daemon=True).start()


def child_control(hwnd, control_id):
    matches = []

    @CALLBACK
    def visit(child, _):
        if USER.GetDlgItem(child, control_id):
            matches.append(USER.GetDlgItem(child, control_id))
        return True

    USER.EnumChildWindows(hwnd, visit, 0)
    return next(iter(matches), None)


def named_window(pid, name):
    return next((w for w in windows(pid) if text(w) == name and USER.IsWindowVisible(w)), None)


def popup_menu(pid, expected=None):
    def find():
        result = []
        win32gui.EnumWindows(lambda hwnd, _: result.append(hwnd) if
                             win32process.GetWindowThreadProcessId(hwnd)[1] == pid and
                             win32gui.GetClassName(hwnd) == "#32768" and
                             win32gui.IsWindowVisible(hwnd) and
                             (expected is None or USER.SendMessageW(hwnd, 0x01E1, 0, 0) == expected) else None, None)
        return next(iter(result), None)

    popup = wait_for(find, "context menu")
    menu = USER.SendMessageW(popup, 0x01E1, 0, 0)  # MN_GETHMENU
    USER.GetMenuStringW.argtypes = [wintypes.HMENU, wintypes.UINT, wintypes.LPWSTR, ctypes.c_int, wintypes.UINT]
    labels = {}
    for pos in range(win32gui.GetMenuItemCount(menu)):
        label = ctypes.create_unicode_buffer(128)
        USER.GetMenuStringW(menu, pos, label, len(label), 0x400)
        labels[label.value] = pos
    return popup, menu, labels


def app_menu(pid, panel):
    USER.PostMessageW(panel, 0x007B, panel, -1)  # WM_CONTEXTMENU with keyboard coordinates
    popup, menu, labels = popup_menu(pid)
    assert sum(label.startswith("Create launch shortcut") for label in labels) == 1, labels
    return popup, menu, labels


def menu_click(popup, menu, position):
    USER.SendMessageW(popup, 0x01E5, position, 0)  # MN_SELECTITEM
    assert win32gui.GetMenuState(menu, position, 0x400) & 0x80  # MF_HILITE
    USER.PostMessageW(popup, 0x0100, 13, 0)  # WM_KEYDOWN / VK_RETURN


def launch_from_picker(owner, panel, app):
    picker = open_picker(owner, win32gui.GetParent(panel))
    wait_for(lambda: search(picker, app) == 1, "application found in picker")
    view = USER.GetDlgItem(picker, 1074)
    process = open_process(0x38, False, owner.pid)
    assert process
    memory = allocate(process, None, ctypes.sizeof(Item), 0x3000, 4)
    try:
        item = Item(state=3, stateMask=3)
        assert memory and write(process, memory, ctypes.byref(item), ctypes.sizeof(item), None)
        assert send(view, 0x102B, 0, memory)  # LVM_SETITEMSTATE
    finally:
        if memory:
            release(process, memory, 0, 0x8000)
        close(process)
    USER.PostMessageW(picker, 0x111, 1, USER.GetDlgItem(picker, 1))


def test(root, binaries, west, east, chain_entry, destination, restart_only=False, badge_only=False,
         launch_confirm_only=False):
    target_python = stage_python(root)
    for name in ("ProxyLane.exe", "ProxyLane64.exe", "ProxyLaneHook32.dll", "ProxyLaneHook64.dll"):
        shutil.copy2(binaries / name, root / name)
    (root / "core").mkdir()
    shutil.copy2(binaries / "core/mihomo.exe", root / "core")
    (root / "portable.flag").touch()
    (root / "subscriptions").mkdir()
    profile_id, chain_id, sub_id = "a" * 32, "c" * 32, "fixed-test"
    node_a, node_b = "West exit", "East exit"
    cache = root / "subscriptions" / f"{sub_id}.yaml"
    nodes = [{"name": name, "type": "socks5", "server": "127.0.0.1", "port": listener.getsockname()[1]}
             for name, listener in ((node_a, west[0]), (node_b, east[0]))]
    cache.write_text(json.dumps({"proxies": nodes}), encoding="utf-8")
    credentials = subscribe_setting(sub_id, "http://127.0.0.1:9/sub", node_a)
    uuid = "1b2526d6-1234-4a14-8ac0-22ff90d7f118"
    vmess = base64.b64encode(dpapi(json.dumps({"uuid": uuid, "port": 443, "address": "127.0.0.1"}).encode(), True)).decode()
    ini = root / "ProxyLane.ini"
    hooks = "HookTCP=1\nHookUDP=0\nBlockUDP=0\nHookChildProcess=1\ndnsOpt=1\nRedirectPrivateDNS=0\n"
    ini.write_text(f"[options]\nlastselected=Shared\nlanguage=en-US\nInterfaceLanguage=en-US\n"
                   f"[proxy_Default]\nType=SOCKS5\nHost=127.0.0.1\nPort={west[0].getsockname()[1]}\n{hooks}"
                   f"[proxy_Other]\nType=SOCKS5\nHost=127.0.0.1\nPort={east[0].getsockname()[1]}\n{hooks}"
                   f"[proxy_Shared]\nType=SUBSCRIPTION\nRecentAppsId={profile_id}\n"
                   f"SubscriptionData={credentials}\n{hooks}"
                   f"[proxy_VmessFixture]\nType=VMESS\nVmessData={vmess}\n{hooks}"
                   f"[proxy_ChainEntry]\nType=SOCKS5\nHost=127.0.0.1\nPort={chain_entry.server_address[1]}\n"
                   f"[proxy_Chain]\nType=CHAIN\nRecentAppsId={chain_id}\nHop1=ChainEntry\nHop2=Other\n{hooks}", encoding="utf-16")
    exe = root / "ProxyLane64.exe"
    client = root / "client.py"
    client.write_text(CLIENT, encoding="utf-8")
    arguments = [str(client), str(root), destination[0], str(destination[1])]
    clients = set()

    def config():
        saved = configparser.ConfigParser(interpolation=None)
        saved.read(ini, encoding="utf-16")
        return saved

    def route(action, expected, count=1):
        existing = set(root.glob("*.json"))
        launcher = action()
        def result():
            results = []
            for path in set(root.glob("*.json")) - existing:
                if not path.stem.isdigit():
                    continue
                try:
                    results.append(json.loads(path.read_text(encoding="utf-8")))
                except ValueError:
                    pass
            return results if len(results) == count else None
        try:
            launched = wait_for(result, "client result")
        except TimeoutError as error:
            exit_code = launcher.poll() if isinstance(launcher, subprocess.Popen) else None
            raise AssertionError((exit_code, west[1], east[1], [(pid, dialogs(pid)) for pid in instances_for(exe)])) from error
        for client_result in launched:
            pid = client_result["pid"]
            clients.add(pid)
            assert client_result["hooked"] and not client_result["error"], (client_result, west[1], east[1])
            marker = ("PROXY", f"/{pid}")
            assert marker in expected[1], (client_result, west[1], east[1])
            assert marker not in (east if expected is west else west)[1], client_result
        return [item["pid"] for item in launched]

    def send_to_client(pid, token):
        mailbox = root / f"{pid}.request"
        pending = mailbox.with_suffix(".tmp")
        pending.write_text(token, encoding="utf-8")
        pending.replace(mailbox)

    def same_process_route(pid, token, expected):
        send_to_client(pid, token)
        result = root / f"{pid}-{token}.result"
        wait_for(lambda: result.is_file() and result.stat().st_size, f"request from current PID {pid}")
        assert result.read_text(encoding="utf-8") == "PASS"
        marker = ("PROXY", f"/{pid}/{token}")
        assert marker in expected[1] and marker not in (east if expected is west else west)[1], (
            marker, west[1], east[1], [(pid, dialogs(pid)) for pid in instances_for(exe)])

    def launch(proxy, architecture=exe, target=target_python):
        return subprocess.Popen([str(architecture), "--auto", *proxy, "--run", str(target), "--", *arguments],
                                cwd=root, creationflags=subprocess.CREATE_NO_WINDOW)

    def fixed(node):
        return ["--fixed-profile", profile_id, "--subscription-id", sub_id, "--subscription-node", node]

    shell = win32com.client.Dispatch("WScript.Shell")
    link_path = root / "Probe.lnk"
    link = shell.CreateShortcut(str(link_path))
    link.TargetPath = str(target_python)
    link.Arguments = subprocess.list2cmdline(arguments)
    link.WorkingDirectory = str(root)
    link.Save()

    def create_link(pid, panel, expected):
        popup, menu, labels = app_menu(pid, panel)
        label = next(label for label in labels if label.startswith("Create launch shortcut"))
        menu_click(popup, menu, labels[label])
        target = root / expected
        seen = []

        def find_save():
            seen.clear()
            for dialog in windows(pid):
                if not USER.IsWindowVisible(dialog):
                    continue
                seen.append(text(dialog))
                fields = []
                def read(child, _):
                    kind = win32gui.GetClassName(child)
                    if kind in ("Edit", "ComboBox", "ComboBoxEx32"):
                        value = text(child)
                        if value: seen.append(value)
                    if kind == "Edit" and text(child).lower().rstrip().endswith(expected.lower()):
                        fields.append(child)
                    return True
                win32gui.EnumChildWindows(dialog, read, 0)
                if fields: return dialog, fields[0]
        try:
            dialog, edit = wait_for(find_save, f"save dialog with {expected!r}")
        except TimeoutError as error:
            raise AssertionError(seen) from error
        value = ctypes.create_unicode_buffer(str(target))
        USER.SendMessageW(edit, 0x000C, 0, ctypes.addressof(value))
        USER.PostMessageW(dialog, 0x111, 1, USER.GetDlgItem(dialog, 1))
        wait_for(target.is_file, f"shortcut {target}")
        return target

    def verify_badge_actions():
        fixed_pid, = route(lambda: launch(fixed(node_a), target=target_python.with_name("pythonw.exe")), west)
        unified_child, = route(lambda: send_to_client(unified_pid, "spawn-child"), west)
        send_to_client(unified_pid, "show-window")
        send_to_client(fixed_pid, "show-window-lower")

        def get_badge(pid):
            anchors, badges = [], []
            def scan(window, _):
                kind = win32gui.GetClassName(window)
                if win32gui.GetWindowText(window) == f"Fixed proxy fixture {pid}":
                    anchors.append(win32gui.GetWindowRect(window))
                if (kind == "ProxyLaneBadgePillWnd" and win32gui.IsWindowVisible(window)
                        and win32process.GetWindowThreadProcessId(window)[1] == gui.pid):
                    badges.append((window, win32gui.GetWindowRect(window)))
            win32gui.EnumWindows(scan, None)
            if not anchors:
                return None
            _, y, _, _ = anchors[0]
            return next((hwnd for hwnd, rect in badges if abs(rect[1] - y) < 52), None)

        def badge_command(pid, *path):
            badge = wait_for(lambda: get_badge(pid), f"badge for {pid}")
            USER.PostMessageW(badge, 0x0205, 0, (10 << 16) | 12)  # WM_RBUTTONUP
            popup, menu, labels = popup_menu(gui.pid)
            assert set(labels) == {"Change proxy", "Turn off proxy"}
            for index, label in enumerate(path):
                position = next(pos for name, pos in labels.items() if name.startswith(label))
                submenu = win32gui.GetSubMenu(menu, position) if index + 1 < len(path) else None
                menu_click(popup, menu, position)
                if submenu:
                    popup, menu, labels = popup_menu(gui.pid, submenu)

        def badge_label(pid):
            badge = get_badge(pid)
            return win32gui.GetWindowText(badge) if badge else ""

        def wait_badge_label(pid, label):
            wait_for(lambda: label in badge_label(pid), f"badge shows {label}")

        def confirm(fragment, answer, other_pid=None):
            dialog = wait_for(lambda: named_window(gui.pid, "Application proxy"), "proxy confirmation")
            displayed = []
            win32gui.EnumChildWindows(dialog, lambda window, _: displayed.append(text(window)) or True, None)
            body = "\n".join(displayed)
            assert fragment in body, body
            if other_pid is not None:
                assert f"pythonw.exe (PID {other_pid})" in body and f"(PID {fixed_pid})" not in body
            USER.PostMessageW(dialog, 0x111, answer, USER.GetDlgItem(dialog, answer))
            wait_for(lambda: not USER.IsWindow(dialog), "confirmation closes")

        badge_command(unified_pid, "Change proxy", "Shared", node_b)
        wait_badge_label(unified_pid, node_b)
        same_process_route(unified_pid, "single-unified", east)
        same_process_route(unified_child, "unified-child", east)
        same_process_route(fixed_pid, "excluded-fixed", west)
        assert not named_window(gui.pid, "Application proxy")

        other_unified, = route(lambda: launch(["--follow-proxy"], target=target_python.with_name("pythonw.exe")), east)
        badge_command(unified_pid, "Change proxy", "Shared", node_a)
        confirm("following applications", 7, other_unified)
        same_process_route(unified_pid, "cancel-change", east)
        badge_command(unified_pid, "Change proxy", "Shared", node_a)
        confirm("following applications", 6, other_unified)
        wait_badge_label(unified_pid, node_a)
        same_process_route(unified_pid, "confirmed-change", west)
        same_process_route(other_unified, "peer-confirmed-change", west)

        badge_command(fixed_pid, "Change proxy", "Shared", node_b)
        wait_badge_label(fixed_pid, node_b)
        same_process_route(fixed_pid, "fixed-only", east)
        same_process_route(other_unified, "no-fixed-change", west)
        assert not named_window(gui.pid, "Application proxy")
        assert any(config().get(section, "NodeUtf8Base64", fallback="") == base64.b64encode(node_b.encode()).decode()
                   for section in config().sections() if section.startswith("app_proxy_"))
        print("PASS: badge switch prompts only for multiple unified apps, lists the affected peer, and updates fixed apps alone", flush=True)

        badge_command(fixed_pid, "Turn off proxy")
        confirm("this application", 7)
        same_process_route(fixed_pid, "cancel-stop", east)
        badge_command(fixed_pid, "Turn off proxy")
        confirm("this application", 6)
        wait_badge_label(fixed_pid, "Stopped")
        send_to_client(fixed_pid, "direct")
        direct_result = root / f"{fixed_pid}-direct.result"
        wait_for(lambda: direct_result.is_file() and direct_result.stat().st_size, "fixed app direct connection")
        assert direct_result.read_text(encoding="utf-8") == "PASS"
        assert not any(("PROXY", f"/{fixed_pid}/direct") in endpoint[1] for endpoint in (west, east))
        badge_command(fixed_pid, "Change proxy", "Shared", node_b)
        wait_for(lambda: badge_label(fixed_pid) == node_b, "fixed badge resumes")
        same_process_route(fixed_pid, "fixed-resumed", east)
        badge_command(unified_pid, "Turn off proxy")
        confirm("all applications using the unified proxy", 6)
        wait_for(lambda: USER.IsWindowEnabled(USER.GetDlgItem(page, 1)), "unified proxy stopped")
        same_process_route(fixed_pid, "fixed-after-unified-stop", east)
        print("PASS: stop confirmation, direct fixed traffic after stop, resume, and fixed isolation from unified stop", flush=True)

        for profile, control_id, key, field, replacement in (
                ("Shared", 0x2461, "SubscriptionData", "url", "http://127.0.0.1:9/test-secret-path"),
                ("VmessFixture", 0x2435, "VmessData", "uuid", "2b2526d6-1234-4a14-8ac0-22ff90d7f118")):
            select(page, 1022, profile)
            control = USER.GetDlgItem(page, control_id)
            assert control and USER.SendMessageW(control, 0xD2, 0, 0), "edit must mask the credential"
            value = ctypes.create_unicode_buffer(replacement)
            assert USER.SendMessageW(control, 0x000C, 0, ctypes.addressof(value))
            USER.SendMessageW(page, 0x111, control_id | (0x0300 << 16), control)
            USER.PostMessageW(page, 0x111, 1151, USER.GetDlgItem(page, 1151))

            def saved_encrypted():
                encoded = config().get("proxy_" + profile, key, fallback="")
                return encoded and json.loads(dpapi(base64.b64decode(encoded), False))[field] == replacement

            wait_for(saved_encrypted, f"encrypted {field} saved")
            disk = ini.read_text(encoding="utf-16")
            assert replacement not in disk and uuid not in disk
            assert USER.SendMessageW(control, 0xD2, 0, 0)
        print("PASS: subscription URL and VMess UUID remain masked and round-trip through DPAPI on save", flush=True)

    try:
        gui = None

        def start_unified():
            nonlocal gui
            gui = launch(["--follow-proxy"])

        unified_pid, = route(start_unified, west)
        main = wait_for(lambda: next((w for w in windows(gui.pid) if settings_page(w)), None), "main window")
        USER.PostMessageW(main, 0x8000 + 100, 102, 0x203)  # Open the shortcut's resident GUI from its tray icon.
        wait_for(lambda: USER.IsWindowVisible(main), "unified window opened from tray")
        page = settings_page(main)
        panel = wait_for(lambda: child_control(main, 1140), "recent application panel")
        assert config().has_section("last_unified_proxy")
        if badge_only:
            verify_badge_actions()
            return
        route(lambda: drop(main, link_path), west)
        wait_for(lambda: any(s.startswith("recent_app_") for s in config().sections()), "recent entry")
        if launch_confirm_only:
            managed = create_link(gui.pid, panel, "Probe.lnk（Follow the unified proxy）.lnk")
            external = subprocess.Popen([str(target_python), "-c", "import time; time.sleep(75)"],
                                        cwd=root, creationflags=subprocess.CREATE_NO_WINDOW)
            try:
                for entry, action in (
                        ("application picker", lambda: launch_from_picker(gui, panel, "Probe.lnk")),
                        ("recent applications", lambda: USER.PostMessageW(win32gui.GetParent(panel), 0x8000 + 321, 0, 0)),
                        ("created shortcut", lambda: os.startfile(managed))):
                    before = set(root.glob("*.json"))

                    def confirm(answer):
                        action()
                        dialog = wait_for(lambda: named_window(gui.pid, "Application already running"), entry)
                        assert set(root.glob("*.json")) == before, f"{entry} started before confirmation"
                        content = "\n".join(win32gui.GetWindowText(child) for child in (USER.GetDlgItem(dialog, 0xFFFF),) if child)
                        assert target_python.name in content
                        USER.PostMessageW(dialog, 0x111, answer, USER.GetDlgItem(dialog, answer))
                        wait_for(lambda: not USER.IsWindow(dialog), f"{entry} confirmation closed")

                    confirm(2)
                    assert set(root.glob("*.json")) == before, f"{entry} started despite cancellation"
                    route(lambda: confirm(1), west)
                    assert external.poll() is None
                    print(f"PASS: {entry} waits for confirmation, cancels safely and launches through the proxy after OK", flush=True)
            finally:
                if external.poll() is None:
                    external.terminate()
                    external.wait(5)
            route(lambda: os.startfile(managed), west)
            assert not named_window(gui.pid, "Application already running")
            print("PASS: existing applications already captured by ProxyLane need no confirmation", flush=True)
            return

        def binding_dialog(label):
            popup, menu, labels = app_menu(gui.pid, panel)
            menu_click(popup, menu, labels[label])
            return wait_for(lambda: named_window(gui.pid, "Fixed proxy"), "fixed proxy selector")

        picker = binding_dialog("Set fixed proxy…")
        assert "unified proxy" in text(USER.GetDlgItem(picker, 103))
        assert USER.GetDlgItem(picker, 102), "running unified app should offer an explicit restart"
        select(picker, 100, "Shared")
        if restart_only:
            select(picker, 101, node_b)

            def apply_and_restart():
                USER.PostMessageW(picker, 0x111, 102, USER.GetDlgItem(picker, 102))
                confirm = wait_for(lambda: next((w for w in windows(gui.pid) if text(w) == "Fixed proxy" and
                                                 USER.GetDlgItem(w, 6)), None), "explicit restart confirmation")
                USER.PostMessageW(confirm, 0x111, 6, USER.GetDlgItem(confirm, 6))

            replacement_pid, = route(apply_and_restart, east)
            assert replacement_pid != unified_pid
            wait_for(lambda: not psutil.pid_exists(unified_pid), "original process exited")
            assert set(instances_for(exe)) == {gui.pid}, "restarting an app must reuse the GUI"
            print("PASS: first binding restarts the app through the fixed node in the existing instance", flush=True)
            return
        select(picker, 101, node_a)
        USER.PostMessageW(picker, 0x111, 1, USER.GetDlgItem(picker, 1))
        wait_for(lambda: any(s.startswith("app_proxy_") for s in config().sections()), "binding saved")
        wait_for(lambda: not USER.IsWindow(picker), "binding dialog closed")
        USER.PostMessageW(panel, 0x0007, 0, 0)  # WM_SETFOCUS exercises keyboard tooltip drawing
        titles = []
        def tooltip():
            titles.clear()
            win32gui.EnumWindows(lambda w, _: titles.append(win32gui.GetWindowText(w)) if
                                 win32process.GetWindowThreadProcessId(w)[1] == gui.pid and
                                 win32gui.IsWindowVisible(w) else None, None)
            return any(f"Fixed proxy · Shared / {node_a}" in title for title in titles)
        try:
            wait_for(tooltip, "fixed route is first in the visible tooltip")
        except TimeoutError as error:
            raise AssertionError(titles) from error
        a_link = create_link(gui.pid, panel, f"Probe.lnk（Fixed proxy · Shared · {node_a}）.lnk")
        a_args = shell.CreateShortcut(str(a_link)).Arguments
        assert "--fixed-profile " + profile_id in a_args and node_a in a_args, a_args

        route(lambda: USER.PostMessageW(win32gui.GetParent(panel), 0x8000 + 321, 0, 0), west)
        assert set(instances_for(exe)) == {gui.pid}, "launching a fixed app from the tile must reuse the GUI"
        fixed_pids = route(lambda: (launch(fixed(node_a)), launch(fixed(node_a))), west, count=2)
        route(lambda: os.startfile(a_link), west)
        wait_for(lambda: set(instances_for(exe)) == {gui.pid}, "fixed shortcut forwards to the existing GUI")
        other_exe = target_python.with_name("pythonw.exe")
        assert other_exe.is_file()
        neighbor_pid, = route(lambda: launch(fixed(node_a), target=other_exe), west)
        child_pid, = route(lambda: send_to_client(fixed_pids[0], "spawn-child"), west)
        wait_for(lambda: set(instances_for(exe)) == {gui.pid}, "fixed launches share the GUI")

        node_combo = child_control(main, 0x2416)
        select(USER.GetParent(node_combo), 0x2416, node_b)
        same_process_route(unified_pid, "unified-east", east)
        same_process_route(fixed_pids[0], "fixed-still-west", west)
        select(USER.GetParent(node_combo), 0x2416, node_a)
        print("PASS: changing the unified node leaves the original fixed PID on its node", flush=True)

        for pid in (fixed_pids[0], neighbor_pid):
            send_to_client(pid, "keep")
            wait_for(lambda: ("PROXY", f"/{pid}/keep") in west[1], "established reusable connection")

        selected_node = node_a
        send_to_client(fixed_pids[0], "show-window")

        def badge_shows(node):
            titles = []
            def read_badge(window, _):
                if (win32process.GetWindowThreadProcessId(window)[1] == gui.pid and
                        win32gui.GetClassName(window) == "ProxyLaneBadgePillWnd" and win32gui.IsWindowVisible(window)):
                    titles.append(win32gui.GetWindowText(window))
            win32gui.EnumWindows(read_badge, None)
            return any(node in title for title in titles)

        wait_for(lambda: badge_shows(node_a), "initial fixed route is shown on the app badge")
        for iteration, (node, expected) in enumerate(((node_b, east), (node_a, west), (node_b, east),
                                                       (node_a, west), (node_b, east))):
            picker = binding_dialog("Change fixed proxy…")
            assert text(USER.GetDlgItem(picker, 100)) == "Shared"
            assert text(USER.GetDlgItem(picker, 101)) == selected_node
            assert "New connections" in text(USER.GetDlgItem(picker, 103))
            select(picker, 101, node)
            USER.PostMessageW(picker, 0x111, 1, USER.GetDlgItem(picker, 1))
            wait_for(lambda: not USER.IsWindow(picker), "route picker closed")

            def binding_changed():
                found = dialogs(gui.pid)
                assert not any("Could not switch" in str(dialog) for dialog in found), found
                saved = config()
                return any(section.startswith("app_proxy_") and
                           saved[section].get("NodeUtf8Base64") == base64.b64encode(node.encode()).decode()
                           for section in saved.sections())

            wait_for(binding_changed, "updated fixed node persisted")
            USER.SendMessageW(main, 0, 0, 0)
            assert set(instances_for(exe)) == {gui.pid}, "hot switching must not start ProxyLane again"
            for pid in (*fixed_pids, child_pid):
                same_process_route(pid, f"hot-{iteration}", expected)
            wait_for(lambda: badge_shows(node), "badge shows the node verified by the live PID")
            if iteration == 0:
                wait_for(lambda: ("CLOSED", f"/{fixed_pids[0]}/keep") in west[1], "old TCP connection closed")
                loaded = route(lambda: send_to_client(fixed_pids[0], "spawn-child"), east)
                extra_child_pid, = loaded
            else:
                same_process_route(extra_child_pid, f"inherited-{iteration}", expected)
            same_process_route(neighbor_pid, f"neighbor-{iteration}", west)
            same_process_route(unified_pid, f"unified-{iteration}", west)
            assert ("CLOSED", f"/{neighbor_pid}/keep") not in west[1]
            selected_node = node

        print("PASS: five hot changes reuse the owner, switch current and new children, and close only the app's old TCP flow", flush=True)
        route(lambda: launch(fixed(node_b), root / "ProxyLane.exe"), east)
        wait_for(lambda: set(instances_for(exe)) == {gui.pid}, "x86 entry forwards to the native host")
        route(lambda: drop(main, link_path), east)
        route(lambda: launch_from_picker(gui, panel, "Probe.lnk"), east)
        USER.PostMessageW(page, 0x111, 2, 0)
        wait_for(lambda: USER.IsWindowEnabled(USER.GetDlgItem(page, 1)), "unified instance stopped")
        stopped_fixed_pid, = route(lambda: USER.PostMessageW(win32gui.GetParent(panel), 0x8000 + 321, 0, 0), east)
        same_process_route(fixed_pids[0], "unified-stopped", east)
        popup, menu, labels = app_menu(gui.pid, panel)
        menu_click(popup, menu, labels["Remove fixed proxy"])
        wait_for(lambda: not any(s.startswith("app_proxy_") for s in config().sections()), "binding removed")
        unified = create_link(gui.pid, panel, "Probe.lnk（Follow the unified proxy）.lnk")
        assert "--follow-proxy" in shell.CreateShortcut(str(unified)).Arguments
        route(lambda: os.startfile(unified), west)
        same_process_route(stopped_fixed_pid, "unified-started", east)
        route(lambda: drop(main, a_link), west)
        assert set(instances_for(exe)) == {gui.pid}
        print("PASS: setting, changing and removing a binding update the menu and filename; old shortcut keeps its route", flush=True)

        USER.PostMessageW(page, 0x111, 2, 0)
        wait_for(lambda: USER.IsWindowEnabled(USER.GetDlgItem(page, 1)), "unified instance stopped")
        select(page, 1022, "Other")
        USER.PostMessageW(page, 0x111, 1, USER.GetDlgItem(page, 1))
        wait_for(lambda: config()["last_unified_proxy"]["ProfileId"] ==
                 config().get("proxy_Other", "RecentAppsId", fallback=""), "last successful unified route")
        route(lambda: os.startfile(unified), east)
        for pid in clients:
            stop_process(pid)
        clients.clear()
        stop_process(gui.pid)
        cold_fixed_pid, = route(lambda: os.startfile(a_link), west)
        cold_host, = instances_for(exe)
        route(lambda: launch(fixed(node_b)), east)
        wait_for(lambda: set(instances_for(exe)) == {cold_host}, "additional fixed link reuses the new host")
        route(lambda: os.startfile(unified), east)
        same_process_route(cold_fixed_pid, "restored-unified", west)
        wait_for(lambda: set(instances_for(exe)) == {cold_host}, "unified link reuses the fixed-first host")
        print("PASS: a cold fixed shortcut starts one host and the unified shortcut restores its own route in that host", flush=True)

        route(lambda: launch(["--fixed-profile", chain_id]), east)
        assert east[0].getsockname() in chain_entry.targets, chain_entry.targets
        wait_for(lambda: set(instances_for(exe)) == {cold_host}, "chain uses the same host")
        print("PASS: fixed application can use a two-hop proxy chain", flush=True)

        for node, profile in (("Removed node", profile_id), (node_a, "f" * 32)):
            process = launch(["--fixed-profile", profile, "--subscription-id", sub_id, "--subscription-node", node])
            assert process.wait(15) == 11, process.returncode
        cache.write_text(json.dumps({"proxies": [nodes[0], nodes[1], nodes[1]]}), encoding="utf-8")
        assert launch(fixed(node_b)).wait(15) == 11, "a warm fixed owner must reject an ambiguous node"
        cache.write_text(json.dumps({"proxies": [nodes[0]]}), encoding="utf-8")
        assert launch(fixed(node_b)).wait(15) == 11, "a warm fixed owner must reject a removed node"
        print("PASS: missing routes fail before launching the application", flush=True)
    finally:
        for pid in clients:
            stop_process(pid)
        for pid in instances_for(exe):
            stop_process(pid)
        for proc in psutil.process_iter(("pid", "exe")):
            if proc.info["exe"] and Path(proc.info["exe"]) == root / "core/mihomo.exe":
                stop_process(proc.pid)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--restart-only", action="store_true", help="verify the initial bind and restart action")
    parser.add_argument("--badge-menu-only", action="store_true", help="verify badge menus and masked configuration fields")
    parser.add_argument("--launch-confirm-only", action="store_true", help="verify launch confirmation for external processes")
    args = parser.parse_args()
    destination = ("198.51.100.12", 18080)
    with tempfile.TemporaryDirectory(prefix="pl-fixed-proxy-", ignore_cleanup_errors=True) as directory, \
            socket.socket() as west, socket.socket() as east, socket.socket() as direct:
        if args.badge_menu_only:
            address = next(item.address for group in psutil.net_if_addrs().values() for item in group
                           if item.family == socket.AF_INET and item.address.startswith(("192.168.", "10.", "172.")))
            direct.bind((address, 0))
            direct.listen()
            destination = direct.getsockname()

            def receive_direct():
                try:
                    client, _ = direct.accept()
                except OSError:
                    return
                with client:
                    client.settimeout(5)
                    path = client.makefile("rb").readline().split(b" ")[1]
                    client.sendall(b"HTTP/1.0 200 OK\r\n\r\nDIRECT:" + path)

            Thread(target=receive_direct, daemon=True).start()
        exits = []
        for endpoint in (west, east):
            endpoint.bind(("127.0.0.1", 0))
            endpoint.listen()
            observations = []
            Thread(target=serve, args=(endpoint, observations, destination), daemon=True).start()
            exits.append((endpoint, observations))
        with Fixture(b"SOCKS5", [east.getsockname()]) as chain_entry:
            test(Path(directory), args.bin.resolve(), *exits, chain_entry, destination, args.restart_only,
                 args.badge_menu_only, args.launch_confirm_only)


if __name__ == "__main__":
    main()
