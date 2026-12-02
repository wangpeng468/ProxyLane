"""Verify app bindings and shortcut routing with two disposable SOCKS5 exits and real Mihomo."""
import argparse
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
from ManagedProxyChainE2ETests import dialogs, select, subscribe_setting
from ProfileCommandReuseE2ETests import instances_for, stop_process
from ProcessListE2ETests import Item, allocate, close, open_process, release, send, write
from TimezoneTransportE2ETests import Fixture


CLIENT = """import ctypes, json, os, socket, sys, time
from pathlib import Path
pid = os.getpid()
error = None
try:
    with socket.create_connection((sys.argv[2], int(sys.argv[3])), timeout=10) as client:
        client.sendall(f"GET /{pid} HTTP/1.0\\r\\nHost: fixture.test\\r\\n\\r\\n".encode())
        reply = client.makefile("rb").read()
        assert f"PROXY:/{pid}".encode() in reply, reply
except Exception as exc:
    error = repr(exc)
(Path(sys.argv[1]) / f"{pid}.json").write_text(json.dumps({
    "pid": pid, "hooked": bool(ctypes.windll.kernel32.GetModuleHandleW("ProxyLaneHook64.dll")), "error": error
}), encoding="utf-8")
time.sleep(90)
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


def app_menu(pid, panel):
    USER.PostMessageW(panel, 0x007B, panel, -1)  # WM_CONTEXTMENU with keyboard coordinates

    def find():
        result = []
        win32gui.EnumWindows(lambda hwnd, _: result.append(hwnd) if
                             win32process.GetWindowThreadProcessId(hwnd)[1] == pid and
                             win32gui.GetClassName(hwnd) == "#32768" and
                             win32gui.IsWindowVisible(hwnd) else None, None)
        return next(iter(result), None)

    popup = wait_for(find, "recent application context menu")
    menu = USER.SendMessageW(popup, 0x01E1, 0, 0)  # MN_GETHMENU
    USER.GetMenuStringW.argtypes = [wintypes.HMENU, wintypes.UINT, wintypes.LPWSTR, ctypes.c_int, wintypes.UINT]
    labels = {}
    for pos in range(win32gui.GetMenuItemCount(menu)):
        label = ctypes.create_unicode_buffer(128)
        USER.GetMenuStringW(menu, pos, label, len(label), 0x400)
        labels[label.value] = pos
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


def test(root, binaries, west, east, chain_entry, destination):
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
    ini = root / "ProxyLane.ini"
    hooks = "HookTCP=1\nHookUDP=0\nBlockUDP=0\nHookChildProcess=0\ndnsOpt=1\nRedirectPrivateDNS=0\n"
    ini.write_text(f"[options]\nlastselected=Default\nlanguage=en-US\nInterfaceLanguage=en-US\n"
                   f"[proxy_Default]\nType=SOCKS5\nHost=127.0.0.1\nPort={west[0].getsockname()[1]}\n{hooks}"
                   f"[proxy_Other]\nType=SOCKS5\nHost=127.0.0.1\nPort={east[0].getsockname()[1]}\n{hooks}"
                   f"[proxy_Shared]\nType=SUBSCRIPTION\nRecentAppsId={profile_id}\n"
                   f"SubscriptionData={credentials}\n{hooks}"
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

    def launch(proxy, architecture=exe):
        return subprocess.Popen([str(architecture), "--auto", *proxy, "--run", sys.executable, "--", *arguments],
                                cwd=root, creationflags=subprocess.CREATE_NO_WINDOW)

    def fixed(node):
        return ["--fixed-profile", profile_id, "--subscription-id", sub_id, "--subscription-node", node]

    shell = win32com.client.Dispatch("WScript.Shell")
    link_path = root / "Probe.lnk"
    link = shell.CreateShortcut(str(link_path))
    link.TargetPath = sys.executable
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

    try:
        gui = None

        def start_unified():
            nonlocal gui
            gui = launch(["--follow-proxy"])

        route(start_unified, west)
        main = wait_for(lambda: next((w for w in windows(gui.pid) if settings_page(w)), None), "main window")
        USER.PostMessageW(main, 0x8000 + 100, 102, 0x203)  # Open the shortcut's resident GUI from its tray icon.
        wait_for(lambda: USER.IsWindowVisible(main), "unified window opened from tray")
        page = settings_page(main)
        panel = wait_for(lambda: child_control(main, 1140), "recent application panel")
        assert config().has_section("last_unified_proxy")
        route(lambda: drop(main, link_path), west)
        wait_for(lambda: any(s.startswith("recent_app_") for s in config().sections()), "recent entry")

        def binding_dialog(label):
            popup, menu, labels = app_menu(gui.pid, panel)
            menu_click(popup, menu, labels[label])
            return wait_for(lambda: named_window(gui.pid, "Fixed proxy"), "fixed proxy selector")

        picker = binding_dialog("Set fixed proxy…")
        select(picker, 100, "Shared")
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

        route(lambda: (launch(fixed(node_a)), launch(fixed(node_a))), west, count=2)
        fixed_a = next(pid for pid in instances_for(exe) if pid != gui.pid)
        route(lambda: launch(fixed(node_b), root / "ProxyLane.exe"), east)
        fixed_b = next(pid for pid in instances_for(exe) if pid not in (gui.pid, fixed_a))
        assert len(list(root.glob("core-runtime-fixed-*/vmess-session.json"))) == 2
        route(lambda: os.startfile(a_link), west)
        assert set(instances_for(exe)) == {gui.pid, fixed_a, fixed_b}
        print("PASS: two fixed nodes in one subscription have distinct real exits; a repeated request reused its owner", flush=True)

        picker = binding_dialog("Change fixed proxy…")
        assert text(USER.GetDlgItem(picker, 100)) == "Shared" and text(USER.GetDlgItem(picker, 101)) == node_a
        select(picker, 101, node_b)
        USER.PostMessageW(picker, 0x111, 1, USER.GetDlgItem(picker, 1))
        wait_for(lambda: not USER.IsWindow(picker), "route changed")
        route(lambda: drop(main, link_path), east)
        route(lambda: launch_from_picker(gui, panel, "Probe.lnk"), east)
        USER.PostMessageW(page, 0x111, 2, 0)
        wait_for(lambda: USER.IsWindowEnabled(USER.GetDlgItem(page, 1)), "unified instance stopped")
        route(lambda: USER.PostMessageW(win32gui.GetParent(panel), 0x8000 + 321, 0, 0), east)
        popup, menu, labels = app_menu(gui.pid, panel)
        menu_click(popup, menu, labels["Remove fixed proxy"])
        wait_for(lambda: not any(s.startswith("app_proxy_") for s in config().sections()), "binding removed")
        unified = create_link(gui.pid, panel, "Probe.lnk（Follow the unified proxy）.lnk")
        assert "--follow-proxy" in shell.CreateShortcut(str(unified)).Arguments
        route(lambda: os.startfile(unified), west)
        route(lambda: drop(main, a_link), west)
        fixed_main = wait_for(lambda: next((w for w in windows(fixed_b) if settings_page(w)), None), "fixed owner window")
        USER.PostMessageW(fixed_main, 0x8000 + 100, 102, 0x203)
        wait_for(lambda: USER.IsWindowVisible(fixed_main), "fixed owner opened from tray")
        route(lambda: drop(fixed_main, link_path), west)
        print("PASS: setting, changing and removing a binding update the menu and filename; old shortcut keeps its route", flush=True)

        stop_process(fixed_a)
        route(lambda: launch(fixed(node_b)), east)
        assert psutil.pid_exists(fixed_b)

        USER.PostMessageW(page, 0x111, 2, 0)
        wait_for(lambda: USER.IsWindowEnabled(USER.GetDlgItem(page, 1)), "unified instance stopped")
        select(page, 1022, "Other")
        USER.PostMessageW(page, 0x111, 1, USER.GetDlgItem(page, 1))
        wait_for(lambda: config()["last_unified_proxy"]["ProfileId"] ==
                 config().get("proxy_Other", "RecentAppsId", fallback=""), "last successful unified route")
        route(lambda: os.startfile(unified), east)
        stop_process(gui.pid)
        route(lambda: os.startfile(unified), east)
        assert psutil.pid_exists(fixed_b)
        print("PASS: unified link follows active proxy, restores last successful proxy on cold start, and leaves fixed instances separate", flush=True)

        route(lambda: launch(["--fixed-profile", chain_id]), east)
        assert east[0].getsockname() in chain_entry.targets, chain_entry.targets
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
    args = parser.parse_args()
    destination = ("198.51.100.12", 18080)
    with tempfile.TemporaryDirectory(prefix="pl-fixed-proxy-", ignore_cleanup_errors=True) as directory, \
            socket.socket() as west, socket.socket() as east:
        exits = []
        for endpoint in (west, east):
            endpoint.bind(("127.0.0.1", 0))
            endpoint.listen()
            observations = []
            Thread(target=serve, args=(endpoint, observations, destination), daemon=True).start()
            exits.append((endpoint, observations))
        with Fixture(b"SOCKS5", [east.getsockname()]) as chain_entry:
            test(Path(directory), args.bin.resolve(), *exits, chain_entry, destination)


if __name__ == "__main__":
    main()
