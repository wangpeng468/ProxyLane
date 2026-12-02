"""Exercise the shipping host and Mihomo with disposable local chain profiles."""
import argparse
import base64
import configparser
import ctypes
from ctypes import wintypes
from collections import Counter
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import shutil
import socket
from socketserver import BaseRequestHandler, ThreadingUDPServer
import subprocess
import sys
import tempfile
import time
import uuid
from threading import Thread

import psutil

from ExitWarningE2ETests import CALLBACK, USER, settings_page, text, wait_for, windows
from HookRebindE2ETests import KERNEL, attach, owned_pipe
from TimezoneTransportE2ETests import Fixture, Hop, free_port, receive


class Blob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.c_void_p)]


def dpapi(data, protect):
    source = ctypes.create_string_buffer(data)
    inp = Blob(len(data), ctypes.addressof(source))
    out = Blob()
    crypt = ctypes.windll.crypt32
    operation = crypt.CryptProtectData if protect else crypt.CryptUnprotectData
    assert operation(ctypes.byref(inp), None, None, None, None, 1, ctypes.byref(out))
    try:
        return ctypes.string_at(out.data, out.size)
    finally:
        ctypes.windll.kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        ctypes.windll.kernel32.LocalFree(out.data)


def subscribe_setting(identity, url, node):
    plain = json.dumps({"id": identity, "url": url, "selectedNode": node}).encode()
    return base64.b64encode(dpapi(plain, True)).decode()


def select(page, control_id, label):
    combo = USER.GetDlgItem(page, control_id)
    value = ctypes.create_unicode_buffer(label)
    assert USER.SendMessageW(combo, 0x14D, -1, ctypes.addressof(value)) >= 0, (control_id, label)
    USER.SendMessageW(page, 0x111, control_id | (1 << 16), combo)


def dialogs(owner):
    output = []
    for window in windows(owner):
        if not USER.IsWindowVisible(window):
            continue
        content = [text(window)]

        @CALLBACK
        def read(child, _):
            if USER.GetParent(child) == window:
                value = text(child)
                if value:
                    content.append(value)
            return True

        USER.EnumChildWindows(window, read, 0)
        output.append(content)
    return output


def fetch(endpoint, destination):
    port, credentials = endpoint
    user, secret = credentials["user"].encode(), credentials["pass"].encode()
    with socket.create_connection(("127.0.0.1", port), 4) as client:
        client.settimeout(5)
        client.sendall(b"\x05\x01\x02")
        assert receive(client, 2) == b"\x05\x02"
        client.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(secret)]) + secret)
        assert receive(client, 2) == b"\x01\x00"
        address, dest_port = destination
        client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(address) + dest_port.to_bytes(2, "big"))
        reply = receive(client, 4)
        if reply[1]:
            return False
        assert reply[3] == 1
        receive(client, 6)
        client.sendall(b"GET / HTTP/1.0\r\nHost: fixture.test\r\n\r\n")
        with client.makefile("rb") as response:
            return b"managed-chain-fixture" in response.read()


def encode_hops(*hops):
    return base64.b64encode(json.dumps(hops, ensure_ascii=False).encode()).decode()


def titled_window(pid, title):
    matches = []

    @CALLBACK
    def find(window, _):
        owner = wintypes.DWORD()
        USER.GetWindowThreadProcessId(window, ctypes.byref(owner))
        if owner.value == pid and text(window) == title and USER.IsWindowVisible(window):
            matches.append(window)
        return True

    USER.EnumWindows(find, 0)
    return matches[0] if matches else None


def rename_profile(settings, pid, name):
    USER.PostMessageW(settings, 0x111, 0x2436, 0)
    dialog = wait_for(lambda: titled_window(pid, "Rename Profile"), "rename dialog")
    field = wait_for(lambda: USER.GetDlgItem(dialog, 0x2472), "rename field")
    value = ctypes.create_unicode_buffer(name)
    USER.SendMessageW(field, 0xC, 0, ctypes.addressof(value))
    USER.PostMessageW(dialog, 0x111, 1, USER.GetDlgItem(dialog, 1))
    wait_for(lambda: not USER.IsWindow(dialog), "rename dialog dismissed")


def stop_proxy(settings, pipe=None):
    def connect():
        handle = KERNEL.CreateFileW(pipe, 0x12019b, 3, None, 3, 0x110000, None)
        return handle if handle != ctypes.c_void_p(-1).value else None

    client = wait_for(connect, "last client reaches the disposable PRC listener") if pipe else None
    try:
        # Leave the listener to finish its handoff without a later wake-up from the harness.
        send = USER.SendMessageTimeoutW
        send.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM,
                         wintypes.UINT, wintypes.UINT, ctypes.POINTER(ctypes.c_size_t)]
        send.restype = ctypes.c_ssize_t
        result = ctypes.c_size_t()
        assert send(settings, 0x111, 2, 0, 3, 5000, ctypes.byref(result)), "stopping the proxy left the UI blocked"
    finally:
        if client:
            KERNEL.CloseHandle(client)


@contextmanager
def vmess_inbound(core, next_hop):
    with tempfile.TemporaryDirectory(prefix="pl-vmess-fixture-") as directory:
        root = Path(directory)
        port, key = free_port(), str(uuid.uuid4())
        config = root / "config.json"
        config.write_text(json.dumps({
            "mode": "rule", "log-level": "info",
            "listeners": [{"name": "vmess-fixture", "type": "vmess", "listen": "127.0.0.1",
                           "port": port, "users": [{"username": "fixture", "uuid": key}]}],
            "rules": [f"AND,((IP-CIDR,{next_hop[0]}/32,no-resolve),(DST-PORT,{next_hop[1]})),DIRECT", "MATCH,REJECT"],
        }))
        log = root / "vmess.log"
        with log.open("wb") as output:
            server = subprocess.Popen([str(core), "-d", directory, "-f", str(config)],
                                      stdout=output, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW)
            try:
                def is_listening():
                    assert server.poll() is None, log.read_text(errors="replace")
                    try:
                        with socket.create_connection(("127.0.0.1", port), .25):
                            return True
                    except OSError:
                        return False

                wait_for(is_listening, "local VMess server")
                node = json.dumps({"remark": "VMess Fixture", "address": "127.0.0.1", "port": port,
                                   "uuid": key, "network": "tcp", "security": "auto", "tls": False})
                yield base64.b64encode(dpapi(node.encode(), True)).decode(), log
            finally:
                server.terminate()
                server.wait(10)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--products", type=Path, default=Path(__file__).resolve().parents[1] / "bin")
    parser.add_argument("--online", action="store_true", help="also verify TLS and download through the managed chain")
    parser.add_argument("--window-fixture", type=Path, help="also verify the real badge on an injected test window")
    parser.add_argument("--tun-fixture", type=Path, help="run with the isolated host built by build-tun-ui-fixture.ps1")
    args = parser.parse_args()
    online = args.online
    products = args.products.resolve()
    entry_name, exit_a, exit_b = "Exact [entry]+`", "Western exit", "Eastern exit"
    sub_id, group_id, other_group = "1" * 32, "2" * 32, "3" * 32
    refreshed = []
    lan = next((item.address for addresses in psutil.net_if_addrs().values() for item in addresses
                if item.family == socket.AF_INET and item.address.startswith(("192.168.", "10.", "172."))), None)
    assert lan, "an active private IPv4 address is needed for the injected-client test"

    class HttpFixture(BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps({"proxies": refreshed}).encode() if self.path == "/sub" else b"managed-chain-fixture"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    class UdpEcho(BaseRequestHandler):
        def handle(self):
            payload, relay = self.request
            relay.sendto(payload, self.client_address)

    latency_target = ("connectivitycheck.gstatic.com", 443)
    download_target = ("speed.cloudflare.com", 443)
    doh_target = ("8.8.8.8", 443)
    external = [latency_target, download_target, doh_target] if online else []
    doh_options = "dnsOpt=2\nDohUrl=https://dns.google/dns-query\nDohBootstrap=8.8.8.8\n" if online else "dnsOpt=1\n"
    with tempfile.TemporaryDirectory(prefix="pl-managed-chain-") as directory, \
            ThreadingHTTPServer(("127.0.0.1", 0), HttpFixture) as http, \
            ThreadingHTTPServer((lan, 0), HttpFixture) as target, \
            ThreadingUDPServer((lan, 0), UdpEcho) as udp, \
            Fixture(b"SOCKS5", [http.server_address, target.server_address]) as west, \
            Fixture(b"SOCKS5", [http.server_address, target.server_address] + external) as east, \
            Fixture(b"SOCKS5", [east.server_address]) as sub_entry, \
            Fixture(b"SOCKS5", [west.server_address]) as manual_entry, \
            Fixture(b"HTTP", [sub_entry.server_address]) as three_entry, \
            vmess_inbound(products / "core/mihomo.exe", east.server_address) as (vmess_setting, vmess_log):
        Thread(target=http.serve_forever, daemon=True).start()
        Thread(target=target.serve_forever, daemon=True).start()
        Thread(target=udp.serve_forever, daemon=True).start()
        root = Path(directory)
        for name in ("ProxyLane64.exe", "ProxyLaneHook32.dll", "ProxyLaneHook64.dll", "ProxyLaneMitm64.dll"):
            origin = args.tun_fixture if args.tun_fixture and name == "ProxyLane64.exe" else products / name
            shutil.copy2(origin, root / name)
        (root / "core").mkdir()
        shutil.copy2(products / "core/mihomo.exe", root / "core")
        (root / "subscriptions").mkdir()
        (root / "portable.flag").touch()

        def node(name, fixture, **fields):
            return {"name": name, "type": "socks5", "server": "127.0.0.1",
                    "port": fixture.server_address[1], **fields}

        entries = [node(entry_name, sub_entry, **{"dialer-proxy": "REJECT"}), node(exit_a, west), node(exit_b, east)]
        refreshed.extend(entries[:2])
        (root / "subscriptions" / (sub_id + ".yaml")).write_text(json.dumps({"proxies": entries}), encoding="utf-8")
        url = f"http://127.0.0.1:{http.server_port}/sub"
        credentials = subscribe_setting(sub_id, url, exit_a)
        ini = root / "ProxyLane.ini"
        ini.write_text(
            f"[options]\nlastselected=West\nlanguage=en-US\n"
            f"[chain_group_{group_id}]\nName=Home routes\nLast=West\n"
            f"[chain_group_{other_group}]\nName=Another group\n"
            f"[proxy_East Updated (copy)]\nType=CHAIN\nChainGroup={other_group}\nHop1=Entry\nHop2=ManualExit\n"
            f"[proxy_Entry]\nType=SOCKS5\nHost=127.0.0.1\nPort={manual_entry.server_address[1]}\n"
            f"[proxy_ManualExit]\nType=SOCKS5\nHost=127.0.0.1\nPort={east.server_address[1]}\n"
            f"[proxy_WestExit]\nType=SOCKS5\nHost=127.0.0.1\nPort={west.server_address[1]}\n"
            f"[proxy_Regular]\nType=SOCKS5\nHost=127.0.0.1\nPort={east.server_address[1]}\n"
            f"HookTCP=1\nHookUDP=0\nBlockUDP=0\n"
            f"[proxy_ThreeEntry]\nType=HTTP\nHost=127.0.0.1\nPort={three_entry.server_address[1]}\n"
            f"[proxy_VmessEntry]\nType=VMESS\nVmessData={vmess_setting}\n"
            f"[proxy_Legacy]\nType=CHAIN\nHop1=Entry\nHop2=ManualExit\n"
            f"[proxy_GeoUS]\nType=CHAIN\nChainGroup={group_id}\nHop1=Entry\nHop2=WestExit\n"
            f"TimezoneMode=1\nLanguageOverrideMode=1\n"
            f"[proxy_GeoCN]\nType=CHAIN\nChainGroup={group_id}\nHop1=Entry\nHop2=ManualExit\n"
            f"TimezoneMode=1\nLanguageOverrideMode=1\n"
            f"[proxy_Source]\nType=SUBSCRIPTION\nSubscriptionData={credentials}\n"
            f"[proxy_West]\nType=MIHOMO_CHAIN\nChainGroup={group_id}\n"
            f"ChainRouteV1={encode_hops(('Entry', ''), ('Source', exit_a))}\n"
            f"[proxy_ManualOut]\nType=MIHOMO_CHAIN\nChainGroup={group_id}\n"
            f"ChainRouteV1={encode_hops(('Source', entry_name), ('ManualExit', ''))}\n"
            f"[proxy_East]\nType=MIHOMO_CHAIN\nChainGroup={group_id}\n"
            f"{doh_options}"
            f"ChildFilter=never-match.exe\nTargetFilter=192.0.2.33\n"
            f"ChainRouteV1={encode_hops(('Source', entry_name), ('Source', exit_b))}\n"
            f"[proxy_Three]\nType=MIHOMO_CHAIN\nChainGroup={group_id}\n"
            f"ChainRouteV1={encode_hops(('ThreeEntry', ''), ('Source', entry_name), ('ManualExit', ''))}\n"
            f"[proxy_ManualVmess]\nType=MIHOMO_CHAIN\nChainGroup={group_id}\n"
            f"ChainRouteV1={encode_hops(('VmessEntry', ''), ('ManualExit', ''))}\n",
            encoding="utf-16",
        )
        session = root / "vmess-session.json"

        def core_stopped():
            try:
                return json.loads(session.read_text()).get("was_core_running") is False
            except (OSError, ValueError):
                return False

        def read_endpoint(profile):
            try:
                value = json.loads(session.read_text())
                if value["last_profile"] == profile and value["was_core_running"]:
                    return value["port"], json.loads(dpapi(base64.b64decode(value["creds_dpapi"]), False))
            except (OSError, ValueError, KeyError):
                return None

        process = subprocess.Popen([str(root / "ProxyLane64.exe"), "--profile", "West"], cwd=root,
                                   creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            main_window = wait_for(lambda: next((w for w in windows(process.pid) if settings_page(w)), None), "main window")
            settings = settings_page(main_window)
            def apps_page():
                apps = []

                @CALLBACK
                def find_apps(window, _):
                    if USER.GetDlgItem(window, 0x2415) and USER.GetDlgItem(window, 0x2416):
                        apps.append(window)
                    return True

                USER.EnumChildWindows(main_window, find_apps, 0)
                return apps[0] if apps else None

            apps = wait_for(apps_page, "applications quick controls")
            wait_for(lambda: text(USER.GetDlgItem(settings, 1022)) == "West", "chain editor loaded")
            USER.PostMessageW(settings, 0x111, 1, 0)

            def tun_warning():
                warning = next((w for w in windows(process.pid) if text(w) == "Third-party TUN detected"), None)
                if warning:
                    button = USER.GetDlgItem(warning, 6)
                    USER.PostMessageW(warning, 0x111 if button else 0x0400 + 102, 6, button or 0)
                return warning

            endpoint = wait_for(lambda: read_endpoint("West") if not tun_warning() else None,
                                "active core for manual → subscription")
            assert fetch(endpoint, http.server_address)
            assert manual_entry.targets == [west.server_address]
            assert west.targets == [http.server_address] and not east.targets
            assert text(USER.GetDlgItem(apps, 0x2415)) == "Home routes"

            select(apps, 0x2416, "ManualOut")
            manual_out = wait_for(lambda: read_endpoint("ManualOut"), "active core for subscription → manual")
            assert manual_out == endpoint and fetch(manual_out, http.server_address)
            assert sub_entry.targets == [east.server_address] and east.targets == [http.server_address]

            select(apps, 0x2416, "East")
            second = wait_for(lambda: read_endpoint("East"), "active core for same-subscription chain")
            assert second == endpoint, "hot switch must keep the authenticated SOCKS endpoint"
            assert fetch(second, http.server_address)
            assert sub_entry.targets == [east.server_address] * 2 and east.targets == [http.server_address] * 2
            assert len(west.targets) == 1, "traffic reached the previous exit"
            print("PASS: grouped chain selection, exact node name, inherited dialer replacement, same-subscription chain and hot switch")

            select(settings, 1022, "East")
            test_button = USER.GetDlgItem(settings, 1008)
            USER.SendMessageW(settings, 0x111, 1008, test_button)
            wait_for(lambda: text(test_button) == "Test Connection", "chain test finished")
            assert east.targets[-1] == latency_target and sub_entry.targets[2:] and all(
                destination == east.server_address for destination in sub_entry.targets[2:]), (
                sub_entry.targets, east.targets, text(USER.GetDlgItem(settings, 1017)))
            assert not list((root / "core-runtime").glob("probe_*")), "test core files were left behind"
            if online:
                assert text(USER.GetDlgItem(settings, 1017)).startswith("Full chain connected"), text(USER.GetDlgItem(settings, 1017))
            print("PASS: application chain connection test sends HTTPS through both hops")

            select(settings, 1022, "Source")
            assert text(test_button) == "Test Connection" and USER.IsWindowEnabled(test_button), dialogs(process.pid)
            USER.SendMessageW(settings, 0x111, 1008, test_button)
            wait_for(lambda: text(test_button) == "Test Connection", "test finished")
            assert latency_target in west.targets, (west.targets, east.targets,
                text(USER.GetDlgItem(settings, 1017)))
            assert not list((root / "core-runtime").glob("probe_*")), "test core files were left behind"
            assert read_endpoint("East") == second and fetch(second, http.server_address)
            assert east.targets.count(http.server_address) == 3 and east.targets[-1] == http.server_address
            print("PASS: testing a single subscription node leaves the active chain untouched")

            select(apps, 0x2416, "Three")
            assert wait_for(lambda: read_endpoint("Three"), "three-hop chain active") == second
            assert fetch(second, http.server_address)
            assert three_entry.targets == [sub_entry.server_address]
            assert sub_entry.targets[-1] == east.server_address and east.targets[-1] == http.server_address
            print("PASS: three-hop chain forwards through HTTP CONNECT, subscription and manual SOCKS5")
            select(apps, 0x2416, "ManualVmess")
            assert wait_for(lambda: read_endpoint("ManualVmess"), "manual VMess chain active") == second
            assert fetch(second, http.server_address), vmess_log.read_text(errors="replace")
            assert east.targets[-1] == http.server_address
            assert f"127.0.0.1:{east.server_address[1]}" in vmess_log.read_text(errors="replace")
            print("PASS: manual VMess and SOCKS5 form a working two-hop chain")

            select(apps, 0x2416, "ManualOut")
            assert wait_for(lambda: read_endpoint("ManualOut"), "chain using a manually configured exit") == second
            select(settings, 1022, "ManualExit")
            port_edit = USER.GetDlgItem(settings, 1002)
            save_only = USER.GetDlgItem(settings, 1151)

            def save_exit_port(port):
                value = ctypes.create_unicode_buffer(str(port))
                USER.SendMessageW(port_edit, 0xC, 0, ctypes.addressof(value))
                wait_for(lambda: USER.IsWindowEnabled(save_only), "source edit can be saved")
                USER.SendMessageW(settings, 0x111, 1151, save_only)
                disk = configparser.ConfigParser(interpolation=None)
                disk.read(ini, encoding="utf-16")
                assert disk["proxy_ManualExit"].getint("Port") == port

            save_exit_port(9)
            assert read_endpoint("ManualOut") == second and fetch(second, http.server_address)
            save_exit_port(east.server_address[1])
            print("PASS: saving a source edit does not alter the active chain")
            select(apps, 0x2416, "East")
            assert wait_for(lambda: read_endpoint("East"), "return to East") == second

            select(settings, 1022, "Entry")
            rename_profile(settings, process.pid, "Manual Entry")
            wait_for(lambda: text(USER.GetDlgItem(settings, 1022)) == "Manual Entry", "manual source renamed")
            select(settings, 1022, "Source")
            rename_profile(settings, process.pid, "New]Source")
            wait_for(lambda: text(USER.GetDlgItem(settings, 1022)) == "New]Source", "subscription source renamed")
            select(settings, 1022, "West")
            rename_profile(settings, process.pid, "West Updated")
            wait_for(lambda: text(USER.GetDlgItem(settings, 1022)) == "West Updated", "startup selection renamed")
            select(settings, 1022, "East")
            rename_profile(settings, process.pid, "East Updated")
            assert wait_for(lambda: read_endpoint("East Updated"), "active core profile rename") == second
            saved = configparser.ConfigParser(interpolation=None)
            saved.read(ini, encoding="utf-16")
            assert saved["proxy_Legacy"]["Hop1"] == "Manual Entry" and "proxy_Entry" not in saved
            assert saved["proxy_New~PLc~5DSource"]["SubscriptionData"] == credentials and "proxy_Source" not in saved
            assert saved["options"]["lastselected"] == "West Updated"
            assert saved[f"chain_group_{group_id}"]["Last"] == "East Updated"
            assert json.loads(base64.b64decode(saved["proxy_East Updated"]["ChainRouteV1"])) == [
                ["New]Source", entry_name], ["New]Source", exit_b]]
            assert fetch(second, http.server_address)
            print("PASS: renaming the active chain and both types of source preserves live routing and saved references")

            profile_combo = USER.GetDlgItem(settings, 1022)
            USER.SendMessageW(settings, 0x111, 1022 | (7 << 16), profile_combo)
            occupied = ctypes.create_unicode_buffer("East Updated (copy)")
            assert USER.SendMessageW(profile_combo, 0x158, -1, ctypes.addressof(occupied)) == -1
            USER.PostMessageW(settings, 0x111, 0x2437, 0)
            wait_for(lambda: text(profile_combo) == "East Updated (copy) 2", "copy uses a globally unused name")
            saved.read(ini, encoding="utf-16")
            assert saved["proxy_East Updated (copy)"]["ChainGroup"] == other_group
            original, copied = saved["proxy_East Updated"], saved["proxy_East Updated (copy) 2"]
            for field in ("ChainGroup", "ChainRouteV1", "ChildFilter", "TargetFilter", "dnsOpt"):
                assert copied[field] == original[field]
            assert "RecentAppsId" not in copied and read_endpoint("East Updated") == second
            print("PASS: copying a chain retains its settings, avoids hidden name collisions and leaves the active route unchanged")

            core = wait_for(lambda: next((p for p in psutil.Process(process.pid).children()
                                         if p.name().lower() == "mihomo.exe"), None), "active Mihomo instance")
            core.kill()
            core.wait(10)

            def recovered():
                try:
                    return fetch(second, http.server_address)
                except (OSError, EOFError):
                    return False

            wait_for(recovered, "core recovers the renamed chain at its prior endpoint")
            assert read_endpoint("East Updated") == second and east.targets[-1] == http.server_address
            print("PASS: forced Mihomo exit recovers the same chain and authenticated endpoint")

            if args.tun_fixture:
                core = wait_for(lambda: next((p for p in psutil.Process(process.pid).children()
                                             if p.name().lower() == "mihomo.exe"), None), "recovered Mihomo instance")
                combo = USER.GetDlgItem(apps, 0x2416)
                candidate = ctypes.create_unicode_buffer("West Updated")
                assert USER.SendMessageW(combo, 0x14D, -1, ctypes.addressof(candidate)) >= 0
                core.suspend()
                try:
                    USER.PostMessageW(apps, 0x111, 0x2416 | (1 << 16), combo)
                    warning = wait_for(lambda: titled_window(process.pid, "Cannot Enable Profile"),
                                       "Mihomo reload timeout reported")
                    assert any("Timed out or failed reading mihomo controller API response" in line
                               for dialog in dialogs(process.pid) for line in dialog)
                    assert not core.is_running(), "the core with an incomplete reload must be stopped"
                    previous_exit_requests = len(east.targets)
                    assert read_endpoint("East Updated") == second and fetch(second, http.server_address)
                    assert len(east.targets) == previous_exit_requests + 1
                    USER.PostMessageW(warning, 0x10, 0, 0)
                    wait_for(lambda: not USER.IsWindow(warning), "reload timeout acknowledged")
                finally:
                    if core.is_running():
                        core.resume()
                print("PASS: real Mihomo reload timeout restarts the previous route at the same endpoint")

                marker = root / "tun-fixture-active"
                original_pipe = owned_pipe(process.pid)
                marker.touch()
                USER.PostMessageW(settings, 0x8000 + 317, 0, 1)
                wait_for(lambda: titled_window(process.pid, "Third-party TUN detected"),
                         "TUN appears and host requests restart")
                assert not owned_pipe(process.pid), "listener stops while TUN confirmation is open"
                wait_for(tun_warning, "accept TUN restart")
                assert wait_for(lambda: read_endpoint("East Updated"), "restored chain under TUN") == second
                registered = wait_for(lambda: owned_pipe(process.pid), "new listener after TUN appears")
                assert registered == original_pipe and fetch(second, http.server_address)
                marker.unlink()
                USER.PostMessageW(settings, 0x8000 + 317, 0, 1)
                wait_for(lambda: any("active proxy node has recovered" in line
                                    for dialog in dialogs(process.pid) for line in dialog), "TUN removal completes recovery")
                wait_for(recovered, "route remains usable after TUN removal")
                assert read_endpoint("East Updated") == second
                print("PASS: changing the TUN adapter restores the active chain and authenticated endpoint")

            select(settings, 1022, "New]Source")
            if online:
                with socket.socket():  # Keep Winsock initialized while the DLL runs on this test thread.
                    dll = ctypes.WinDLL(str(products / "ProxyLaneHook64.dll"))
                    measure = dll.MeasureProxyChainHttps
                    measure.argtypes = [ctypes.POINTER(Hop), ctypes.c_int, wintypes.BOOL, wintypes.HANDLE,
                                        ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.BOOL)]
                    measure.restype = wintypes.BOOL
                    port, credentials = second
                    proxy = Hop(protocol=b"SOCKS5", host=b"127.0.0.1", port=port,
                                user=credentials["user"].encode(), password=credentials["pass"].encode())
                    elapsed, total, limited = wintypes.DWORD(), wintypes.DWORD(), wintypes.BOOL()
                    for _ in range(3):
                        if measure(ctypes.byref(proxy), 1, True, None, ctypes.byref(elapsed),
                                   ctypes.byref(total), ctypes.byref(limited)) and total.value == 8 * 1024 * 1024:
                            break
                    assert total.value == 8 * 1024 * 1024 and east.targets[-1] == download_target, (
                        total.value, elapsed.value, Counter(east.targets))
                    assert sub_entry.targets[-1] == east.server_address
                    print(f"PASS: real download traversed both Mihomo hops, {total.value} bytes in {elapsed.value} ms")

            client_code = r"""
import socket, sys
for action in sys.stdin:
    try:
        if action.strip() in ('dns', 'dns-udp'):
            q = bytes.fromhex('bb0101000001000000000000') + b'\x07example\x03org\x00\x00\x01\x00\x01'
            destination = ('8.8.4.4', 53)
            if action.strip() == 'dns-udp':
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    try:
                        s.sendto(q, destination)
                        print(0, flush=True)
                    except OSError as error:
                        print(int(error.winerror == 10013), flush=True)
            else:
                with socket.create_connection(destination, 5) as s:
                    s.settimeout(15)
                    s.sendall(len(q).to_bytes(2, 'big') + q)
                    with s.makefile('rb') as response:
                        reply = response.read(int.from_bytes(response.read(2), 'big'))
                        print(int(len(reply) >= 12 and reply[:2] == q[:2] and reply[3] & 15 == 0
                                  and int.from_bytes(reply[6:8], 'big') > 0), flush=True)
            continue
        if action.strip() == 'udp':
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(2)
                s.sendto(b'udp-echo', (sys.argv[1], int(sys.argv[3])))
                print(int(s.recv(8) == b'udp-echo'), flush=True)
            continue
        with socket.create_connection((sys.argv[1], int(sys.argv[2])), 2) as s:
            s.settimeout(2)
            s.sendall(b'GET / HTTP/1.0\r\nHost: fixture.test\r\n\r\n')
            with s.makefile('rb') as stream:
                print(int(b'managed-chain-fixture' in stream.read()), flush=True)
    except OSError:
        print(0, flush=True)
"""
            def start_client():
                return subprocess.Popen([sys._base_executable, "-u", "-c", client_code, lan, str(target.server_port),
                                         str(udp.server_address[1])],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                        creationflags=subprocess.CREATE_NO_WINDOW)

            client = start_client()
            def request_client(action):
                client.stdin.write(action + "\n")
                client.stdin.flush()
                return client.stdout.readline().strip()

            try:
                assert request_client("udp") == "1", "UDP fixture is reachable before attachment"
                attach(root, 64, client.pid, wait_for(lambda: owned_pipe(process.pid), "owned control pipe"))

                def client_through_exit():
                    count = east.targets.count(target.server_address)
                    return request_client("tcp") == "1" and east.targets.count(target.server_address) > count

                wait_for(client_through_exit, "injected application reaches the target through last hop")
                assert request_client("udp") == "0", "injected application must block non-loopback UDP"
                print("PASS: actual injected application sends TCP through the complete chain and blocks non-loopback UDP")
                if online:
                    assert request_client("dns-udp") == "1"
                    assert request_client("dns") == "1", (sub_entry.targets[-5:], east.targets[-5:])
                    assert sub_entry.targets[-1] == east.server_address and east.targets[-1] == doh_target
                    assert all(port != 53 for _, port in east.targets)
                    print("PASS: TCP DNS uses DoH HTTPS through both hops and UDP port 53 is blocked")
            finally:
                client.terminate()
                client.wait(10)

            if args.window_fixture:
                window_client = subprocess.Popen([str(args.window_fixture.resolve())],
                                                 creationflags=subprocess.CREATE_NO_WINDOW)
                try:
                    attach(root, 64, window_client.pid, owned_pipe(process.pid))
                    badge = wait_for(lambda: titled_window(process.pid, "ProxyLaneBadge"), "proxied window badge")
                    USER.PostMessageW(badge, 0x0201, 1, 0)
                    tip = wait_for(lambda: titled_window(process.pid, "ProxyLaneBadgeTip"), "pinned chain details")
                    time.sleep(0.4)
                    assert USER.IsWindowVisible(tip), "tip must remain visible independently of hover polling"
                    cursor, bounds = wintypes.POINT(), wintypes.RECT()
                    assert USER.GetCursorPos(ctypes.byref(cursor)) and USER.GetWindowRect(badge, ctypes.byref(bounds))
                    try:
                        USER.SetCursorPos((bounds.left + bounds.right) // 2, (bounds.top + bounds.bottom) // 2)
                        USER.PostMessageW(badge, 0x0201, 1, 0)
                        wait_for(lambda: not USER.IsWindowVisible(tip), "close the pinned card under the cursor")
                        time.sleep(0.3)
                        assert not USER.IsWindowVisible(tip), "hover must not immediately reopen the closed card"
                    finally:
                        USER.SetCursorPos(cursor.x, cursor.y)
                    USER.PostMessageW(badge, 0x0201, 1, 0)
                    wait_for(lambda: USER.IsWindowVisible(tip), "repin chain details")
                finally:
                    window_client.terminate()
                    window_client.wait(10)
                wait_for(lambda: not USER.IsWindowVisible(tip), "fixed details clear when the target closes")
                print("PASS: real proxy badge pins on click, unpins on second click and clears on window exit")

            exit_count = len(east.targets)
            USER.PostMessageW(settings, 0x111, 0x2462, 0)
            wait_for(core_stopped, "missing exit stops active core")
            try:
                assert not fetch(second, http.server_address)
            except (OSError, EOFError):
                pass
            assert len(east.targets) == exit_count, "removed exit still received new traffic"
            print("PASS: refresh removes the configured exit and rejects new connections")

            navigation = USER.GetParent(settings)
            sidebar = USER.GetDlgItem(navigation, 0x1009)
            replace = USER.GetDlgItem(navigation, 0x100B)
            retry = USER.GetDlgItem(navigation, 0x100C)
            wait_for(lambda: USER.IsWindowVisible(replace) and USER.IsWindowVisible(retry), "chain recovery buttons")
            time.sleep(3.4)
            assert USER.IsWindowVisible(retry) and "Eastern exit" in text(sidebar) and "unavailable" in text(sidebar)

            USER.PostMessageW(navigation, 0x111, 0x100B, replace)
            wait_for(lambda: USER.IsWindowVisible(settings) and text(USER.GetDlgItem(settings, 1022)) == "East Updated",
                     "repair opens the unavailable running profile")
            picker = wait_for(lambda: titled_window(process.pid, "Replace chain node"), "filtered replacement picker")
            USER.PostMessageW(picker, 0x111, 2, USER.GetDlgItem(picker, 2))
            wait_for(lambda: not USER.IsWindow(picker), "replacement picker dismissed")
            select(settings, 1022, "New]Source")
            refreshed[:] = entries
            USER.PostMessageW(settings, 0x111, 0x2462, 0)
            cache = root / "subscriptions" / f"{sub_id}.yaml"
            wait_for(lambda: exit_b in cache.read_text(encoding="utf-8"), "subscription restores the configured exit")
            assert USER.IsWindowVisible(retry), "restoring the subscription must leave recovery under user control"
            USER.PostMessageW(navigation, 0x111, 0x100C, retry)
            restored = wait_for(lambda: read_endpoint("East Updated"), "retry restores the same profile")
            assert fetch(restored, http.server_address)
            wait_for(lambda: not USER.IsWindowVisible(retry), "recovery controls hide after success")
            print("PASS: sidebar keeps the missing exit visible, opens its profile for replacement and retries the recovered chain")

            if args.tun_fixture:
                for country, zone, exit_fixture in (("US", "America/New_York", west), ("CN", "Asia/Shanghai", east)):
                    geography = {"success": True, "ip": "192.0.2.1", "country_code": country, "timezone": {"id": zone}}
                    (root / f"geo-primary-{exit_fixture.server_address[1]}.json").write_text(json.dumps(geography))
                timezone_status = USER.GetDlgItem(apps, 0x2427)
                language_status = USER.GetDlgItem(apps, 0x2430)
                select(apps, 0x2416, "GeoUS")
                wait_for(lambda: "America/New_York" in text(timezone_status) and
                         "English (US)" in text(language_status), "US exit timezone and language")

                requests = root / "geo-requests.txt"
                old_size = requests.stat().st_size
                delay = root / "geo-delay.txt"
                delay.write_text("2000")
                USER.SendMessageW(apps, 0x111, 0x242A, USER.GetDlgItem(apps, 0x242A))
                wait_for(lambda: requests.stat().st_size > old_size, "old exit lookup in flight")
                time.sleep(0.12)
                delay.unlink()
                select(apps, 0x2416, "GeoCN")
                wait_for(lambda: "Asia/Shanghai" in text(timezone_status) and
                         "(automatic)" in text(language_status) and "English" not in text(language_status),
                         "new exit supersedes stale US geography")

                select(apps, 0x2428, "Set timezone manually")
                wait_for(lambda: "(manual)" in text(timezone_status), "manual timezone mode")
                select(apps, 0x2428, "Off")
                select(apps, 0x2431, "Off")
                assert "system default" in text(timezone_status) and "System default" in text(language_status)
                print("PASS: US and CN exit fixtures drive timezone and language, stale reply is ignored, manual and off stay available")

            stop_proxy(settings)
            select(settings, 1022, "Regular")
            USER.PostMessageW(settings, 0x111, 1, 0)
            pipe = wait_for(lambda: owned_pipe(process.pid) if not tun_warning() else None, "ordinary profile listener")
            client = start_client()
            try:
                attach(root, 64, client.pid, pipe)
                wait_for(client_through_exit, "ordinary application is hooked")
                assert request_client("udp") == "1"
                select(settings, 1022, "GeoUS")

                def expect_blocked():
                    notice = wait_for(lambda: titled_window(process.pid, "Cannot Apply Settings"), "restart warning")
                    wait_for(lambda: any("Attached processes" in line for dialog in dialogs(process.pid) for line in dialog),
                             "restart warning explains the old UDP settings")
                    USER.PostMessageW(notice, 0x10, 0, 0)
                    wait_for(lambda: not USER.IsWindow(notice), "restart warning acknowledged")

                USER.PostMessageW(settings, 0x111, 1052, 0)
                expect_blocked()
                wait_for(lambda: any("Profile saved. The running proxy could not be switched." in line
                                     for dialog in dialogs(process.pid) for line in dialog),
                         "failed application is distinguished from saving")
                assert owned_pipe(process.pid) == pipe, "ordinary profile must stay active on rejected switch"
                stop_proxy(settings, pipe)
                USER.PostMessageW(settings, 0x111, 1, 0)
                expect_blocked()
                assert not owned_pipe(process.pid), "stopping first must not bypass the restart guard"
            finally:
                client.terminate()
                client.wait(10)
            USER.PostMessageW(settings, 0x111, 1, 0)
            pipe = wait_for(lambda: owned_pipe(process.pid) if not tun_warning() else None,
                            "chain starts once the old client closes")
            client = start_client()
            try:
                attach(root, 64, client.pid, pipe)
                def native_route():
                    count = west.targets.count(target.server_address)
                    return request_client("tcp") == "1" and west.targets.count(target.server_address) > count
                wait_for(native_route, "legacy native route receives traffic")
                assert manual_entry.targets[-1] == west.server_address and request_client("udp") == "0"
            finally:
                client.terminate()
                client.wait(10)
            print("PASS: ordinary-to-chain restart guard covers hot switch and Stop/Start with old UDP settings")
            print("PASS: proxy stop completes while the control pipe is accepting and disconnecting clients")
        except Exception:
            print(f"Host exit={process.poll()}, dialogs={dialogs(process.pid)!r}")
            raise
        finally:
            children = psutil.Process(process.pid).children() if process.poll() is None else []
            process.terminate()
            process.wait(10)
            psutil.wait_procs(children, timeout=5)
            http.shutdown()
            target.shutdown()
            udp.shutdown()


if __name__ == "__main__":
    main()
