"""Run with 64-bit Python after a Release build. --online also relays public HTTPS."""
import argparse
import ctypes as c
import json
from pathlib import Path
import select
import socket
import socketserver
import subprocess
import sys
import tempfile
from urllib.request import ProxyHandler, Request, build_opener
from threading import Thread
from time import monotonic, sleep


class Hop(c.Structure):
    _pack_ = 1
    _fields_ = [
        ("name", c.c_char * 128), ("protocol", c.c_char * 32),
        ("host", c.c_char * 128), ("port", c.c_int),
        ("user", c.c_char * 128), ("password", c.c_char * 128),
        ("transport", c.c_uint32), ("psk", c.c_char * 256),
        ("ssh_auth", c.c_uint32), ("ssh_key", c.c_char * 1024),
        ("ssh_digest", c.c_char * 65), ("doh", c.c_uint32),
        ("doh_url", c.c_char * 1024), ("doh_ips", c.c_char * 512),
        ("block_ipv6", c.c_int),
    ]


def receive(sock, size):
    data = bytearray()
    while len(data) < size:
        piece = sock.recv(size - len(data))
        if not piece:
            raise EOFError
        data.extend(piece)
    return bytes(data)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Proxy(socketserver.BaseRequestHandler):
    def handle(self):
        client = self.request
        client.settimeout(5)
        try:
            if self.server.protocol == b"SOCKS5":
                version, methods = receive(client, 2)
                assert version == 5 and 0 in receive(client, methods)
                client.sendall(b"\x05\x00")
                assert receive(client, 3) == b"\x05\x01\x00"
                atyp = receive(client, 1)[0]
                host = (socket.inet_ntoa(receive(client, 4)) if atyp == 1
                        else receive(client, receive(client, 1)[0]).decode("ascii"))
                port = int.from_bytes(receive(client, 2), "big")
                ok = b"\x05\x00\x00\x01" + bytes(6)
            else:
                header = bytearray()
                while not header.endswith(b"\r\n\r\n"):
                    header.extend(receive(client, 1))
                verb, target, _ = header.split(b"\r\n", 1)[0].split(b" ")
                assert verb == b"CONNECT"
                host, port = target.decode("ascii").rsplit(":", 1)
                port = int(port)
                ok = b"HTTP/1.1 200 OK\r\n\r\n"
            self.server.targets.append((host, port))
            if (host, port) not in self.server.allowed:
                return
            if self.server.before_forward:
                self.server.before_forward(host, port)
            with socket.create_connection((host, port), timeout=4) as peer:
                client.sendall(ok)
                while True:
                    ready, _, _ = select.select([client, peer], [], [], 5)
                    if not ready:
                        return
                    for src in ready:
                        data = src.recv(32768)
                        if not data:
                            return
                        (peer if src is client else client).sendall(data)
        except (OSError, EOFError):
            return


class Fixture(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, protocol, allowed=()):
        super().__init__(("127.0.0.1", 0), Proxy)
        self.protocol = protocol
        self.allowed = allowed
        self.targets = []
        self.before_forward = None

    def __enter__(self):
        Thread(target=self.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *args):
        self.shutdown()
        self.server_close()

    def hop(self):
        return Hop(protocol=self.protocol, host=b"127.0.0.1", port=self.server_address[1])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--online", action="store_true")
    parser.add_argument("--ssh", action="store_true", help="also use the Paramiko SSH forwarding fixture")
    parser.add_argument("--mihomo", type=Path, help="also switch between two local Mihomo exits")
    parser.add_argument("--gonc", type=Path, help="also use a local gonc TLS-PSK SOCKS5 proxy")
    parser.add_argument("--bin", type=Path, default=Path(__file__).resolve().parents[1] / "bin")
    args = parser.parse_args()
    dll = c.WinDLL(str(args.bin.resolve() / "ProxyLaneHook64.dll"))
    query = dll.QueryTimezoneHttps
    query.argtypes = [c.POINTER(Hop), c.c_int, c.c_uint32, c.c_uint32, c.c_void_p,
                      c.c_uint32, c.POINTER(c.c_uint32)]
    query.restype = c.c_int

    def probe(hops, source=0):
        body = c.create_string_buffer(16384)
        length = c.c_uint32()
        start = monotonic()
        ok = query((Hop * len(hops))(*hops), len(hops), source, 4000,
                   body, len(body), c.byref(length))
        assert monotonic() - start < 4.8
        assert bool(length.value) == bool(ok)
        return json.loads(body.raw[:length.value]) if ok else None

    for protocol in (b"SOCKS5", b"HTTP11"):
        with Fixture(protocol) as blocked:
            assert probe([blocked.hop()]) is None
            assert probe([blocked.hop()], 1) is None
            assert blocked.targets == [("ipwho.is", 443), ("ipinfo.io", 443)]
    with Fixture(b"HTTP11") as last:
        with Fixture(b"SOCKS5", [last.server_address]) as first:
            assert probe([first.hop(), last.hop()]) is None
            assert first.targets == [last.server_address]
            assert last.targets == [("ipwho.is", 443)]
    print("PASS: SOCKS5, HTTP and chained route receive expected destinations and fail closed")

    if args.online:
        for protocol in (b"SOCKS5", b"HTTP11"):
            with Fixture(protocol, [("ipinfo.io", 443)]) as route:
                data = probe([route.hop()], 1)
                assert data and data.get("timezone"), protocol
                assert route.targets == [("ipinfo.io", 443)]
        with Fixture(b"HTTP11", [("ipinfo.io", 443)]) as last:
            with Fixture(b"SOCKS5", [last.server_address]) as first:
                data = probe([first.hop(), last.hop()], 1)
                assert data and data.get("timezone"), "two-hop HTTPS tunnel"
                assert first.targets == [last.server_address]
                assert last.targets == [("ipinfo.io", 443)]
        print("PASS: authenticated public HTTPS via SOCKS5, HTTP and a two-hop route")

    if args.ssh:
        assert Path(sys.executable).with_name("ProxyLaneSsh64.dll").is_file(), "SSH backend must be beside the Python executable"
        with tempfile.TemporaryDirectory(prefix="pl-timezone-ssh-") as directory:
            config = Path(directory) / "server.json"
            server = subprocess.Popen([sys.executable, str(Path(__file__).with_name("ssh_test_servers.py")), str(config)],
                                      creationflags=subprocess.CREATE_NO_WINDOW)
            try:
                deadline = monotonic() + 10
                while not config.exists() or not config.stat().st_size:
                    assert server.poll() is None and monotonic() < deadline, "SSH fixture startup"
                    sleep(0.05)
                details = json.loads(config.read_text())
                hop = Hop(protocol=b"SSH", host=b"127.0.0.1", port=details["a"], user=b"test-user",
                          password=b"test-password", psk=details["fingerprint"].encode("ascii"))
                answer = probe([hop], 1)
                with socket.create_connection(("127.0.0.1", details["control"]), timeout=2) as control:
                    control.sendall(b"status\n")
                    stats = json.loads(control.makefile("rb").readline())
                assert stats["auth_a"] >= 1 and stats["channels_a"] >= 1, stats
                assert answer and answer.get("timezone"), "authenticated HTTPS through SSH direct-tcpip"
                print("PASS: authenticated public HTTPS via SSH direct-tcpip")
            finally:
                server.terminate()
                server.wait(timeout=5)

    if args.mihomo:
        allowed = [("ipinfo.io", 443)]
        with (Fixture(b"SOCKS5", allowed) as first, Fixture(b"SOCKS5", allowed) as second,
              tempfile.TemporaryDirectory(prefix="pl-timezone-mihomo-") as directory):
            socks, api = free_port(), free_port()
            config = Path(directory) / "config.yaml"
            config.write_text(json.dumps({
                "socks-port": socks, "bind-address": "127.0.0.1", "allow-lan": False,
                "external-controller": f"127.0.0.1:{api}", "mode": "rule",
                "proxies": [{"name": name, "type": "socks5", "server": "127.0.0.1", "port": route.server_address[1]}
                            for name, route in zip(("A", "B"), (first, second))],
                "proxy-groups": [{"name": "PL-SELECT", "type": "select", "proxies": ["A", "B"]}],
                "rules": ["MATCH,PL-SELECT"], "profile": {"store-selected": False},
            }), encoding="utf-8")
            core = subprocess.Popen([str(args.mihomo.resolve()), "-d", directory, "-f", str(config)],
                                    creationflags=subprocess.CREATE_NO_WINDOW, stdout=subprocess.DEVNULL)
            controller = build_opener(ProxyHandler({}))
            group = f"http://127.0.0.1:{api}/proxies/PL-SELECT"
            try:
                deadline = monotonic() + 8
                while True:
                    try:
                        with controller.open(group, timeout=1):
                            break
                    except OSError:
                        assert core.poll() is None and monotonic() < deadline, "Mihomo fixture startup"
                        sleep(0.05)
                hop = Hop(protocol=b"SOCKS5", host=b"127.0.0.1", port=socks)
                for name, counts in (("A", (1, 0)), ("B", (1, 1))):
                    request = Request(group, method="PUT", data=json.dumps({"name": name}).encode(),
                                      headers={"Content-Type": "application/json"})
                    with controller.open(request, timeout=2) as reply:
                        assert reply.status == 204
                    assert probe([hop], 1).get("timezone")
                    assert (len(first.targets), len(second.targets)) == counts
                print("PASS: HTTPS follows the selected Mihomo exit after switching")
            finally:
                core.terminate()
                core.wait(timeout=5)

    if args.gonc:
        assert Path(sys.executable).with_name("ProxyLaneSecureTransport64.dll").is_file(), "TLS-PSK backend must be beside the Python executable"
        port = free_port()
        server = subprocess.Popen([str(args.gonc.resolve()), "-e", ":s5s", "-l", "-k", "-psk", "123",
                                   "-tls", "127.0.0.1", str(port)], creationflags=subprocess.CREATE_NO_WINDOW,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            sleep(0.5)
            assert server.poll() is None, "gonc fixture startup"
            hop = Hop(protocol=b"SOCKS5", host=b"127.0.0.1", port=port, transport=1, psk=b"wrong-psk")
            assert probe([hop], 1) is None, "TLS-PSK must reject incorrect authentication"
            hop.psk = b"123"
            answer = probe([hop], 1)
            assert answer and answer.get("timezone"), "authenticated public HTTPS through gonc TLS-PSK"
            print("PASS: authenticated public HTTPS via gonc TLS-PSK and wrong-key rejection")
        finally:
            server.terminate()
            server.wait(timeout=5)


if __name__ == "__main__":
    main()
