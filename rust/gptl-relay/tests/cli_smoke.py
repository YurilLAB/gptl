"""Exercise the shipped CLI programs together on Linux loopback."""

import http.client
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import ExitStack, contextmanager
from pathlib import Path

BIN = Path("target/debug").resolve()
CONFIG = Path(__file__).resolve().parents[1] / "secure-relay.example.toml"
ENV = {k: v for k, v in os.environ.items() if not k.startswith("GPTL_")}
ENV.update(NO_COLOR="1", RUST_LOG="info", TOKIO_WORKER_THREADS="2")
WAIT = 15


@contextmanager
def listening(directory, binary, arguments, readiness, **overrides):
    """Use each process's bound address so concurrent runs need no port reservation."""
    log = directory / f"{binary}.log"
    with log.open("wb") as output:
        process = subprocess.Popen(
            [BIN / binary, *arguments], cwd=directory, env={**ENV, **overrides},
            stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + WAIT
            while process.poll() is None and time.monotonic() < deadline:
                line = log.read_text(errors="replace")
                match = re.search(re.escape(readiness) + r" (127\.0\.0\.1):([1-9]\d*)\s", line)
                if match:
                    yield process, (match[1], int(match[2]))
                    return
                time.sleep(0.025)
            raise RuntimeError(f"{binary} failed to start\n{log.read_text(errors='replace')}")
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def descriptor(directory, address):
    data = subprocess.check_output(
        [BIN / "gptl-node", "--listen", address, "--key", "relay-state/relay.key",
         "--nickname", "local", "--print-descriptor"],
        cwd=directory, env=ENV, timeout=WAIT,
    )
    (directory / "relays.json").write_bytes(data)
    return json.loads(data)["relays"][0]["pubkey_hex"]


class RelayCliTest(unittest.TestCase):
    def wait_for_entries(self, audit, count):
        deadline = time.monotonic() + WAIT
        while True:
            entries = json.loads(audit.read_text())["entries"] if audit.exists() else []
            if len(entries) >= count:
                self.assertEqual(len(entries), count)
                return entries
            if time.monotonic() >= deadline:
                self.fail(f"expected {count} admission records, found {len(entries)}")
            time.sleep(0.025)

    def check_private_exit(self, proxy, target="127.0.0.1", source=None):
        with socket.socket() as destination, socket.create_connection(proxy, WAIT, source) as client:
            destination.bind((target, 0))
            destination.listen()
            port = destination.getsockname()[1].to_bytes(2, "big")
            with client.makefile("rb") as replies:
                client.sendall(bytes([5, 1, 0]))
                self.assertEqual(replies.read(2), bytes([5, 0]))
                client.sendall(bytes([5, 1, 0, 1]) + socket.inet_aton(target) + port)
                # SOCKS5 connection refused, as distinct from a circuit setup failure.
                self.assertEqual(replies.read(10), bytes([5, 5, 0, 1]) + bytes(6))
            destination.setblocking(False)
            with self.assertRaises(BlockingIOError):
                destination.accept()

    def test_debug_logs_and_audit_omit_peer_route_and_target(self):
        """Use distinct loopback addresses so a public listener can still announce itself."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            state = root / "relay-state"
            state.mkdir(mode=0o700)
            source = ("127.0.0.9", 0)
            target = "127.0.0.66"
            descriptor(root, "127.0.0.1:9443")
            with listening(
                root, "secure-relay", ["--config", CONFIG],
                "Relay server listening on", GPTL_PORT="0", RUST_LOG="debug",
            ) as (relay, addr):
                with socket.create_connection(addr, WAIT, source) as denied:
                    self.assertEqual(denied.recv(1), b"")
                descriptor(root, f"{addr[0]}:{addr[1]}")
                directory = json.loads((root / "relays.json").read_text())
                directory["relays"][0]["nickname"] = "sentinel-relay"
                (root / "sentinel-directory.json").write_text(json.dumps(directory))
                with listening(
                    root, "gptl-client",
                    ["--relays", "sentinel-directory.json", "--guards", "sentinel-guards.json",
                     "--listen", "127.0.0.1:0", "--log", "debug"],
                    "GPTL SOCKS5 proxy listening on",
                ) as (_, proxy):
                    self.check_private_exit(proxy, target, source)
                entries = self.wait_for_entries(state / "events.json", 3)
                self.assertEqual(entries[0]["data"]["event"]["data"]["details"]["reason"], "ip_policy")
                relay.send_signal(signal.SIGTERM)
                self.assertEqual(relay.wait(timeout=WAIT), 0)
            client_log = (root / "gptl-client.log").read_text()
            relay_log = (root / "secure-relay.log").read_text()
            self.assertIn("DEBUG", client_log)
            self.assertIn("DEBUG", relay_log)
            self.assertNotIn(f"{addr[0]}:{addr[1]}", client_log)
            for output in (client_log, relay_log, json.dumps(entries)):
                self.assertNotIn(source[0], output)
                self.assertNotIn(target, output)
                self.assertNotIn("sentinel-", output)
                self.assertNotRegex(output, r"\b(?:circuit|stream) [0-9]+\b")
            for item in entries:
                self.assertEqual(item["data"]["context"]["client_ip"], "redacted")

    def test_local_names_do_not_open_a_relay_connection(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            state = root / "relay-state"
            state.mkdir(mode=0o700)
            descriptor(root, "127.0.0.1:9443")
            with listening(
                root, "secure-relay", ["--config", CONFIG],
                "Relay server listening on", GPTL_PORT="0", RUST_LOG="debug",
            ) as (relay, addr):
                descriptor(root, f"{addr[0]}:{addr[1]}")
                with listening(
                    root, "gptl-client",
                    ["--relays", "relays.json", "--listen", "127.0.0.1:0", "--log", "debug"],
                    "GPTL SOCKS5 proxy listening on",
                ) as (_, proxy):
                    # The only relay connection is the startup health check.
                    audit = state / "events.json"
                    initial = self.wait_for_entries(audit, 1)
                    for host in [b"sentinel-printer.internal", b"sentinel-desk",
                                 b"sentinel-nas.LoCaL.", b"sentinel-name.home.arpa",
                                 b"sentinel-hidden.onion", b"sentinel-service.i2p",
                                 b"sentinel-account@example.com"]:
                        with socket.create_connection(proxy, WAIT) as client, client.makefile("rb") as replies:
                            client.sendall(bytes([5, 1, 0]))
                            self.assertEqual(replies.read(2), bytes([5, 0]))
                            client.sendall(bytes([5, 1, 0, 3, len(host)]) + host + bytes([0, 80]))
                            self.assertEqual(replies.read(10), bytes([5, 5, 0, 1]) + bytes(6))
                        self.assertEqual(len(json.loads(audit.read_text())["entries"]), 1)
                    # An ordinary request still opens a circuit and runs the exit policy.
                    self.check_private_exit(proxy)
                    self.assertEqual(self.wait_for_entries(audit, 2)[:1], initial)
                relay.send_signal(signal.SIGTERM)
                self.assertEqual(relay.wait(timeout=WAIT), 0)
            for output in [audit, root / "gptl-client.log", root / "secure-relay.log"]:
                self.assertNotIn("sentinel-", output.read_text())

    def read_metrics(self, log):
        # Use the actual loopback port chosen by the OS, as for the proxy.
        deadline = time.monotonic() + WAIT
        while True:
            match = re.search(
                r"metrics endpoint listening on http://127\.0\.0\.1:([0-9]+)/metrics",
                log.read_text(),
            )
            if match:
                break
            if time.monotonic() >= deadline:
                self.fail("Metrics listener did not start")
            time.sleep(0.025)
        port = int(match[1])
        self.assertGreater(port, 0)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT)
        try:
            conn.request("GET", "/metrics")
            response = conn.getresponse()
            self.assertEqual(response.status, 200)
            return response.read().decode()
        finally:
            conn.close()

    def test_signed_two_hop_echo_keeps_private_data_out_of_logs(self):
        """Exercise a successful stream with two local development relays."""
        with tempfile.TemporaryDirectory() as temp, ExitStack() as processes:
            root = Path(temp)
            logs = []

            def command(*args):
                result = subprocess.run(
                    [BIN / args[0], *args[1:]], cwd=root, env=ENV,
                    check=True, capture_output=True, text=True, timeout=WAIT,
                )
                self.assertNotIn("sentinel-", result.stderr)
                return result.stdout

            relays = []
            for index in range(2):
                node = root / f"node-{index}"
                node.mkdir()
                key = node / "sentinel-relay.key"
                _, addr = processes.enter_context(listening(
                    node, "gptl-node",
                    ["--key", key, "--listen", "127.0.0.1:0", "--log", "debug",
                     "--metrics-addr", "127.0.0.1:0", "--allow-private"], "GPTL relay listening on",
                ))
                logs.append(node / "gptl-node.log")
                desc = command(
                    "gptl-node", "--print-descriptor", "--key", key,
                    "--listen", f"{addr[0]}:{addr[1]}", "--nickname", f"node-{index}-sentinel-relay",
                )
                relays.extend(json.loads(desc)["relays"])

            (root / "relays.json").write_text(json.dumps({"relays": relays}))
            key_args = ["--key-file", "sentinel-authority.key"]
            pin = command("gptl-authority", "keygen", *key_args).strip()
            command("gptl-authority", "sign", *key_args, "--relays", "relays.json",
                    "--out", "sentinel-signed.json")
            _, proxy = processes.enter_context(listening(
                root, "gptl-client",
                ["--relays", "sentinel-signed.json", "--authority-key", pin,
                 "--hops", "2", "--guards", "sentinel-guards.json",
                 "--metrics-addr", "127.0.0.1:0",
                 "--listen", "127.0.0.1:0", "--log", "debug"],
                "GPTL SOCKS5 proxy listening on",
            ))
            logs.append(root / "gptl-client.log")
            target = "127.0.0.67"
            payload = b"sentinel-private-payload" * 64
            with socket.create_server((target, 0)) as destination:
                destination.settimeout(WAIT)
                port = destination.getsockname()[1].to_bytes(2, "big")
                with socket.create_connection(proxy, WAIT) as client, client.makefile("rb") as replies:
                    client.sendall(bytes([5, 1, 0]))
                    self.assertEqual(replies.read(2), bytes([5, 0]))
                    client.sendall(bytes([5, 1, 0, 1]) + socket.inet_aton(target) + port)
                    self.assertEqual(replies.read(10)[:2], bytes([5, 0]))
                    with destination.accept()[0] as peer:
                        peer.settimeout(WAIT)
                        client.sendall(payload)
                        with peer.makefile("rb") as incoming:
                            self.assertEqual(incoming.read(len(payload)), payload)
                        peer.sendall(payload)
                        self.assertEqual(replies.read(len(payload)), payload)
            reports = [self.read_metrics(log) for log in logs]
            processes.close()
            for report in reports:
                self.assertNotIn("127.0.0.1", report)
            for output in reports + [path.read_text() for path in logs]:
                self.assertNotIn("sentinel-", output)
                self.assertNotIn(target, output)
                self.assertNotIn(pin, output)
                for relay in relays:
                    self.assertNotIn(relay["pubkey_hex"], output)

            # The selected entry extends the circuit and the other node
            # opens the exit stream. Either relay may be selected first.
            def counters(report):
                return dict(row.split() for row in report.splitlines() if row and not row.startswith("#"))

            node_a, node_b, client_stats = map(counters, reports)
            self.assertEqual(client_stats["gptl_client_selftest_healthy_relays"], "2")
            self.assertEqual(client_stats["gptl_client_socks5_completed_total"], "1")
            self.assertEqual(client_stats["gptl_client_circuits_built_total"], "1")
            relay_counts = [
                (node["gptl_node_extends_total"], node["gptl_node_streams_opened_total"])
                for node in (node_a, node_b)
            ]
            self.assertCountEqual(relay_counts, [("1", "0"), ("0", "1")])

    def test_relay_policy_and_restart(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            state = root / "relay-state"
            state.mkdir(mode=0o700)
            identity = descriptor(root, "127.0.0.1:9443")
            audit = state / "events.json"
            count = 0
            for stop in (signal.SIGINT, signal.SIGTERM, signal.SIGINT):
                with listening(
                    root, "secure-relay", ["--config", CONFIG],
                    "Relay server listening on", GPTL_PORT="0",
                ) as (relay, addr):
                    self.assertEqual(descriptor(root, f"{addr[0]}:{addr[1]}"), identity)
                    with listening(
                        root, "gptl-client", ["--relays", "relays.json", "--listen", "127.0.0.1:0"],
                        "GPTL SOCKS5 proxy listening on",
                    ) as (_, proxy):
                        self.check_private_exit(proxy)
                    # Client startup and the SOCKS circuit each open a connection.
                    # Keep a third connection waiting for its handshake during shutdown.
                    count += 3
                    with socket.create_connection(addr, WAIT) as pending:
                        self.wait_for_entries(audit, count)
                        relay.send_signal(stop)
                        self.assertEqual(relay.wait(timeout=WAIT), 0)
                        self.assertEqual(pending.recv(1), b"")
                entries = json.loads(audit.read_text())["entries"]
                self.assertEqual([e["sequence"] for e in entries], list(range(count)))
                for entry in entries:
                    event = entry["data"]["event"]["data"]
                    self.assertEqual(event["event_type"], "connection_accepted")

    def test_peer_policy_and_limits_across_restarts(self):
        """Hold handshake slots open, change the offline feed and restore it."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            state = root / "relay-state"
            state.mkdir(mode=0o700)
            identity = descriptor(root, "127.0.0.1:9443")
            config = root / "limits.toml"
            config.write_text(
                CONFIG.read_text()
                .replace("request_timeout_secs = 15", "request_timeout_secs = 120")
                .replace("max_connections_per_ip = 4", "max_connections_per_ip = 2")
                .replace("requests_per_ip_per_minute = 10", "requests_per_ip_per_minute = 3")
                .replace("# threat_blocklist_path", "threat_blocklist_path")
            )
            audit = state / "events.json"
            history = []
            for blocked in (False, True, False):
                (state / "blocked.txt").write_text("127.0.0.1\n" if blocked else "192.0.2.1\n")
                expected = ["ip_policy"] * 4 if blocked else [None, None, "capacity", "rate_limit"]
                with listening(
                    root, "secure-relay", ["--config", config],
                    "Relay server listening on", GPTL_PORT="0",
                ) as (relay, addr), ExitStack() as sockets:
                    self.assertEqual(descriptor(root, f"{addr[0]}:{addr[1]}"), identity)
                    pending = []
                    for reason in expected:
                        peer = sockets.enter_context(socket.create_connection(addr, WAIT))
                        if reason:
                            self.assertEqual(peer.recv(1), b"")
                        else:
                            pending.append(peer)
                        entries = self.wait_for_entries(audit, len(history) + 1)
                        self.assertEqual(entries[:-1], history)
                        self.assertEqual(entries[-1]["sequence"], len(history))
                        event = entries[-1]["data"]["event"]["data"]
                        if reason:
                            self.assertEqual(event["event_type"], "connection_rejected")
                            self.assertEqual(event["details"]["reason"], reason)
                        else:
                            self.assertEqual(event["event_type"], "connection_accepted")
                        history = entries
                    relay.send_signal(signal.SIGTERM)
                    self.assertEqual(relay.wait(timeout=WAIT), 0)
                    for peer in pending:
                        self.assertEqual(peer.recv(1), b"")
                self.assertEqual(json.loads(audit.read_text())["entries"], history)


if __name__ == "__main__":
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        BIN = Path(sys.argv.pop(1)).resolve()
    unittest.main(verbosity=2)
