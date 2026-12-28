"""Exercise the shipped CLI programs together on Linux loopback."""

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

    def check_private_exit(self, proxy):
        with socket.socket() as destination, socket.create_connection(proxy, WAIT) as client:
            destination.bind(("127.0.0.1", 0))
            destination.listen()
            port = destination.getsockname()[1].to_bytes(2, "big")
            with client.makefile("rb") as replies:
                client.sendall(bytes([5, 1, 0]))
                self.assertEqual(replies.read(2), bytes([5, 0]))
                client.sendall(bytes([5, 1, 0, 1, 127, 0, 0, 1]) + port)
                # SOCKS5 connection refused, as distinct from a circuit setup failure.
                self.assertEqual(replies.read(10), bytes([5, 5, 0, 1]) + bytes(6))
            destination.setblocking(False)
            with self.assertRaises(BlockingIOError):
                destination.accept()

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
