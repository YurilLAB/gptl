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
from contextlib import contextmanager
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
                        deadline = time.monotonic() + WAIT
                        while len(json.loads(audit.read_text())["entries"]) < count:
                            if time.monotonic() >= deadline:
                                self.fail("pending handshake was not admitted")
                            time.sleep(0.025)
                        relay.send_signal(stop)
                        self.assertEqual(relay.wait(timeout=WAIT), 0)
                        self.assertEqual(pending.recv(1), b"")
                entries = json.loads(audit.read_text())["entries"]
                self.assertEqual([e["sequence"] for e in entries], list(range(count)))
                for entry in entries:
                    event = entry["data"]["event"]["data"]
                    self.assertEqual(event["event_type"], "connection_accepted")


if __name__ == "__main__":
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        BIN = Path(sys.argv.pop(1)).resolve()
    unittest.main(verbosity=2)
