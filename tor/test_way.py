#!/usr/bin/env python3
"""way.py against a stand-in Tor (its control socket, in a folder of this test's): the ladder's every step without the Tor
network. `python3 -I tor/test_way.py` (also the flake's check `tor-way-unit`)."""

import json
import os
import re
import socket
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from io import StringIO

HERE = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp(prefix="sp-tor-way-")
os.environ.update(
    SP_TOR_WAY_STATE=os.path.join(TMP, "state"),
    SP_TOR_WAY_CONTROL=os.path.join(TMP, "control"),
    SP_TOR_WAY_COOKIE=os.path.join(TMP, "cookie"),
    SP_TOR_WAY_LADDER="direct obfs4 snowflake meek",
    SP_TOR_WAY_PATIENCE="600",
    SP_TOR_WAY_BUILTIN=os.path.join(HERE, "builtin-bridges.json"),
    SP_TOR_WAY_TRANSPORTS="obfs4=/bin/lyrebird meek_lite=/bin/lyrebird snowflake=/bin/snowflake-client",
    SP_TOR_WAY_MOAT="",
)
sys.path.insert(0, HERE)
import way  # noqa: E402

with open(os.environ["SP_TOR_WAY_COOKIE"], "wb") as f:
    f.write(b"\x01\x02" * 16)

ARG = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S*)')


class FakeTor(threading.Thread):
    """Answers like Tor's control port: progress and liveness as the test sets them, the configuration as it was set."""

    def __init__(self):
        super().__init__(daemon=True)
        self.progress, self.tag, self.summary = 5, "conn", "Connecting to a relay"
        self.live = False
        self.pid = "100"
        self.refuse = None  # a transport whose SETCONF is refused
        self.conf = {"UseBridges": ["0"], "Bridge": [], "ClientTransportPlugin": []}
        self.commands = []
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(os.environ["SP_TOR_WAY_CONTROL"])
        self.srv.listen(2)
        self.start()

    def run(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return  # closed by the test
            try:
                self.serve(c)
            except OSError:
                pass  # the client went away first (after QUIT): the next one is served
            c.close()

    def serve(self, c):
        buf = b""
        while True:
            more = c.recv(4096)
            if not more:
                return
            buf += more
            while b"\r\n" in buf:
                line, _, buf = buf.partition(b"\r\n")
                c.sendall(self.answer(line.decode()).encode())
                if line == b"QUIT":
                    return

    def answer(self, line):
        self.commands.append(line)
        word, _, rest = line.partition(" ")
        if word == "AUTHENTICATE":
            return (
                "250 OK\r\n"
                if rest == (b"\x01\x02" * 16).hex()
                else "515 Authentication failed\r\n"
            )
        if word == "QUIT":
            return "250 closing connection\r\n"
        if word == "GETINFO":
            if rest == "status/bootstrap-phase":
                return (
                    f"250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS={self.progress} TAG={self.tag} "
                    f'SUMMARY="{self.summary}"\r\n250 OK\r\n'
                )
            if rest == "network-liveness":
                return f"250-network-liveness={'up' if self.live else 'down'}\r\n250 OK\r\n"
            if rest == "process/pid":
                return f"250-process/pid={self.pid}\r\n250 OK\r\n"
            return "552 Unrecognized key\r\n"
        if word == "GETCONF":
            values = self.conf.get(rest)
            if values is None:
                return f'552 Unrecognized configuration key "{rest}"\r\n'
            if not values:
                return f"250 {rest}\r\n"
            lines = [f"250-{rest}={v}" for v in values]
            lines[-1] = lines[-1].replace("250-", "250 ", 1)
            return "\r\n".join(lines) + "\r\n"
        if word == "SETCONF":
            new = {}
            for key, value in ARG.findall(rest):
                if value.startswith('"'):
                    value = value[1:-1].replace('\\"', '"').replace("\\\\", "\\")
                new.setdefault(key, []).append(value)
            if self.refuse and any(
                v.startswith(self.refuse) for v in new.get("ClientTransportPlugin", [])
            ):
                return f"552 Unrecognized option {self.refuse}\r\n"
            for key, values in new.items():
                self.conf[key] = values
            return "250 OK\r\n"
        if word == "RESETCONF":
            for key in rest.split():
                self.conf[key] = ["0"] if key == "UseBridges" else []
            return "250 OK\r\n"
        return "510 Unrecognized command\r\n"


def shipped(key):
    with open(os.environ["SP_TOR_WAY_BUILTIN"]) as f:
        return json.load(f)["bridges"][key]


class Test(unittest.TestCase):
    def setUp(self):
        self.tor = FakeTor()
        self.t = 1_000_000.0
        for name in ("state.json", "builtin.json"):
            try:
                os.remove(os.path.join(os.environ["SP_TOR_WAY_STATE"], name))
            except FileNotFoundError:
                pass
        way.fetch_builtin = lambda: None

    def tearDown(self):
        self.tor.srv.close()
        os.remove(os.environ["SP_TOR_WAY_CONTROL"])

    def tick(self, after=0):
        self.t += after
        out = StringIO()
        with redirect_stdout(out):
            way.tick(self.t)
        return out.getvalue()

    def state(self):
        with open(os.path.join(os.environ["SP_TOR_WAY_STATE"], "state.json")) as f:
            return json.load(f)

    def test_direct_in(self):
        """Tor in the direct way: said once, kept, nothing set."""
        self.tor.progress, self.tor.live = 100, True
        out = self.tick()
        self.assertIn(
            "Watching how Tor gets into the Tor network: the direct way first", out
        )
        self.assertIn("Tor is in the Tor network by the direct way, after 0 min", out)
        self.assertEqual(self.tick(3600), "")
        self.assertEqual(self.state()["in"], "direct")
        self.assertIn("direct", self.state()["works"])
        self.assertFalse(
            [c for c in self.tor.commands if c.startswith(("SETCONF", "RESETCONF"))]
        )

    def test_ladder(self):
        """Stuck at 5%: the ladder's every rung after its patience, with the shipped bridges, and the direct way again."""
        self.tick()
        self.assertEqual(self.tick(599), "")
        out = self.tick(1)
        self.assertIn(
            "Tor is not in after 10 min by the direct way (stuck at 5%: Connecting to a relay): this network keeps it out. "
            "Trying: obfs4 bridges (7 lines, the list of 2026-12-23).",
            out,
        )
        self.assertEqual(self.tor.conf["UseBridges"], ["1"])
        self.assertEqual(self.tor.conf["Bridge"], shipped("obfs4"))
        self.assertEqual(
            self.tor.conf["ClientTransportPlugin"], ["obfs4 exec /bin/lyrebird"]
        )
        self.assertEqual(self.state()["way"], "obfs4")

        self.tor.tag, self.tor.summary = "conn_pt", "Connecting to pluggable transport"
        self.assertEqual(self.tick(599), "")
        out = self.tick(1)
        self.assertIn(
            "by obfs4 bridges (stuck at 5%: Connecting to pluggable transport)", out
        )
        self.assertIn("Trying: Snowflake (2 lines", out)
        self.assertEqual(self.tor.conf["Bridge"], shipped("snowflake"))
        self.assertEqual(
            self.tor.conf["ClientTransportPlugin"],
            ["snowflake exec /bin/snowflake-client"],
        )

        out = self.tick(600)
        self.assertIn("Trying: meek (a bridge behind a big web host) (1 line", out)
        self.assertEqual(self.tor.conf["Bridge"], shipped("meek-azure"))
        self.assertEqual(
            self.tor.conf["ClientTransportPlugin"], ["meek_lite exec /bin/lyrebird"]
        )

        out = self.tick(600)
        self.assertIn("Trying again: the direct way.", out)
        self.assertEqual(self.tor.conf["UseBridges"], ["0"])
        self.assertEqual(self.tor.conf["Bridge"], [])
        self.assertEqual(self.tor.conf["ClientTransportPlugin"], [])
        self.assertEqual(self.state()["way"], "direct")

        out = self.tick(600)  # round two
        self.assertIn("Trying: obfs4 bridges", out)

    def test_in_by_a_bridge_then_restart(self):
        """In by obfs4: kept; Tor restarted (its configuration gone): obfs4 set again at once, said so."""
        self.tick()
        self.tick(600)
        self.assertEqual(self.state()["way"], "obfs4")
        self.tor.progress, self.tor.live = 100, True
        out = self.tick(120)
        self.assertIn(
            "Tor is in the Tor network by obfs4 bridges, after 2 min — this server keeps that way.",
            out,
        )
        self.assertEqual(self.tick(3600), "")

        self.tor.pid = "200"
        self.tor.conf = {"UseBridges": ["0"], "Bridge": [], "ClientTransportPlugin": []}
        self.tor.progress, self.tor.live = 5, False
        out = self.tick(60)
        self.assertIn(
            "Tor started again: set again, as it got in that way before: obfs4 bridges (7 lines",
            out,
        )
        self.assertEqual(self.tor.conf["Bridge"], shipped("obfs4"))
        self.assertEqual(self.state()["way"], "obfs4")
        self.tor.progress, self.tor.live = 100, True
        self.assertIn(
            "Tor is in the Tor network by obfs4 bridges, after 1 min", self.tick(60)
        )

    def test_lost(self):
        """In, then the network gone: said; after the patience the next way."""
        self.tor.progress, self.tor.live = 100, True
        self.tick()
        self.tor.live = False
        out = self.tick(60)
        self.assertIn(
            "Tor lost the Tor network (the direct way; Connecting to a relay)", out
        )
        self.assertEqual(self.tick(599), "")
        self.assertIn(
            "Tor is not in after 10 min by the direct way (no network activity)",
            self.tick(1),
        )
        self.assertEqual(self.state()["way"], "obfs4")

    def test_refused(self):
        """A way Tor refuses: said once, not asked again every minute, and the ladder moves on after the patience."""
        self.tor.refuse = "snowflake"
        self.tick()
        self.tick(600)
        out = self.tick(600)
        self.assertIn(
            "Tor refused Snowflake (552 Unrecognized option snowflake). The next way is tried after 10 min.",
            out,
        )
        self.assertEqual(self.tor.conf["Bridge"], shipped("obfs4"))  # as it was
        before = len(self.tor.commands)
        self.assertEqual(self.tick(60), "")
        self.assertFalse(
            [c for c in self.tor.commands[before:] if c.startswith("SETCONF")]
        )
        self.assertIn("Trying: meek", self.tick(540))

    def test_fresh_list_preferred(self):
        """A list fetched from bridges.torproject.org is kept and used before the shipped copy; a failed fetch is said
        and the shipped copy used."""
        way.fetch_builtin = lambda: {
            "obfs4": ["obfs4 192.0.2.9:443 ABCD cert=x iat-mode=0"]
        }
        self.tick()
        out = self.tick(600)
        self.assertIn("obfs4 bridges (1 line, fetched today)", out)
        self.assertEqual(
            self.tor.conf["Bridge"], ["obfs4 192.0.2.9:443 ABCD cert=x iat-mode=0"]
        )
        with open(os.path.join(os.environ["SP_TOR_WAY_STATE"], "builtin.json")) as f:
            self.assertEqual(
                json.load(f)["bridges"]["obfs4"],
                ["obfs4 192.0.2.9:443 ABCD cert=x iat-mode=0"],
            )

        def fail():
            raise OSError("no route")

        way.fetch_builtin = fail
        out = self.tick(600)
        self.assertIn(
            "could not be refreshed from bridges.torproject.org (OSError: no route); using the list of",
            out,
        )
        self.assertIn(
            "Trying: Snowflake (2 lines, the list of 2026-12-23)", out
        )  # the kept fetch has no snowflake
        self.assertEqual(self.tor.conf["Bridge"], shipped("snowflake"))

    def test_tor_down(self):
        """No Tor: said once; back: said, and the ladder goes on from where it was."""
        self.tick()
        self.tor.srv.close()
        os.remove(os.environ["SP_TOR_WAY_CONTROL"])
        self.assertIn("Tor is not running or not answering", self.tick(60))
        self.assertEqual(self.tick(60), "")
        self.tor = FakeTor()
        self.assertIn("Tor is back.", self.tick(60))

    def test_quoting(self):
        self.assertEqual(way.quoted('a "b" \\c'), '"a \\"b\\" \\\\c"')


if __name__ == "__main__":
    unittest.main(verbosity=1)
