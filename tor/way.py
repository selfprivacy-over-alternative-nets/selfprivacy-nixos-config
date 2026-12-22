#!/usr/bin/env python3
"""The way this server's Tor gets into the Tor network (selfprivacy-tor-way: `tick`, run every minute by its timer).

Tor first tries the direct way. When a network keeps it out ("Bootstrapped 5% (conn): Connecting to a relay" for its whole
patience, 46 minutes unless set otherwise), the next way up the ladder is tried: obfs4 bridges, then Snowflake, then meek —
Tor Browser's own ways past a block, in its order (https://support.torproject.org/tor-browser/circumvention/unblocking-tor/)
— and after meek the direct way again. The way Tor is in by is kept (state.json in the state folder) and set again after a
restart of Tor; each step is one line in this unit's journal (journalctl -u selfprivacy-tor-way). Tor is told over its control
socket (SETCONF): nothing is restarted, the onion addresses stay the same.

The bridges are Tor's built-in ones, as Tor Browser has them: fetched from bridges.torproject.org when that can be reached
(kept as builtin.json in the state folder), else the copy shipped next to this file (builtin-bridges.json).

`status` prints the state and what Tor says. Everything is set by the environment (the NixOS unit does): SP_TOR_WAY_STATE
(folder), SP_TOR_WAY_CONTROL (Tor's control socket), SP_TOR_WAY_COOKIE (its cookie file), SP_TOR_WAY_LADDER (the ways, in
order), SP_TOR_WAY_PATIENCE (seconds), SP_TOR_WAY_BUILTIN (the shipped list), SP_TOR_WAY_TRANSPORTS (`transport=program`,
space-separated), SP_TOR_WAY_MOAT (where the list is fetched; empty = never).
"""

import datetime
import json
import os
import re
import socket
import sys
import time
import urllib.request

STATE = os.environ.get("SP_TOR_WAY_STATE", "/var/lib/selfprivacy-tor-way")
CONTROL = os.environ.get("SP_TOR_WAY_CONTROL", "/run/tor/control")
COOKIE = os.environ.get("SP_TOR_WAY_COOKIE", "/run/tor/control.authcookie")
LADDER = os.environ.get("SP_TOR_WAY_LADDER", "direct obfs4 snowflake meek").split()
PATIENCE = int(os.environ.get("SP_TOR_WAY_PATIENCE", str(46 * 60)))
BUILTIN = os.environ.get(
    "SP_TOR_WAY_BUILTIN",
    os.path.join(os.path.dirname(__file__), "builtin-bridges.json"),
)
TRANSPORTS = dict(
    kv.split("=", 1) for kv in os.environ.get("SP_TOR_WAY_TRANSPORTS", "").split()
)
MOAT = os.environ.get(
    "SP_TOR_WAY_MOAT", "https://bridges.torproject.org/moat/circumvention/builtin"
)

# which lists of the built-in bridges a way uses, and how the way is called in a message
LISTS = {"obfs4": ["obfs4"], "snowflake": ["snowflake"], "meek": ["meek-azure", "meek"]}
NAME = {
    "direct": "the direct way",
    "obfs4": "obfs4 bridges",
    "snowflake": "Snowflake",
    "meek": "meek (a bridge behind a big web host)",
}
WAY_OF_TRANSPORT = {"obfs4": "obfs4", "snowflake": "snowflake", "meek_lite": "meek"}


def say(text):
    print(text, flush=True)


def minutes(seconds):
    return f"{int(seconds) // 60} min"


class TorError(Exception):
    pass


class Tor:
    """One connection to Tor's control socket, authenticated with its cookie."""

    def __init__(self, path=None, cookie=None):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.settimeout(30)
        self.s.connect(path or CONTROL)
        self.buf = b""
        with open(cookie or COOKIE, "rb") as f:
            self.ask("AUTHENTICATE " + f.read().hex())

    def close(self):
        try:
            self.s.sendall(b"QUIT\r\n")
        except OSError:
            pass
        self.s.close()

    def readline(self):
        while b"\r\n" not in self.buf:
            more = self.s.recv(4096)
            if not more:
                raise TorError("Tor closed its control socket")
            self.buf += more
        line, _, self.buf = self.buf.partition(b"\r\n")
        return line.decode(errors="replace")

    def ask(self, command):
        """The reply's lines (their text after the status) to one command; TorError when its status is not 250."""
        self.s.sendall((command + "\r\n").encode())
        lines = []
        while True:
            line = self.readline()
            status, sep, text = line[:3], line[3:4], line[4:]
            lines.append(text)
            if sep == "+":  # a data reply: its lines up to a lone "."
                while True:
                    data = self.readline()
                    if data == ".":
                        break
                    lines.append(data)
            if sep == " ":
                if status != "250":
                    raise TorError(f"{status} {text}")
                return lines

    def info(self, key):
        for line in self.ask("GETINFO " + key):
            if line.startswith(key + "="):
                return line[len(key) + 1 :]
        return ""

    def conf(self, key):
        """The values of a configuration key, in order (none when it is not set)."""
        return [
            line[len(key) + 1 :]
            for line in self.ask("GETCONF " + key)
            if line.startswith(key + "=")
        ]

    def bootstrap(self):
        """(percent, tag, summary) of Tor's own progress into the network."""
        text = self.info("status/bootstrap-phase")
        progress = re.search(r"PROGRESS=(\d+)", text)
        tag = re.search(r"TAG=(\S+)", text)
        summary = re.search(r'SUMMARY="([^"]*)"', text)
        return (
            int(progress.group(1)) if progress else 0,
            tag.group(1) if tag else "",
            summary.group(1) if summary else text,
        )

    def live(self):
        return self.info("network-liveness") == "up"

    def pid(self):
        return self.info("process/pid")

    def applied_way(self):
        """The way Tor is set to right now: direct, or the way of its first bridge line."""
        if self.conf("UseBridges")[:1] != ["1"]:
            return "direct"
        lines = self.conf("Bridge")
        if not lines:
            return "direct"
        return WAY_OF_TRANSPORT.get(lines[0].split()[0], lines[0].split()[0])

    def set_way(self, way, bridges):
        if way == "direct":
            self.ask("RESETCONF UseBridges Bridge ClientTransportPlugin")
            return
        transports = sorted({line.split()[0] for line in bridges})
        for t in transports:
            if t not in TRANSPORTS:
                raise TorError(
                    f"no program for the transport {t} (SP_TOR_WAY_TRANSPORTS)"
                )
        self.ask(
            "SETCONF UseBridges=1 "
            + " ".join(
                f"ClientTransportPlugin={quoted(t + ' exec ' + TRANSPORTS[t])}"
                for t in transports
            )
            + " "
            + " ".join("Bridge=" + quoted(line) for line in bridges)
        )


def quoted(text):
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


# ── the bridge lists ────────────────────────────────────────────────────────────────────────────────────────────


def fetch_builtin():
    """Tor's built-in bridges as Tor Browser gets them (moat), or None when bridges.torproject.org cannot be reached."""
    if not MOAT:
        return None
    req = urllib.request.Request(
        MOAT, b"{}", {"Content-Type": "application/vnd.api+json"}
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        lists = json.load(r)
    if not isinstance(lists, dict) or not any(
        isinstance(v, list) and v for v in lists.values()
    ):
        raise ValueError("not a list of bridges")
    return lists


def bridges_for(way):
    """The bridge lines for a way: from a fresh fetch, else the kept fetch, else the shipped copy; ([], where from) when
    no list has any."""
    kept = os.path.join(STATE, "builtin.json")
    sources = []
    try:
        fresh = fetch_builtin()
    except Exception as e:  # pylint: disable=broad-except
        fresh = None
        older = read_json(kept) or read_json(BUILTIN) or {}
        say(
            f"The built-in bridge list could not be refreshed from bridges.torproject.org ({type(e).__name__}: {e}); "
            f"using the list of {older.get('fetched', '?')}."
        )
    if fresh:
        write_json(kept, {"from": MOAT, "fetched": today(), "bridges": fresh})
        sources.append((fresh, "fetched today"))
    for path in (kept, BUILTIN):
        data = read_json(path)
        if data and isinstance(data.get("bridges"), dict):
            sources.append((data["bridges"], f"the list of {data.get('fetched', '?')}"))
    for lists, origin in sources:
        for key in LISTS.get(way, []):
            lines = [l for l in lists.get(key, []) if isinstance(l, str) and l.split()]
            if lines:
                return lines, origin
    return [], "no list"


# ── the state ───────────────────────────────────────────────────────────────────────────────────────────────────


def read_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def write_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".new", "w") as f:
        json.dump(data, f, indent=1)
        f.write("\n")
    os.replace(path + ".new", path)


def today():
    return datetime.date.today().isoformat()


def load_state():
    st = read_json(os.path.join(STATE, "state.json")) or {}
    if st.get("way") not in LADDER:
        st["way"] = LADDER[0]
    st.setdefault("works", {})
    return st


def save_state(st):
    write_json(os.path.join(STATE, "state.json"), st)


def next_way(way):
    return LADDER[(LADDER.index(way) + 1) % len(LADDER)]


# ── one look, every minute ──────────────────────────────────────────────────────────────────────────────────────


def set_way(tor, st, way, why):
    """Tells Tor the way; True when Tor took it. A refused way is said once and not tried again until the ladder moves."""
    bridges, origin = ([], "") if way == "direct" else bridges_for(way)
    if way != "direct" and not bridges:
        if st.get("refused") != way:
            say(f"{why}: no bridge line for {NAME[way]} in any list — nothing to set.")
            st["refused"] = way
        return False
    try:
        tor.set_way(way, bridges)
    except TorError as e:
        if st.get("refused") != way:
            say(
                f"{why}: Tor refused {NAME[way]} ({e}). The next way is tried after {minutes(PATIENCE)}."
            )
            st["refused"] = way
        return False
    st.pop("refused", None)
    if way == "direct":
        say(f"{why}: {NAME[way]}.")
    else:
        say(
            f"{why}: {NAME[way]} ({len(bridges)} line{'s' if len(bridges) != 1 else ''}, {origin})."
        )
    return True


def tick(now=None):
    now = now if now is not None else time.time()
    st = load_state()
    try:
        tor = Tor()
    except (OSError, TorError) as e:
        if not st.get("tor_down"):
            say(
                f"Tor is not running or not answering at {CONTROL} ({e}): nothing to do until it is."
            )
            st["tor_down"] = True
            save_state(st)
        return
    try:
        look(tor, st, now)
    finally:
        tor.close()
    save_state(st)


def look(tor, st, now):
    way = st["way"]
    pid = tor.pid()
    if st.pop("tor_down", None):
        say("Tor is back.")
    first = "pid" not in st
    restarted = not first and st.get("pid") != pid
    if first:
        say(
            f"Watching how Tor gets into the Tor network: {NAME[LADDER[0]]} first; after {minutes(PATIENCE)} without, "
            + ", then ".join(NAME[w] for w in LADDER[1:])
            + f", then {NAME[LADDER[0]]} again. State: {STATE}/state.json; this unit's journal says each step."
        )
    if first or restarted:
        st["pid"] = pid
        st["since"] = now
        st["in"] = None
    if tor.applied_way() != way and st.get("refused") != way:
        why = "Tor started again: set again" if restarted else "Set"
        if way in st["works"]:
            why += ", as it got in that way before"
        set_way(tor, st, way, why)
    progress, tag, summary = tor.bootstrap()
    if progress >= 100 and tor.live():
        if st.get("in") != way:
            say(
                f"Tor is in the Tor network by {NAME[way]}, after {minutes(now - st['since'])} — this server keeps that way."
            )
            st["in"] = way
            st["works"][way] = today()
        return
    if st.get("in") == way:
        say(
            f"Tor lost the Tor network ({NAME[way]}; {summary}): the next way is tried if it is not back in {minutes(PATIENCE)}."
        )
        st["in"] = None
        st["since"] = now
    if now - st["since"] < PATIENCE:
        return
    nxt = next_way(way)
    stuck = (
        f"stuck at {progress}%: {summary}" if progress < 100 else "no network activity"
    )
    why = (
        f"Tor is not in after {minutes(now - st['since'])} by {NAME[way]} ({stuck}): this network keeps it out. "
        + ("Trying" if nxt != LADDER[0] else "Trying again")
    )
    st["way"] = nxt
    st["since"] = now
    st["in"] = None
    st.pop("refused", None)
    set_way(
        tor, st, nxt, why
    )  # refused or without bridges: it counts as tried, its patience runs like any other's


def status():
    st = load_state()
    print(f"state folder: {STATE}")
    print(f"ladder: {' -> '.join(LADDER)} (patience {minutes(PATIENCE)} each)")
    print(f"way: {st['way']}" + (" (in)" if st.get("in") == st["way"] else ""))
    if "since" in st:
        print(f"since: {minutes(time.time() - st['since'])} ago")
    for way, day in st["works"].items():
        print(f"got in by {way} on {day}")
    try:
        tor = Tor()
    except (OSError, TorError) as e:
        print(f"Tor: not answering ({e})")
        return
    try:
        progress, tag, summary = tor.bootstrap()
        print(
            f"Tor: {progress}% ({tag}: {summary}); network {'up' if tor.live() else 'down'}; set to {tor.applied_way()}"
        )
    finally:
        tor.close()


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else "tick"
    if what == "status":
        status()
    elif what == "tick":
        tick()
    else:
        sys.exit(__doc__)
