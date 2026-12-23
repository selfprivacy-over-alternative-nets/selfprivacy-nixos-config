# This fork

Upstream SelfPrivacy's server configuration (https://git.selfprivacy.org/SelfPrivacy/selfprivacy-nixos-config, branch
`flakes`) with one addition: **Tor, as a second way to reach the server**. Off unless switched on; nothing else changes.

- `tor/tor.nix` — `selfprivacy.tor.enable` (userdata.json: `"tor": { "enable": true }`, set by the SelfPrivacy app's
  Server ▸ Settings or at install). While on, the API has an onion address of its own, and each service that asks has one
  too, each served by a copy of the service's own nginx virtual host on a loopback port, with a self-signed certificate
  for that address. The server is never a Tor client or a relay.
- `sp-modules/nextcloud` — the setting `onion` ("Also reachable over Tor"), shown in the app with the service's other
  settings: Nextcloud at an onion address of its own, `*.onion` among its trusted domains.
- `checks/tor.nix` (`nix build .#checks.x86_64-linux.tor`) and `checks.first-boot-tor`: the module on its own (restarts,
  a power cut, damaged and expiring certificates, Tor not starting) and a whole server with the API and Nextcloud reached
  at their onion addresses.
- `tor/way.py` (unit `selfprivacy-tor-way`, a look every minute) — **the way Tor gets into the Tor network**: the direct
  way first; when a network keeps Tor out ("Bootstrapped 5%: connecting to a relay") for `selfprivacy.tor.way.patience`
  minutes (46), the next way up the ladder is set over Tor's control socket — obfs4 bridges, then Snowflake, then meek
  (Tor Browser's own ways past a block, in its order), then the direct way again. The way Tor got in by is kept
  (`/var/lib/selfprivacy-tor-way/state.json`) and set again after a restart; each step is one line in the unit's journal
  (`journalctl -u selfprivacy-tor-way`); `selfprivacy-tor-way status` on the server says where it is. The bridges are Tor's
  built-in ones, fetched from bridges.torproject.org when that can be reached, else `tor/builtin-bridges.json` (a copy
  of 2026-12-23). `checks/tor-way.nix` (every rung in a VM without internet, the transports' programs running inside
  Tor's sandbox) and `tor/test_way.py` (`checks.tor-way-unit`: every step against a stand-in Tor).

The API that reads and sets the setting and reports the addresses (`system.settings.tor`, `changeTorSettings`,
`Service.onionUrl`): https://github.com/selfprivacy-over-alternative-nets/selfprivacy-api (branch `tor-support`).
