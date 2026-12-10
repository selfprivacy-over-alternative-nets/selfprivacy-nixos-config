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

The API that reads and sets the setting and reports the addresses (`system.settings.tor`, `changeTorSettings`,
`Service.onionUrl`): https://github.com/selfprivacy-over-alternative-nets/selfprivacy-api (branch `tor-support`).
