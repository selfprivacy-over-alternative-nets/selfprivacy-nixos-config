# The ladder of ways into the Tor network (tor/way.py, unit selfprivacy-tor-way) on a server in a VM without internet: Tor
# never gets in, so after each patience (1 minute here) the next way is set over Tor's control socket — obfs4 bridges,
# Snowflake, meek, then the direct way again — and each transport's program really runs inside Tor's sandbox (lyrebird,
# snowflake's client; no SIGSYS, no exit); a Tor started again gets the way set again; the onion addresses stay the same.
# The ladder's every step against a stand-in Tor (in, lost, refused, the fetched list) is tor/test_way.py (check tor-way-unit).
{ pkgs }:
let
  domain = "example.org";
in
pkgs.testers.runNixOSTest {
  name = "selfprivacy-tor-way";

  nodes.server =
    { lib, pkgs, ... }:
    {
      imports = [ ../tor/tor.nix ];
      # stands in for the server's own settings (selfprivacy.domain)
      options.selfprivacy.domain = lib.mkOption { type = lib.types.str; };
      config = {
        selfprivacy.domain = domain;
        selfprivacy.tor.enable = true;
        selfprivacy.tor.way.patience = 1;

        environment.systemPackages = [
          pkgs.iproute2
          pkgs.procps
        ];
        virtualisation.memorySize = 1024;

        # the API's public virtual host, which its onion serves a copy of
        services.nginx = {
          enable = true;
          virtualHosts."api.${domain}".locations."/".return = "200 'api stand-in'";
        };
      };
    };

  testScript = ''
    import shlex
    import time

    SNOWFLAKE = "${pkgs.snowflake}/bin/client"


    def way_log():
        return server.succeed("journalctl -u selfprivacy-tor-way -o cat --no-pager")


    def tor_log():
        return server.succeed("journalctl -u tor -o cat --no-pager")


    def status():
        return server.succeed("selfprivacy-tor-way status")


    def wait_for(text, unit="selfprivacy-tor-way", timeout=120):
        server.wait_until_succeeds(f"journalctl -u {unit} -o cat --no-pager | grep -qF {shlex.quote(text)}", timeout=timeout)


    def look(after=0):
        # the timer is stopped: the test looks when it wants to (the patience is 1 minute)
        time.sleep(after)
        server.succeed("systemctl start selfprivacy-tor-way.service")


    def transports_ended_well():
        # a transport's program Tor stops on a switch ends with status 0; any other end (killed by the sandbox …) is wrong
        ends = [l for l in tor_log().splitlines() if "terminated with status" in l]
        assert all(l.rstrip().endswith("code 0") for l in ends), ends


    server.wait_for_unit("multi-user.target")
    server.wait_for_unit("tor.service")
    server.wait_for_unit("selfprivacy-tor-way.timer")
    server.succeed("systemctl stop selfprivacy-tor-way.timer")
    server.wait_until_succeeds("test -s /var/lib/tor/onion/selfprivacy-api/hostname", timeout=60)
    onion = server.succeed("cat /var/lib/tor/onion/selfprivacy-api/hostname").strip()

    with subtest("Tor's control socket: a unix socket with a cookie, nothing on a TCP port"):
        server.wait_until_succeeds("test -S /run/tor/control && test -s /run/tor/control.authcookie", timeout=30)
        server.fail("ss -Hltnp | grep -q '\"tor\"'")

    with subtest("the first look: the ladder said, the direct way, the state kept"):
        look()
        assert (
            "Watching how Tor gets into the Tor network: the direct way first; after 1 min without, obfs4 bridges, "
            "then Snowflake, then meek (a bridge behind a big web host), then the direct way again."
        ) in way_log(), way_log()
        s = status()
        assert "way: direct" in s and "set to direct" in s, s
        server.succeed("test -s /var/lib/selfprivacy-tor-way/state.json")
        look(after=30)
        assert "Trying" not in way_log(), way_log()  # the patience is not over

    with subtest("after the patience: obfs4 bridges — lyrebird runs inside Tor's sandbox, Tor asks it for every bridge"):
        look(after=31)
        assert "Tor is not in after 1 min by the direct way (stuck at 5%: Connecting to a relay): this network keeps it out. " \
            "Trying: obfs4 bridges (7 lines, the list of" in way_log(), way_log()
        wait_for('Switching to guard context "bridges"', unit="tor")
        wait_for('Proxy Client: unable to connect OR connection (handshaking (proxy)) with 45.145.95.6:27015', unit="tor")
        server.succeed("pgrep -x lyrebird")
        s = status()
        assert "way: obfs4" in s and "set to obfs4" in s, s
        transports_ended_well()

    with subtest("Tor started again: the way set again at the next look"):
        server.succeed("systemctl restart tor.service")
        server.wait_for_unit("tor.service")
        server.wait_until_succeeds("test -s /run/tor/control.authcookie", timeout=30)
        look()
        assert "Tor started again: set again: obfs4 bridges (7 lines" in way_log(), way_log()
        server.wait_until_succeeds("pgrep -x lyrebird", timeout=60)
        assert tor_log().count('Switching to guard context "bridges"') == 2, tor_log()

    with subtest("the next rungs: Snowflake (its client runs), meek (lyrebird), then the direct way again"):
        look(after=61)
        assert "Trying: Snowflake (2 lines, the list of" in way_log(), way_log()
        wait_for(f'Managed proxy "{SNOWFLAKE}": offer created', unit="tor")
        server.succeed(f"pgrep -f ^{SNOWFLAKE}")
        server.wait_until_fails("pgrep -x lyrebird", timeout=30)
        transports_ended_well()

        look(after=61)
        assert "Trying: meek (a bridge behind a big web host) (1 line, the list of" in way_log(), way_log()
        # meek through lyrebird: it tries the front itself and says so (Tor relays its lines)
        wait_for("Failed to connect to https://1603026938.rsc.cdn77.org using front www.phpmyadmin.net", unit="tor")
        server.succeed("pgrep -x lyrebird")
        server.wait_until_fails(f"pgrep -f ^{SNOWFLAKE}", timeout=30)
        transports_ended_well()

        look(after=61)
        assert "Trying again: the direct way." in way_log(), way_log()
        wait_for('Switching to guard context "default"', unit="tor")
        server.wait_until_fails("pgrep -x lyrebird", timeout=30)
        s = status()
        assert "way: direct" in s and "set to direct" in s, s
        transports_ended_well()
        assert "Tor refused" not in way_log(), way_log()

    with subtest("the onion address is the same throughout"):
        assert server.succeed("cat /var/lib/tor/onion/selfprivacy-api/hostname").strip() == onion
  '';
}
