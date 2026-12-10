# tor/tor.nix on its own, in a VM without internet (Tor makes the onion keys and addresses all the same; that an address
# answers through the Tor network is not tested here), with a stand-in API and a stand-in service behind their public names:
#   - an onion service only: no SOCKS port; each onion's key and address made on the server, in its own folder;
#   - each onion's web server is a copy of its public virtual host on a loopback port of its own, with a certificate for
#     its address, answering for that address only; the API's keeps port 7443 whichever services have one;
#   - the same addresses and certificates after a restart and a power cut; a certificate a power cut damaged (a file
#     empty or cut short, a key that is not the certificate's) made again at the next start;
#   - a certificate that runs out within 30 days is made again by the daily look, and the running nginx serves it;
#   - Tor not starting: nginx starts all the same and the public names answer (the onion's certificate is then made for
#     *.onion); once Tor is back with a new address, the daily look makes the certificate for it.
{ pkgs }:
let
  domain = "example.org";

  # the API, stood in for: /api/version, and any other path answered with what nginx handed on
  api = pkgs.writeText "api-stand-in.py" ''
    import json
    from http.server import BaseHTTPRequestHandler, HTTPServer


    class H(BaseHTTPRequestHandler):
        def answer(self):
            if self.path == "/api/version":
                body = {"version": "stand-in"}
            else:
                body = {
                    "path": self.path,
                    "host": self.headers.get("Host"),
                    "hosts": len(self.headers.get_all("Host") or []),
                    "proto": self.headers.get_all("X-Forwarded-Proto"),
                    "upgrade": self.headers.get("Upgrade"),
                    "connection": self.headers.get("Connection"),
                }
            b = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        do_GET = answer
        do_POST = answer


    HTTPServer(("127.0.0.1", 5050), H).serve_forever()
  '';

  page = pkgs.writeTextDir "index.html" "cloud stand-in\n";

  # the public names' certificate (in place of ACME)
  cert = pkgs.runCommand "public-cert" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir $out
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -days 30 -nodes \
      -keyout $out/key.pem -out $out/cert.pem -subj /CN=${domain} \
      -addext "subjectAltName=DNS:api.${domain},DNS:cloud.${domain}" 2>/dev/null
  '';

  public = {
    listen = [
      {
        addr = "0.0.0.0";
        port = 443;
        ssl = true;
      }
    ];
    onlySSL = true;
    sslCertificate = "${cert}/cert.pem";
    sslCertificateKey = "${cert}/key.pem";
  };
in
pkgs.testers.runNixOSTest {
  name = "selfprivacy-tor-onions";

  nodes.server =
    { lib, pkgs, ... }:
    {
      imports = [ ../tor/tor.nix ];
      # stands in for the server's own settings (selfprivacy.domain)
      options.selfprivacy.domain = lib.mkOption { type = lib.types.str; };
      config = {
        selfprivacy.domain = domain;
        selfprivacy.tor.enable = true;
        selfprivacy.tor.onions.cloud.virtualHost = "cloud.${domain}";

        environment.systemPackages = [
          pkgs.curl
          pkgs.openssl
          pkgs.jq
          pkgs.iproute2
        ];
        virtualisation.memorySize = 1024;

        # as webserver/nginx.nix has them: nixpkgs' proxy headers for all of nginx; the onion's copy must still hand each
        # header on once
        services.nginx = {
          enable = true;
          recommendedProxySettings = true;
          virtualHosts."api.${domain}" = public // {
            locations."/" = {
              proxyPass = "http://127.0.0.1:5050";
              proxyWebsockets = true;
            };
            locations."/internal".return = "403";
          };
          virtualHosts."cloud.${domain}" = public // {
            root = page;
          };
        };
        systemd.services.api-stand-in = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 ${api}";
        };
      };
    };

  testScript = ''
    import json
    import re

    PORT = {"selfprivacy-api": 7443, "cloud": 7444}


    def address(name):
        server.wait_until_succeeds(f"test -s /var/lib/tor/onion/{name}/hostname", timeout=60)
        a = server.succeed(f"cat /var/lib/tor/onion/{name}/hostname").strip()
        assert re.fullmatch(r"[a-z2-7]{56}\.onion", a), f"not an onion address: {a!r}"
        return a


    def at(name, a):
        # curl resolves no .onion name (RFC 7686): the request goes to the onion's web server as Tor hands it over
        return f"--connect-to ::127.0.0.1:{PORT[name]} https://{a}"


    def served(name, a):
        return f"openssl s_client -connect 127.0.0.1:{PORT[name]} -servername {a} </dev/null 2>/dev/null | openssl x509 -noout"


    def code(args):
        return server.succeed(f"curl -sk -o /dev/null -w '%{{http_code}}' {args}").strip()


    def up():
        server.wait_for_unit("tor.service")
        for name in PORT:
            server.wait_for_unit(f"selfprivacy-onion-{name}.service")
        server.wait_for_unit("nginx.service")
        server.wait_until_succeeds(f"curl -sfk {at('selfprivacy-api', api)}/api/version | grep -q stand-in", timeout=60)


    server.wait_for_unit("multi-user.target")
    api = address("selfprivacy-api")
    cloud = address("cloud")
    up()

    with subtest("an onion service only: each key and address made on the server, in its own folder; no SOCKS port"):
        assert api != cloud, "the API and the service share an onion address"
        for name in PORT:
            server.succeed(f"test \"$(stat -c %a:%U /var/lib/tor/onion/{name})\" = 700:tor")
            server.succeed(f"test -s /var/lib/tor/onion/{name}/hs_ed25519_secret_key")
        server.fail("ss -Hltnp | grep -q '\"tor\"'")
        torrc = server.succeed("systemctl cat tor | grep -o '/nix/store/[^ ]*torrc' | head -1").strip()
        server.succeed(f"grep -qx 'HiddenServicePort 443 127.0.0.1:7443' {torrc}")
        server.succeed(f"grep -qx 'HiddenServicePort 443 127.0.0.1:7444' {torrc}")

    with subtest("the API's onion: a copy of api.${domain} on 127.0.0.1:7443, for its address only"):
        server.succeed("test \"$(ss -Hltn 'sport = :7443' | awk '{ print $4 }' | sort -u)\" = 127.0.0.1:7443")
        server.succeed(f"{served('selfprivacy-api', api)} -ext subjectAltName | grep -qF 'DNS:{api}'")
        server.succeed("test \"$(stat -c %a:%U:%G /var/lib/selfprivacy-onion/selfprivacy-api/key.pem)\" = 640:root:nginx")
        server.succeed("openssl x509 -in /var/lib/selfprivacy-onion/selfprivacy-api/cert.pem -noout -checkend 31536000")
        server.succeed(f"curl -sfk {at('selfprivacy-api', api)}/api/version | jq -e '.version == \"stand-in\"'")
        # the websocket the app's GraphQL uses (HTTP/1.1, as the app speaks it), each header handed on once
        w = json.loads(server.succeed(
            f"curl -sfk --http1.1 -H 'Upgrade: websocket' -H 'Connection: Upgrade' {at('selfprivacy-api', api)}/graphql"))
        print("/graphql handed on:", w)
        assert w["host"] == api and w["hosts"] == 1 and w["proto"] == ["https"], w
        assert w["upgrade"] == "websocket" and w["connection"].lower() == "upgrade" and w["path"] == "/graphql", w
        assert code(f"{at('selfprivacy-api', api)}/internal") == "403"
        other = "a" * 56 + ".onion"
        assert code(f"--connect-to ::127.0.0.1:7443 https://{other}/api/version") == "421"
        assert code("--resolve api.${domain}:7443:127.0.0.1 https://api.${domain}:7443/api/version") == "421"

    with subtest("the service's onion: a copy of cloud.${domain} on 127.0.0.1:7444, for its address only"):
        server.succeed("test \"$(ss -Hltn 'sport = :7444' | awk '{ print $4 }' | sort -u)\" = 127.0.0.1:7444")
        server.succeed(f"curl -sfk {at('cloud', cloud)}/ | grep -q 'cloud stand-in'")
        server.succeed(f"{served('cloud', cloud)} -ext subjectAltName | grep -qF 'DNS:{cloud}'")
        assert code(f"--connect-to ::127.0.0.1:7444 https://{api}/") == "421"

    with subtest("the public names, next to them"):
        server.succeed("curl -sfk --resolve api.${domain}:443:127.0.0.1 https://api.${domain}/api/version | grep -q stand-in")
        server.succeed("curl -sfk --resolve cloud.${domain}:443:127.0.0.1 https://cloud.${domain}/ | grep -q 'cloud stand-in'")
        server.succeed("systemctl list-timers --all --no-pager | grep -q selfprivacy-onion-renew.timer")

    with subtest("restarted, then switched off hard: the same addresses, the same certificates"):
        fp = {n: server.succeed(f"{served(n, a)} -fingerprint -sha256").strip() for n, a in (("selfprivacy-api", api), ("cloud", cloud))}
        server.succeed("sync")
        server.shutdown()
        server.start()
        up()
        server.succeed("sync")
        server.crash()
        server.start()
        up()
        assert address("selfprivacy-api") == api and address("cloud") == cloud, "new addresses after a restart"
        for n, a in (("selfprivacy-api", api), ("cloud", cloud)):
            assert server.succeed(f"{served(n, a)} -fingerprint -sha256").strip() == fp[n], f"{n}: a new certificate"

    with subtest("a power cut during the first start: each damaged certificate is made again at the next start"):
        for damage, how in (
            ("key.pem emptied", ": > key.pem"),
            ("cert.pem cut short", "head -c 200 cert.pem > c && mv c cert.pem"),
            ("a key that is not the certificate's",
             "openssl genpkey -algorithm ec -pkeyopt ec_paramgen_curve:prime256v1 -out key.pem 2>/dev/null"),
        ):
            server.succeed(f"cd /var/lib/selfprivacy-onion/selfprivacy-api && {how} && sync")
            server.crash()
            server.start()
            up()
            server.succeed("journalctl -b -u selfprivacy-onion-selfprivacy-api -o cat --no-pager | grep -q 'made the certificate'")
            server.succeed(f"{served('selfprivacy-api', api)} -ext subjectAltName | grep -qF 'DNS:{api}'")
            print(f"{damage}: made again at the next start, served")

    with subtest("a certificate that runs out within 30 days: the daily look makes a new one, served without a restart"):
        server.succeed(
            "cd /var/lib/selfprivacy-onion/selfprivacy-api"
            " && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -days 10 -nodes -keyout key.pem"
            f" -out cert.pem -subj /CN=old -addext subjectAltName=DNS:{api} 2>/dev/null"
            " && chown root:nginx key.pem && chmod 640 key.pem && systemctl reload nginx")
        server.wait_until_succeeds(f"! {served('selfprivacy-api', api)} -checkend 2592000", timeout=20)
        server.succeed("systemctl start selfprivacy-onion-renew.service")
        server.wait_until_succeeds(f"{served('selfprivacy-api', api)} -checkend 31536000", timeout=20)

    with subtest("Tor not starting: nginx starts all the same, the public names answer"):
        # a file where the API onion's folder belongs: Tor refuses to start
        server.succeed(
            "rm -rf /var/lib/tor/onion/selfprivacy-api /var/lib/selfprivacy-onion/selfprivacy-api"
            " && touch /var/lib/tor/onion/selfprivacy-api && chown tor:tor /var/lib/tor/onion/selfprivacy-api && sync")
        server.shutdown()
        server.start()
        server.wait_for_unit("nginx.service")
        server.succeed("curl -sfk --resolve api.${domain}:443:127.0.0.1 https://api.${domain}/api/version | grep -q stand-in")
        server.fail("systemctl is-active --quiet tor.service")
        server.succeed(
            "openssl x509 -in /var/lib/selfprivacy-onion/selfprivacy-api/cert.pem -noout -ext subjectAltName | grep -qF 'DNS:*.onion'")

    with subtest("Tor back, with a new address for the API: the daily look makes its certificate"):
        server.succeed("rm /var/lib/tor/onion/selfprivacy-api && systemctl restart tor.service")
        new = address("selfprivacy-api")
        assert new != api, "the same address without its key"
        assert address("cloud") == cloud, "the service's address changed with the API's"
        server.succeed("systemctl start selfprivacy-onion-renew.service")
        server.wait_until_succeeds(f"{served('selfprivacy-api', new)} -ext subjectAltName | grep -qF 'DNS:{new}'", timeout=30)
        server.succeed(f"curl -sfk {at('selfprivacy-api', new)}/api/version | grep -q stand-in")
        assert code(f"--connect-to ::127.0.0.1:7443 https://{api}/api/version") == "421"
  '';
}
