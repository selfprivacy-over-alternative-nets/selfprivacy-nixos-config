# Onion services: a second way to reach this server, over Tor, next to its public names. Off unless switched on
# (userdata.json: "tor": { "enable": true }).
#
# The server is never a Tor client or a relay: Tor only answers at the server's own onion addresses. Nothing the server
# sends by itself (updates, mail, backups) goes through Tor.
#
# Each onion address is made by Tor at its first start and kept in /var/lib/tor/onion/<id> (the same after a restart; a
# switch off and on again keeps it too). It leads to a copy of the service's own nginx virtual host, on a loopback port of
# its own, with a self-signed certificate for that address (an onion has no certificate authority: the address itself is
# the server's key) and answering only for that address.
#
# The API always has one while Tor is on: the app manages the server through it. A service asks for one of its own with
#   selfprivacy.tor.onions.<id>.virtualHost = "<its nginx virtual host>";
# (sp-modules/nextcloud does, when its `onion` setting is on).
{
  config,
  lib,
  pkgs,
  ...
}:
let
  inherit (lib) mkOption types;
  cfg = config.selfprivacy.tor;
  domain = config.selfprivacy.domain;

  firstPort = 7443;
  # the API first, so that its port stays the same whichever services have an onion
  names = [
    "selfprivacy-api"
  ]
  ++ lib.sort lib.lessThan (lib.remove "selfprivacy-api" (lib.attrNames cfg.onions));
  portOf = lib.listToAttrs (lib.imap0 (i: name: lib.nameValuePair name (firstPort + i)) names);

  onionDir = name: "/var/lib/tor/onion/${name}";
  filesDir = name: "/var/lib/selfprivacy-onion/${name}";
  unitOf = name: "selfprivacy-onion-${name}";

  # The way Tor gets into the Tor network (tor/way.py): the direct way, and when a network keeps it out, up the ladder —
  # obfs4 bridges, Snowflake, meek — one rung per `patience` minutes, over Tor's control socket; the way it got in by is
  # kept and set again after a restart. `selfprivacy-tor-way status` on the server says where it is.
  wayStateDir = "/var/lib/selfprivacy-tor-way";
  wayEnv = {
    SP_TOR_WAY_STATE = wayStateDir;
    SP_TOR_WAY_CONTROL = "/run/tor/control";
    SP_TOR_WAY_COOKIE = "/run/tor/control.authcookie";
    SP_TOR_WAY_LADDER = lib.concatStringsSep " " cfg.way.ladder;
    SP_TOR_WAY_PATIENCE = toString (cfg.way.patience * 60);
    SP_TOR_WAY_BUILTIN = "${./builtin-bridges.json}";
    # obfs4 and meek_lite: Tor's lyrebird (nixpkgs' `obfs4`; its `lyrebird` is another program); snowflake: its client
    SP_TOR_WAY_TRANSPORTS = "obfs4=${pkgs.obfs4}/bin/lyrebird meek_lite=${pkgs.obfs4}/bin/lyrebird snowflake=${pkgs.snowflake}/bin/client";
  };
  wayBin = pkgs.writeShellScriptBin "selfprivacy-tor-way" ''
    ${lib.concatStringsSep "\n" (
      lib.mapAttrsToList (k: v: "export ${k}=${lib.escapeShellArg (toString v)}") wayEnv
    )}
    exec ${pkgs.python3}/bin/python3 -I ${./way.py} "$@"
  '';

  # Makes the onion's certificate when it has none, a damaged one (a file cut short by a power cut, a key that is not the
  # certificate's), one for another address, or one that runs out within 30 days; and the line that lets only requests for
  # that address through. Waits up to a minute for Tor to write the address; without one, a certificate for *.onion and any
  # .onion name let through, so that nginx can always start (Tor never takes the public names down). With --reload: nginx
  # is told when something changed.
  mkFiles = pkgs.writeShellScript "selfprivacy-onion-files" ''
    set -eu
    export PATH=${
      lib.makeBinPath [
        pkgs.openssl
        pkgs.coreutils
        pkgs.gnugrep
        pkgs.systemd
      ]
    }
    name=$1 hs=$2 dir=$3 reload=''${4:-}
    install -d -m 0750 -o root -g nginx "$dir"
    for _ in $(seq 1 60); do [ -s "$hs/hostname" ] && break; sleep 1; done
    onion=""
    [ ! -s "$hs/hostname" ] || onion=$(tr -d '[:space:]' < "$hs/hostname")
    changed=""

    why=""
    if [ ! -s "$dir/cert.pem" ] || [ ! -s "$dir/key.pem" ]; then why="there was none"
    elif ! openssl pkey -in "$dir/key.pem" -noout 2>/dev/null \
      || [ "$(openssl x509 -in "$dir/cert.pem" -noout -pubkey 2>/dev/null)" != "$(openssl pkey -in "$dir/key.pem" -pubout 2>/dev/null)" ]; then
      why="the one there was damaged"
    elif [ -n "$onion" ] && ! openssl x509 -in "$dir/cert.pem" -noout -ext subjectAltName 2>/dev/null | grep -qF "DNS:$onion"; then
      why="the one there was made for another address"
    elif ! openssl x509 -in "$dir/cert.pem" -noout -checkend 2592000 >/dev/null 2>&1; then
      why="the one there runs out within 30 days"
    fi
    if [ -n "$why" ]; then
      san="DNS:*.onion"; [ -z "$onion" ] || san="DNS:$onion"
      rm -rf "$dir"/new.*
      t=$(mktemp -d "$dir/new.XXXXXX")
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -days 397 -nodes \
        -keyout "$t/key.pem" -out "$t/cert.pem" -subj "/CN=''${onion:-$name.onion}" \
        -addext "subjectAltName=$san" -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null
      chown root:nginx "$t/key.pem"; chmod 0640 "$t/key.pem"; chmod 0644 "$t/cert.pem"
      sync "$t/key.pem" "$t/cert.pem"   # on the disk before they replace the old ones: a power cut between the two moves leaves
                                        # a key that is not the certificate's, which the next start finds and makes again
      mv -f "$t/key.pem" "$dir/key.pem"; mv -f "$t/cert.pem" "$dir/cert.pem"; rmdir "$t"
      echo "$name: made the certificate for ''${onion:-*.onion (Tor has written no address yet)}: $why"
      changed=1
    fi

    if [ -n "$onion" ]; then host="if (\$host != \"$onion\") { return 421; }"
    else host="if (\$host !~ \"\\.onion\$\") { return 421; }"; fi
    if [ "$(cat "$dir/host.conf" 2>/dev/null)" != "$host" ]; then
      printf '%s\n' "$host" > "$dir/host.conf.new"; chmod 0644 "$dir/host.conf.new"; sync "$dir/host.conf.new"
      mv -f "$dir/host.conf.new" "$dir/host.conf"
      echo "$name: answers for ''${onion:-any .onion name, until Tor has written the address}"
      changed=1
    fi
    sync "$dir"
    if [ -n "$changed" ] && [ "$reload" = --reload ] && systemctl is-active --quiet nginx.service; then
      systemctl reload nginx.service
    fi
  '';

  # A copy of a virtual host for its onion: what it serves (its locations, root and extra configuration), on its own
  # loopback port, with the onion's certificate. Never its ACME certificates, its public names or a redirect to them.
  onionVirtualHost =
    name:
    let
      public = config.services.nginx.virtualHosts.${cfg.onions.${name}.virtualHost};
    in
    {
      inherit (public) root basicAuth basicAuthFile;
      locations = lib.mapAttrs (_: location: removeAttrs location [ "_module" ]) public.locations;
      listen = [
        {
          addr = "127.0.0.1";
          port = portOf.${name};
          ssl = true;
        }
      ];
      default = true;
      onlySSL = true;
      sslCertificate = "${filesDir name}/cert.pem";
      sslCertificateKey = "${filesDir name}/key.pem";
      extraConfig = ''
        include ${filesDir name}/host.conf;
      ''
      + public.extraConfig;
    };
in
{
  options.selfprivacy.tor = {
    enable = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Make the server reachable over Tor too: the API at an onion address of its own, and each service whose
        `onion` setting is on at one of its own. The server only answers at its onion addresses: it is not a Tor
        client or a relay.
      '';
    };
    onions = mkOption {
      description = ''
        The services that have an onion address of their own while Tor is on, by service ID: each serves a copy
        of the nginx virtual host it names. The API's is always there.
      '';
      default = { };
      type = types.attrsOf (
        types.submodule {
          options.virtualHost = mkOption {
            type = types.str;
            description = "The nginx virtual host the onion address serves a copy of, e.g. cloud.example.org.";
          };
        }
      );
    };
    way = {
      ladder = mkOption {
        type = types.listOf (
          types.enum [
            "direct"
            "obfs4"
            "snowflake"
            "meek"
          ]
        );
        default = [
          "direct"
          "obfs4"
          "snowflake"
          "meek"
        ];
        description = ''
          The ways Tor tries to get into the Tor network, in order: each is given `patience` minutes before the next
          is tried (after the last, the first again). Tor Browser's own ways past a network that blocks Tor: obfs4
          bridges, Snowflake, meek. The way Tor got in by is kept and set again after a restart.
        '';
      };
      patience = mkOption {
        type = types.ints.positive;
        default = 46;
        description = ''
          Minutes Tor is given to get in one way before the next way is tried. Generous on purpose: Tor waits longer
          between its tries the longer it fails, and a network may let it in late.
        '';
      };
    };
  };

  config = lib.mkIf cfg.enable {
    selfprivacy.tor.onions.selfprivacy-api.virtualHost = "api.${domain}";

    services.tor = {
      enable = true;
      client.enable = false; # no SOCKS port: the server reaches nothing through Tor
      # the control socket (a unix socket, root and the tor group only) the way is set over; the cookie proves the caller
      controlSocket.enable = true;
      settings = {
        CookieAuthentication = true;
        CookieAuthFile = "/run/tor/control.authcookie";
      };
      relay.onionServices = lib.genAttrs names (name: {
        map = [
          {
            port = 443;
            target = {
              addr = "127.0.0.1";
              port = portOf.${name};
            };
          }
        ];
      });
    };

    services.nginx.virtualHosts = lib.listToAttrs (
      map (name: lib.nameValuePair "onion-${name}" (onionVirtualHost name)) names
    );

    systemd.services =
      lib.listToAttrs (
        map (
          name:
          lib.nameValuePair (unitOf name) {
            description = "The certificate of the ${name} onion address";
            wants = [ "tor.service" ];
            after = [ "tor.service" ];
            before = [ "nginx.service" ];
            serviceConfig = {
              Type = "oneshot";
              RemainAfterExit = true;
              ExecStart = "${mkFiles} ${name} ${onionDir name} ${filesDir name} --reload";
            };
          }
        ) names
      )
      // {
        # nginx starts after the onions' files are there; it wants them, it never requires them: the public names do not
        # wait for Tor. Each onion's unit is named here, so a change of the onions restarts nginx after them.
        nginx = {
          wants = map (name: "${unitOf name}.service") names;
          after = map (name: "${unitOf name}.service") names;
        };
        selfprivacy-onion-renew = {
          description = "New onion certificates when they run out within 30 days";
          serviceConfig.Type = "oneshot";
          script = lib.concatMapStringsSep "\n" (
            name: "${mkFiles} ${name} ${onionDir name} ${filesDir name} --reload"
          ) names;
          startAt = "daily";
        };
        selfprivacy-tor-way = {
          description = "The way Tor gets into the Tor network: direct, or over a bridge when the network keeps it out";
          after = [ "tor.service" ];
          serviceConfig = {
            Type = "oneshot";
            StateDirectory = "selfprivacy-tor-way";
            ExecStart = "${wayBin}/bin/selfprivacy-tor-way tick";
          };
        };
      };
    systemd.timers.selfprivacy-tor-way = {
      description = "A look every minute at the way Tor gets into the Tor network";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "1min";
        OnUnitActiveSec = "1min";
      };
    };
    environment.systemPackages = [ wayBin ];
  };
}
