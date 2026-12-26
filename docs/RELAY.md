# Self-host relay

For people with their own server. No public hosted relay exists
and none is planned: you run `muse-relay` on a machine you
control, the agent on the PC dials out to it (long-poll, no
inbound port on the PC), and your Muse connector or MCP client
reaches the agent through the relay hostname.

Two separate secrets:

- Relay token: gates agent and client to the relay
  (`X-Relay-Token` header). At least 16 characters.
- Pairing key: still travels end to end in `Authorization` and
  is checked by the agent. The relay alone cannot call tools.

## Run the relay

Binary (Linux or Windows build from source, or muse-relay.exe
from the release):

    RELAY_TOKEN=<long-random-token> RELAY_BIND=127.0.0.1:8790 ./muse-relay

systemd unit `/etc/systemd/system/muse-relay.service`:

    [Unit]
    Description=muse-pc-use relay
    After=network.target
    [Service]
    Environment=RELAY_TOKEN=<long-random-token>
    Environment=RELAY_BIND=127.0.0.1:8790
    ExecStart=/usr/local/bin/muse-relay
    Restart=on-failure
    User=nobody
    [Install]
    WantedBy=multi-user.target

Then `systemctl daemon-reload && systemctl enable --now muse-relay`.

Docker:

    docker run -d --restart unless-stopped -e RELAY_TOKEN=<long-random-token> \
      -e RELAY_BIND=0.0.0.0:8790 -p 127.0.0.1:8790:8790 \
      -v $PWD/muse-relay:/muse-relay:ro alpine /muse-relay

## TLS in front (required)

The relay speaks plain HTTP on loopback. Put TLS you control in
front. Caddy, one block:

    relay.example.com {
        reverse_proxy 127.0.0.1:8790
    }

nginx:

    server {
        listen 443 ssl;
        server_name relay.example.com;
        # ssl_certificate ...; ssl_certificate_key ...;
        location / {
            proxy_pass http://127.0.0.1:8790;
            proxy_read_timeout 700s;
        }
    }

## Point the agent at it

Dashboard, Connection, "Self-host relay": relay URL
(`https://relay.example.com`), agent id (e.g. `pc1`), relay
token. Save. The token is never shown again.

## Point the client at it

Connector host: `relay.example.com`, path prefix
`/a/pc1/v1/...` and `/a/pc1/mcp`. Every client request needs
both headers: `X-Relay-Token: <relay token>` and
`Authorization: Bearer <pairing key>`.

## Threat model

The relay sees request metadata (timing, sizes, agent id, tool
paths) and, because TLS terminates at your reverse proxy, the
traffic itself, including the pairing key in transit. Run it
only on a server you control, behind TLS. Blind end-to-end
encryption (relay cannot read payloads) is future work and is
not claimed today. See SECURITY.md.
