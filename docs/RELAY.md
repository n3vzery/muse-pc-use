# Self-host relay

For people with their own server. No public hosted relay exists
and none is planned: you run `muse-relay` on a machine you
control, the agent on the PC dials out to it (long-poll, no
inbound port on the PC), and your Muse connector or MCP client
reaches the agent through the relay hostname.

Separate secrets, each at least 16 characters, sent as the
`X-Relay-Token` header:

- Client token (`RELAY_CLIENT_TOKEN`): gates clients calling
  `/a/<agent-id>/...`. Or `RELAY_CLIENT_TOKENS=pc1=...,pc2=...`
  to bind a client token to one agent id.
- Per-agent token (`RELAY_AGENT_TOKENS=pc1=...,pc2=...`): each
  token is bound to one agent id. An agent token cannot poll
  or answer another agent's queue, and cannot make client
  calls; the client token cannot impersonate an agent.
- Pairing key: still travels end to end in `Authorization` and
  is checked by the agent. The relay alone cannot call tools.

Only `/v1/*`, `/mcp` and `/sealed` paths are queued. Dashboard paths are
rejected at the relay, and the agent also refuses them by
transport origin regardless of spoofed Host or Origin headers.
Forwarded headers are allowlisted; Host, Origin, Cookie and
forwarding headers are stripped at the relay and again in the
agent.

## Run the relay

Binary (Linux or Windows build from source, or muse-relay.exe
from the release):

    RELAY_CLIENT_TOKEN=<long-random-client-token> RELAY_AGENT_TOKENS=pc1=<long-random-agent-token> muse-relay

systemd unit `/etc/systemd/system/muse-relay.service`:

    [Unit]
    Description=muse-pc-use relay
    After=network.target
    [Service]
    Environment=RELAY_CLIENT_TOKEN=<long-random-client-token>
    Environment=RELAY_AGENT_TOKENS=pc1=<long-random-agent-token>
    Environment=RELAY_BIND=127.0.0.1:8790
    ExecStart=/usr/local/bin/muse-relay
    Restart=on-failure
    User=nobody
    [Install]
    WantedBy=multi-user.target

Then `systemctl daemon-reload && systemctl enable --now muse-relay`.

Docker:

docker run -d --restart unless-stopped -e RELAY_CLIENT_TOKEN=<client-token> -e RELAY_AGENT_TOKENS=pc1=<agent-token> \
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
(`https://relay.example.com`), agent id (e.g. `pc1`), and the
per-agent token for that id (the `pc1=` value from
`RELAY_AGENT_TOKENS`, not the client token). Save. The token
is never shown again and the client token is never stored on
the PC.

## Point the client at it

Connector host: `relay.example.com`, path prefix
`/a/pc1/v1/...` and `/a/pc1/mcp`. Every client request needs
both headers: `X-Relay-Token: <client token>` and
`Authorization: Bearer <pairing key>`.

## Migrating from the single RELAY_TOKEN

The old single `RELAY_TOKEN` still works: it is used only for
a side (client or agent) that has no split token configured,
and the relay prints a migration warning while it is in use.
An old agent that does not send `X-Agent-Id` on respond is
accepted only in this legacy mode. To migrate:

1. Generate two new tokens, one client, one per agent.
2. Set `RELAY_CLIENT_TOKEN` and `RELAY_AGENT_TOKENS` on the
   relay, keep `RELAY_TOKEN` for the first restart.
3. Put the per-agent token into the agent dashboard relay
   field and the client token into the client connector.
4. Verify a call end to end, then remove `RELAY_TOKEN` from
   the relay environment and restart it. The old shared token
   is dead from that point; rotate it anywhere it was reused.

## Blind relay: sealed envelopes (v0.16.0)

For clients that can run a local proxy, the relay can queue
ciphertext only:

1. Dashboard, Connection, Self-host relay: Generate sealed
   key. Copy the public key (`mpcu-sealed1_...`) and note the
   fingerprint. Optionally enable Sealed only once the proxy
   works; plaintext relay jobs are then refused.
2. On the client machine, run the encryptor from the same
   binary. Secrets via environment only:

       RELAY_URL=https://relay.example.com RELAY_AGENT_ID=pc1 \
       RELAY_CLIENT_TOKEN=<client token> \
       MUSE_SEALED_PUBLIC_KEY=mpcu-sealed1_... \
       muse-relay proxy

   It binds 127.0.0.1:8791 (RELAY_PROXY_BIND, loopback only)
   and prints the pinned key fingerprint: compare it with the
   dashboard before first use. That comparison is the pinning;
   never fetch the public key from the relay.
3. Point the MCP client at http://127.0.0.1:8791/mcp (or
   /v1/...) with the pairing key as usual. The proxy seals,
   the relay queues an opaque envelope, the agent opens it,
   dispatches with relay origin, and seals the response back.

The Muse cloud connector cannot run a loopback proxy, so it
stays on the plaintext path above. Rotation is a hard
cutover: rotate in the dashboard, update the proxy env.

## Threat model

On the plaintext path the relay sees request metadata
(timing, sizes, agent id, tool paths) and, because TLS
terminates at your reverse proxy, the traffic itself,
including the pairing key in transit. Run it only on a
server you control, behind TLS. On the sealed path it sees
metadata and ciphertext only, with no forward secrecy for
recorded requests if the agent private key later leaks.
See SECURITY.md and docs/RELAY-BLIND.md.
