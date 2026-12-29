# Clients: Muse, Claude Code, Cursor and anything MCP

One agent, three ways in. Every client gets the same 57 tools, the
same key check, the same modes and the same hard deny. Prefer a
scoped client key per client (dashboard Keys panel: read, gui,
files, shell, admin, full); the master pairing key is full
access. Keys have no expiry; revoking one client never
touches the others, and gone clients should be revoked.
No client can raise the mode: Observe, Approve, Auto and Turbo
change only in the local dashboard or config.json.

## Which transport

| Transport | Address | Use it when |
|---|---|---|
| Tailscale Serve | `https://<pc>.<tailnet>.ts.net` | Muse in the cloud, any remote client. The working default. |
| Loopback | `http://127.0.0.1:8765` | Client runs on the same PC. |
| Self-host relay | your relay URL | You run your own server and do not want Tailscale. See [RELAY.md](RELAY.md). |
| Cloudflare Quick Tunnel | random trycloudflare URL | Experimental, off by default. Verified 2026-12-15: Cloudflare blocks Muse cloud requests to quick tunnels with 403, so not for Muse. |

Only `/v1/*` and `/mcp` answer remotely. The dashboard, mode
switch and approval cards stay localhost-only on every transport.

## Muse (custom connector)

The dashboard Connection checklist is the source of truth: it
shows live Tailscale status (re-checked every minute), the exact
hostname with a Copy hostname button, and a Copy setup prompt
button that produces a paste-ready prompt carrying the hostname.
The pairing key never goes in chat or in that prompt; it goes
into the connector card only.

Connector card values:

- provider slug: `muse-pc-use`, connection name `custom.muse-pc-use`
- `api_hosts`: the bare MagicDNS hostname, for example
  `your-pc.tail1234.ts.net`, no `https://`, no port, no path
- auth: API key in the `Authorization: Bearer <key>` header

A ready template for the Muse side lives in
[../connector/CONNECTOR.md](../connector/CONNECTOR.md) with a
matching [../connector/SKILL.md](../connector/SKILL.md). Replace
the hostname placeholder, register the key through the secure
connector card, then verify with the health call. Full walkthrough:
[CONNECT.md](CONNECT.md).

## Claude Code

```bash
claude mcp add --transport http muse-pc-use https://your-pc.your-tailnet.ts.net/mcp --header "Authorization: Bearer <pairing key>"
```

On the same PC, `http://127.0.0.1:8765/mcp` works instead. The
key in a shell command lands in shell history; prefer the
environment or config file your client supports, and never commit
the real key.

## Cursor

`.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "muse-pc-use": {
      "url": "https://your-pc.your-tailnet.ts.net/mcp",
      "headers": {"Authorization": "Bearer <pairing key>"}
    }
  }
}
```

## Claude Desktop (MCPB) and stdio clients

The release ships `muse-pc-use-<version>-win32-x64.mcpb`. Install
the agent first and keep it running, create a scoped client key
in the dashboard Keys panel, then install the bundle in Claude
Desktop and paste the key into the extension settings (stored in
the OS keychain). The bundle is only a bridge: it forwards MCP
calls to the agent on 127.0.0.1, modes and approval cards stay
with the agent.

Any stdio MCP client can run the same bridge directly:

```json
{
  "mcpServers": {
    "muse-pc-use": {
      "command": "C:\\Users\\you\\AppData\\Local\\muse-pc-use\\muse-host-agent.exe",
      "args": ["--mcp-stdio"],
      "env": {"MUSE_PC_USE_PAIRING_KEY": "<scoped client key>"}
    }
  }
}
```

The key comes from the environment only, never argv. The bridge
never starts the agent; if the agent is down, calls error with
instructions instead of hanging.

## Any MCP client

Streamable HTTP at `/mcp`, stateless, Origin-checked against DNS
rebinding, screenshots as image content, progress notifications
and cancellation over SSE (v0.11.0). `tools/list` returns the tools
the key's scopes allow, with JSON schemas plus health; the dashboard mode still
rules every `tools/call`, so an Approve-mode call waits for a
dashboard click no matter which client sent it. The approval card
shows the full command text and an exact countdown; it
auto-rejects after about 120 seconds unanswered.

## REST, for scripts

`GET /v1/health` and `POST /v1/tools/<tool>` with a JSON body,
same bearer key. Health reports version, mode, autostart state,
watchdog state and host resources. This is the surface the Muse
connector helper uses.

## When a client cannot connect

1. Dashboard first: http://127.0.0.1:8765/ on the PC. Connection
   checklist shows which step is missing.
2. `tailscale serve status` on the PC: the agent port must be
   published.
3. Health through the tailnet address from another device. 502
   with the PC awake means the agent or watchdog is down; the
   watchdog revives the agent in about 20 seconds and the agent
   revives a dead watchdog, so wait a minute before touching
   anything. Still down: start the agent by hand once and read
   `watchdog.log` in `%LOCALAPPDATA%\muse-pc-use`.
4. 401 means a wrong or rotated pairing key: rotate in the
   dashboard and paste the new key into a fresh connector card.
   The old key dies at once, nothing else resets.
