# Blind relay: sealed envelopes, shipped v0.16.0 for proxy clients

Status: shipped as the sealed-envelope design below, scoped to
clients that run the `muse-relay proxy` encryptor. For those
clients the relay queues ciphertext only (metadata still
visible). Generic clients that cannot run the proxy, including
the Muse cloud connector, stay on the plaintext relay path,
where the relay sees traffic at TLS termination; no blind claim
applies there. Closing that gap is issue #5, still open in
v1.0.0. Verified by relay integration tests asserting
the queued job and the client-visible response contain no
pairing key, path or tool name strings. A live run through a
real deployed relay has not been done yet.

## Why TLS passthrough does not fit

The relay is an L7 HTTP queue, not a byte pipe: it parses the
client request, sanitizes headers and queues a job; the agent
long-polls JSON and posts a JSON response. There is no TCP stream
to pass through. The agent also dials out, so there is no inbound
listener for a pinned self-signed certificate to protect, and the
actual clients (a generic Muse connector, MCP clients) speak
HTTPS with a Bearer key to a registered hostname: they cannot pin
a self-signed cert and cannot do custom encryption. Blind relay
plus a generic client are incompatible; one of them has to give.

## Design that fits: sealed envelope over the queue

Keep the queue, tokens and long-poll. Change what crosses it:

- The agent generates a static X25519 keypair once; the private
  key lives in the agent config dir (hard-denied to file tools,
  same sensitivity class as the relay token). The dashboard shows
  the public key fingerprint for out-of-band pinning.
- A client-side encryptor seals the inner request (method, path,
  allowlisted headers including `Authorization`, body) to the
  agent public key with an ephemeral keypair per request, HPKE
  base mode shape: X25519 + HKDF-SHA256 + AES-256-GCM. The
  response is sealed back under a key derived from the same
  exchange.
- The relay queues an opaque blob. It loses the path allowlist
  check, which is acceptable: the agent already enforces
  transport-origin path restriction and header sanitization on
  dispatch, independent of relay behavior.
- Replay: a random nonce and timestamp inside the sealed payload,
  a short replay cache on the agent, AAD binding ciphertext to
  agent id and protocol version.
- Known limit, stated plainly: HPKE base mode to a static agent
  key has no forward secrecy for requests. Recorded ciphertext
  plus later private-key compromise decrypts past requests.
  Fixing that needs an interactive handshake through the queue.
  ML-KEM (the `x25519mlkem768` aspiration in config) is deferred.

Shipped dependencies: `curve25519-dalek` (Montgomery ladder,
clamped scalar), `aes-gcm`, `hkdf` on the existing `sha2`,
`getrandom` for CSPRNG on every platform. The wire format is
a custom protocol in HPKE base mode shape, not RFC 9180.
No rustls, no cert generation, no mux protocol.

## Decision gate, met in v0.16.0

Blind shipped together with the client-side encryptor
(`muse-relay proxy`), the agent decrypt path, opaque relay
queueing and a sealed-only dashboard mode that refuses
plaintext jobs, so the decrypt path is not dead code. If a
public hosted relay is ever offered, blind stops being
optional and becomes the precondition.

Also shipped earlier (v0.15.0): the relay URL must be https
(loopback http allowed for local testing), validated in the
dashboard and again in the relay client.

## Operational notes

Clock sync matters: the agent rejects sealed requests older
than 600 seconds or more than 120 seconds in the future, so
the proxy machine and the PC need roughly synced clocks. The
sealed private key is stored as plaintext base64 in
config.json under LOCALAPPDATA, the same class as the relay
token, hard-denied to file tools but readable by shell tools
running as the user. Downgrading to an agent older than
v0.16 drops the sealed fields on its next config save and
re-enables plaintext relay jobs.
