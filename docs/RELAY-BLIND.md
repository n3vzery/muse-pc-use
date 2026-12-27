# Blind relay: design spike, not shipped

Status: design only. The shipped relay is **not blind**: it sees
request metadata and, where TLS terminates on the relay, the
traffic itself, including the pairing key in `Authorization`.
That is stated in README, SECURITY.md and RELAY.md and stays true
until everything below ships end to end with a live test through
a relay that logs ciphertext only.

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

Dependencies when the time comes: `x25519-dalek`, `aes-gcm`,
`hkdf` on the existing `sha2`, or the `hpke` crate. No rustls, no
cert generation, no mux protocol.

## Decision gate

Blind ships only together with a client-side encryptor (a small
local proxy on the client side, or connector support), because
without it the agent decrypt path is dead code and generic
clients keep sending plaintext. Agent-only decryption behind a
flag is the worst outcome: untested crypto that looks like a
feature. If a public hosted relay is ever offered, blind stops
being optional and becomes the precondition.

Shipped in the meantime (v0.15.0): the relay URL must be https
(loopback http allowed for local testing), validated in the
dashboard and again in the relay client, so a plain-http relay
can no longer send tokens and pairing keys in cleartext.
