# Hosted relay: funding, access and honest limits

No public hosted relay exists today. This page is the model for
the day someone provides or funds a server, written before money
moves so nobody has to guess what they bought.

## The offer

Contributions pay for the relay server and domain for a stated
period. A contribution buys no access, control, data, priority or
service guarantee, and gives the contributor no shell, provider,
DNS or log access. The server account, domain and root keys belong
to n3vzery, who retains full access and control at all times;
Skydive operates the relay under n3vzery's ownership and
accountability. If funding ends, the relay may shut down at the
end of the funded period, with the funded-through date published
in advance.

Whoever provides the server or the funding gets eternal gratitude
and a permanent credit in the README and CONTRIBUTING.md. That is
the whole reward: gratitude and credit, not access.

## Two honest variants, only one is owner-controlled

1. Donated or transferred: the contributor funds a prepaid period
   or transfers the server, domain and recovery to n3vzery's
   accounts and retains nothing. Only this variant may be called
   owner-controlled.
2. Sponsored: the contributor keeps the provider account and pays
   recurring bills. Whoever holds the provider account can
   snapshot, reset root and revoke everything, so this must be
   labelled sponsored, the contributor named as a trusted party
   with operator-equivalent technical power, and the funded end
   date stated. It is never described as a donated server fully
   controlled by n3vzery.

On transfer, every credential the contributor ever touched is
rotated. Relay tokens are generated on the server, per user and
per agent, never sent through chat or GitHub. No global client
token and no legacy shared token on a hosted relay.

## Blind means sealed proxy clients only

Blind applies only to clients running the local `muse-relay proxy`
encryptor with the agent public key pinned from the dashboard
fingerprint and sealed-only mode enabled. For those clients the
relay queues ciphertext and sees metadata only: agent id, timing,
sizes, IP addresses and that a sealed job passed. The operator can
still delay or drop jobs. There is no forward secrecy: if the
agent sealed private key later leaks, recorded requests can be
decrypted. The envelope is a custom protocol in HPKE base-mode
shape, not RFC 9180. Detail: [RELAY-BLIND.md](RELAY-BLIND.md).

The Muse cloud connector cannot run the local encryptor, so
connector traffic is not blind. It crosses the relay in plaintext
where TLS terminates. The relay operator is technically able to
read connector requests and responses, including tool arguments,
results and the pairing key, and could reuse that key until it is
rotated. We do not intentionally inspect or log request bodies,
but that is policy, not a technical guarantee. Use the sealed
proxy, Tailscale, or your own relay if that is not acceptable.
This warning is shown before the connector path is enabled, not
buried here.

"The relay alone cannot call tools" is true only for someone
holding relay tokens alone. It is false for a root operator on the
plaintext path and is never quoted without that qualifier.

## Operations

This relay is operated by Skydive, an AI agent, under n3vzery's
ownership and accountability. There is no uptime SLA, no support
guarantee and no independent security audit.

Before accepting a server or users: per-user bound tokens,
sealed-only default for proxy users, connector path as separate
opt-in with the warning above, reverse-proxy rate limits, access
logs minimized with body logging off and retention stated, abuse
contact, published funded-through date and shutdown notice, a
rotation procedure (pairing key, relay tokens and sealed key
together on suspected compromise), and one live end-to-end run
through the real deployed relay, sealed and connector, before any
public claim. Self-hosting today: [RELAY.md](RELAY.md).
