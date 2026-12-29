# Phone approve and owner PIN

Phone approve is not implemented in v1.0.0. v0.17 shipped a
local owner PIN factor, not remote phone approval.
The dashboard stays localhost-only and is never exposed to LAN,
relay or tunnel. When an owner PIN is set in the dashboard,
Approve cards, plan approval and privilege-raising dashboard
writes (mode above Observe, Turbo persistent, allowlist,
sandbox, hooks, keys, relay, elevated, update, undo) require
it on that local page: unlock once in the PIN panel, valid
five minutes, or enter it on the card;
Reject and revoke never require it, so the safe direction is
never blocked. PIN is stored as salted iterated SHA-256, change
or removal needs the current PIN, five failures lock PIN checks
for five minutes. A pairing-key holder cannot approve its own
call: approval still needs the local dashboard, and with PIN on,
the owner factor too.

WebAuthn is still design-only in v1.0.0: it needs an HTTPS relying
party with a stable origin, which localhost dashboard and
tailnet names do not honestly provide for a phone. Shipping a
fake WebAuthn ceremony over plain HTTP would be theater. The
path is a future owner-device enrollment over an HTTPS origin
the owner controls, challenge bound to approval id and card
hash, assertion verified locally, PIN kept as fallback.
