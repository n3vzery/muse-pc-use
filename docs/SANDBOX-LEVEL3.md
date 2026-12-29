# Sandbox level 3: fail-closed gate in v1.0.0

Status: fail-closed gate, not isolation, not provisioned,
no account creation. Level 2 is likewise not a boundary
against a malicious shell command: it gates writes only,
reads and network stay open.
Selecting level3 in the dashboard names dedicated offline and
online users and a network choice, but every agent shell tool call refuses (owner-configured
hooks and the fixed process_list script are owner/fixed code,
not agent shell, and stay outside the gate)
with a named gate reason instead of falling back to level1 or
level2. Turbo remains explicit bypass.

Target design after proof: one-time elevated setup triggered
only from the dashboard after listing system changes, fixed
users MuseSandboxOffline and MuseSandboxOnline in group
MuseSandboxUsers, random passwords stored only as DPAPI
CurrentUser blobs, deny network/RDP/batch/service logon rights,
logon-screen hiding, firewall block rules scoped to the offline
user SID, runner copy under ProgramData with protected ACL and
hash check, writable roots granted separately from the file
allowlist, deny-write on .git/.ssh/.gnupg inside roots, runner
derives a write-restricted token from its own token, teardown
from a manifest. The agent never creates accounts silently,
never resets a foreign account, and never auto-grants the home
profile allowlist.

Proof gate before enablement: Windows CI provisioning matrix
(whoami, granted-root write, owner-profile write denied, .git
hooks write denied, offline TCP denied, online TCP allowed,
loopback hole asserted, kill tree, ConPTY, teardown, second
setup) plus manual owner-PC checklist (same-user UAC, different
admin UAC refused, name collision abort, deleted firewall rule
refuses, tampered runner refuses, Secondary Logon disabled
named, reboot persistence, self-update runner refresh, teardown
clean). Until every item is dated here, level3 stays a gate.

Honest limits even after enablement: shell only, file and GUI
tools stay owner-context; firewall does not filter loopback;
online is full network; DPAPI blob is decryptable by owner
context code; accounts are real local accounts mitigated by
random passwords and deny rights.
