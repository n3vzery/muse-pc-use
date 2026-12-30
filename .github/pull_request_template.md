## What and why

<!-- One purpose. Link the issue. Label a feature as a feature. -->

## Safety impact

<!-- Modes, allowlist, hard deny, auth, dashboard locality, relay:
     what changes, or "none". A client must never raise its own mode. -->

## Test evidence

<!-- Commands run, results, CI run ids. Say plainly what only CI
     or a real Windows PC can prove and was not run. -->

## Checklist

- [ ] No pairing key, scoped key, relay token or unredacted log anywhere
- [ ] No version bump (maintainer cuts releases and installer pins)
- [ ] Docs updated where behavior or limits changed, claims stay honest
