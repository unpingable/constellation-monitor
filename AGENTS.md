# Working in Constellation Monitor

Monitor owns bounded discovery and consumer-indexed present reliance. Pulse
owns the repository's evidence records, receiver custody, freshness, and replay
mechanics. Do not collapse these into NQ diagnostic judgment, Nightshift
consequence handling, Docket mutation, or action authorization.

Preserve existing crate names, binary names, wire schemas, and protocol
identities. Prefer the smallest relevant command from `HOWTO.md` and inspect
source-defined usage before documenting flags.
Do not add a generic execution or provider framework to connect components.

Discovery output is not acquired evidence. Signed evidence is not receiver
custody. Custody is not currentness. Current support is scoped, expires, and
does not authorize action. Tool availability and transport locators are not an
authority boundary.

For an existing campaign, inspect its durable checkpoint, exact producer
identity, journal/log advancement, artifacts, and terminal record before doing
new work. Resume supervision of the original producer when possible. Do not
restart, duplicate, or replace it based only on supervisor loss. If state cannot
be reconciled, preserve the evidence and use the campaign's indeterminate
fallback.

## Source and deployment

- `unpingable/constellation-monitor` is the canonical public product source
  for Monitor and Pulse. The Monitor integration steward reviews changes and
  integrates them into `dev/operator-beta` after the public workspace checks.
- `unpingable/constellation-monitor-private-history` preserves development
  history and private material. Direct product development to the public line.
- Bring accepted private fixes to `dev/operator-beta` by curated source port
  and record the correspondence between source revisions, file digests and
  the resulting public change.
- The deployment owner controls rollout and maintains deployed artifact
  pins in the deployment registry.

Review the [public source-cut policy](PUBLIC_RELEASE.md) before porting.

For code changes, the repository's standard checks are:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
```

Documentation-only work may use lightweight source and diff checks without a
build. Never claim an unrun check passed.
