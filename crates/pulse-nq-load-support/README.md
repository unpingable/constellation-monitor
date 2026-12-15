# Load support receipt health

The read-only resolver accepts a Nightshift present-evidence query on stdin.
Without arguments it returns the closed `nightshift.qualified_support.v1`
object that Nightshift validates. To inspect receipt health, use the same
configuration and query with the operator report.

```sh
export PULSE_LOAD_SUPPORT_CONFIG=/absolute/load-support.json
pulse-support-resolver --report < query.json |
  jq -e '{receipts_read, encountered_receipt_failures, standing: .support.standing}'
```

`receipts_read` counts attempted active receipt reads. A nonzero
`encountered_receipt_failures` means the scan encountered read, parsing,
canonicalization, signature, binding or clock-order failures. Investigate
even if another receipt provided current support. Each count applies to
this scan only. The resolver never inspects the archive. Nightshift receives
only the support object and does not monitor these counters.

Intake alone maintains the dedicated receipt directory. Use the same version
of intake and resolver. On upgrade, ingest a fresh acquisition to migrate
an oversized flat store. Resolution refuses a partial view if it encounters
more than eight active JSON entries or 64 directory entries. A normal scan
reads at most eight 128 KiB receipts plus one overflow byte each.

Before publishing into a full store, intake retains the newest verified
receipt on this boot, any newest reversed-clock candidate on this boot and
one other failed record for diagnosis. It atomically moves superseded files
and abandoned receiver temporaries into `archive/` without replacement.
Replay looks up the acquisition in both locations and never renews custody.
Back up both directories together and provision space for retained history.
After interrupted intake, reconcile the original acquisition ID before retry.
