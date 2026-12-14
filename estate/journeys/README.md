# HTTP and browser service journeys

A service journey checks the HTTP contract from a named client vantage. Its
one-shot runner writes a node_exporter textfile, so the site's existing
VictoriaMetrics, vmalert and notification policy can use the results. A
healthy process need not serve a correct response. A correct response may
serve old data. Each condition is visible independently.

## Declare a journey

Start with [the Workbench example](workbench.example.json) or declare a GET
for each step of another service's read-only path. Give the
journey, service, vantage and steps stable lowercase tokens of up to 63
characters. `overall` is reserved. The instance must match the journey
identity. Use the client path operators actually use. Choose a host allowed to
reach that path, independent of the service host for public checks. The
example's loopback origin is for a disposable fixture.

The origin is a plain HTTP or HTTPS authority with an optional port. HTTPS
uses the host's standard certificate verification. Set explicit HTTP only
for a client path whose service owner permits it. The worker makes at most
eight requests per attempt, in declaration order, with one overall deadline
of 0.1 to 30 seconds and a per-response limit of 1 byte to 1 MiB. The default
is anonymous. Redirects are observed without following them.
Every GET step has a fixed origin-relative `path`. Its expected `status`
defaults to 200. For a redirect, set the status and the exact origin-relative
`location` when the destination is part of the promise. Declare a separate
step for the expected redirect destination if it also needs checking.

A step can require:

- `html_ids` for stable server-rendered control IDs. This checks HTML source.
  Browser behavior and workspace continuity require the app's browser test.
- `json_equals` for exact JSON values keyed by JSON Pointer. The empty pointer
  selects the whole document. An empty assertion object still requires JSON.
  Missing values and explicit `null` are distinct. Empty arrays can be the
  expected result.
- `freshness` for a JSON `timestamp` pointer and `max_age_seconds`. Timestamps
  may be Unix seconds or ISO 8601 with a timezone. Invalid, missing or
  future-dated values are unknown. A valid old timestamp marks the data stale
  while the HTTP assertions can still succeed.

Use these fields to describe existing public or authorized private contracts.
Keep request configuration free of credentials and personal query material.
There is no arbitrary request method, request body, header, command or plugin
configuration. The `workbench_query` step sends the fixed, bounded read-only
`SELECT incident_id FROM incidents ORDER BY incident_id LIMIT 1` through
Workbench's normal `/api/explore` query route. It verifies the schema,
column, result shape, matching pivot identifier and source disclosure. It
accepts a valid empty incident table and an honestly disclosed stale or
unavailable feed. For a configured controlled retained record, declare a GET
on `/api/incidents/CONTROLLED_ID` and require
`/rows/0/incident/id` to match in `json_equals`. Use a controlled fixture for
negative results. Workbench's private monitoring issue also covers browser
persistence, which this HTTP check leaves to the application test.

## Authenticate a read-only journey

For a service that already accepts HTTP Bearer credentials, add
`"authentication": "bearer"` to the top-level journey declaration. Set
`origin` to the service's verified HTTPS authority. Declare a protected GET
and assert the response contract of the read-only account. A status check
alone cannot prove that the server enforced authentication. The fixed
Workbench query still sends only its built-in read-only request.

Use a dedicated service credential scoped to the intended audience and read
operations. The runner reads the file once per attempt and supplies the
token only in the Authorization header of the configured origin's explicit
requests. Responses cannot select a new origin or cause another request.
This check requires an existing token. Interactive login, browser cookies,
JavaScript and workspace persistence remain application test concerns.
[Bearer header contract](https://www.rfc-editor.org/rfc/rfc6750#section-2.1)

The installed service reads
`$HOME/.config/constellation/journey-credentials/$identity.bearer`. Prepare
that file before starting the service. It must be a regular file owned by
the runner account, with mode 0400 or 0600. Use the raw ASCII bearer token
with an optional final LF and a maximum file size of 4096 bytes. Keep the
file in an operator-controlled directory and outside the journey definition,
release, and textfile tree. A mounted file at the service path works if it
meets the same conditions. For an explicit local invocation, pass its path as
`--credential-file` with the normal `python3 -I` invocation. The account that
runs the journey can read the token, including its other processes.

To install or atomically rotate an approved token from an existing private
file, run as the account that owns the journey. Set `credential_source` to
that file path and `identity` to the declared journey token.

```sh
: "${credential_source:?Set the authorized private token file path}"
: "${identity:?Set the journey identity from the JSON}"
credentials="$HOME/.config/constellation/journey-credentials"
install -d -m 0700 "$credentials" || exit 1
staged=$(mktemp "$credentials/.$identity.XXXXXX") || exit 1
if ! cat -- "$credential_source" >"$staged" || ! mv -fT -- "$staged" "$credentials/$identity.bearer"; then
  rm -f -- "$staged"
  exit 1
fi
```

A missing, unreadable or inadmissible credential publishes a fresh overall
`authentication_failure` with `credential_unavailable` in the journal. No
request is made in that attempt. A rejection by the server reports
`http_access_refused`. Check for the next real success after rotating the
token. Rotation at the same file path preserves the journey's history.
`--check-config` validates the declaration without opening the credential.

## Check a sign-in and a protected browser action

Use `"authentication": "browser"` for an application with an HTTPS,
same-origin HTML sign-in form. The form needs a named username input of
type text or email and a password input. The submit control must send the
form with POST to the same origin. Use a dedicated read-only application
account. A browser click invokes the application's own behavior, so select
an action the account and service owner permit on every scheduled run.

In place of `max_body_bytes`, add a `browser` table describing the form
and its result markers. This example shows the authentication and step
portion of a declaration.

```json
{
  "authentication": "browser",
  "browser": {
    "login_path": "/sign-in",
    "username_id": "user",
    "password_id": "password",
    "submit_id": "submit",
    "ready_id": "workspace",
    "rejected_id": "login-rejected",
    "expired_id": "session-expired"
  },
  "steps": [
    {"id": "open_account", "path": "/account", "visible_id": "account"},
    {"id": "read_account", "click_id": "read", "visible_id": "read-result"}
  ]
}
```

Set each step to one explicit navigation or click and a visible element ID
that demonstrates its result. For a click, the success element must become
visible after the action. The runner publishes a separate `login` step and
stops application steps at the first failure. It reports sign-in rejection
or expired session as `authentication_failure` and preserves the last
successful attempt until the next real success. The browser itself processes
page resources within the declared deadline and service memory limit.

Provision `$HOME/.config/constellation/journey-credentials/$identity.browser.json`
with an approved private JSON file containing only `username` and `password`
strings. Follow the private-file and atomic rotation procedure above,
using the `.browser.json` suffix in place of `.bearer`. The same owner,
mode and 4096-byte file limit apply. The unit automatically uses the suffix
for the chosen authentication mode. A manual run may use `--credential-file`.
Missing or inadmissible credentials report `credential_unavailable` before
starting the browser.

The optional browser runtime uses Bubblewrap with unprivileged namespaces,
installed Node.js, Playwright and a sandbox-capable Chromium. The locally
tested combination is Bubblewrap 0.9, Node 24, Playwright 1.63.0 and
Chromium 153. Install the reviewed Playwright package
in an operator-owned location. Use a per-instance service drop-in to give
Chromium enough memory and tell the runner where to find its approved
dependencies. After copying the units below, run
`systemctl --user edit "constellation-journey@$identity.service"` and enter
this after replacing the Node and Chromium paths with the installed paths.

```ini
[Service]
MemoryMax=768M
Environment=NODE_PATH=%h/.local/share/constellation/journey-browser/node_modules
Environment=CONSTELLATION_JOURNEY_NODE=/usr/bin/node
Environment=CONSTELLATION_JOURNEY_CHROMIUM=/absolute/path/to/chromium
```

Each attempt starts an isolated browser profile and uses Chromium's normal
TLS verification. Its certificate trust must work from a fresh profile.
Browser HTTP traffic is restricted to the declared HTTPS authority,
including on redirects. The browser processes and memory-backed profile
belong to the attempt's PID namespace. They are retired when the helper
exits or the runner stops it, including on deadline or on Ctrl-C or
SIGTERM in a manual invocation. The runner records no page content,
cookies, screenshots or traces. Third-party sign-in, MFA, multiple origins
and persistence across timer occurrences are outside this browser contract.
[Playwright browser contexts](https://playwright.dev/docs/api/class-browser), [Linux PID namespace lifecycle](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html)

## Run with the existing textfile scraper

The user timer uses the existing five-minute cadence, with persistent catch-up
following downtime. To change the cadence, set a systemd timer override for
the particular instance. Keep the interval, the HTTP deadline, and alert
thresholds consistent. The user manager needs to remain active while the
operator is logged out. Use the existing node_exporter user's state and
textfile directory on the selected vantage.

Run these commands from the verified site release root or the approved
Monitor source checkout. Prepare a config in `config` and set `identity` to
its stable journey token. For an authenticated journey, provision the private file
with the preceding procedure before starting it. Verify that the scraper on
this vantage already reads `$HOME/.local/state/constellation/textfile`.

```sh
: "${config:?Set the journey JSON path}"
: "${identity:?Set the journey identity from the JSON}"
source_dir=estate/journeys
if [ -d tool/journeys ]; then
  source_dir=tool/journeys
fi
install -d "$HOME/.local/lib/constellation" "$HOME/.config/constellation/journeys" "$HOME/.config/systemd/user"
install -m 0644 "$source_dir"/{constellation-journey.py,constellation-browser.mjs} "$HOME/.local/lib/constellation/"
install -m 0644 "$source_dir"/constellation-journey@.{service,timer} "$HOME/.config/systemd/user/"
install -m 0644 "$config" "$HOME/.config/constellation/journeys/$identity.json"
python3 -I "$HOME/.local/lib/constellation/constellation-journey.py" --instance "$identity" \
  --config "$HOME/.config/constellation/journeys/$identity.json" --check-config
systemctl --user daemon-reload
```

For a browser journey, add its runtime drop-in before starting the instance.

```sh
systemctl --user start "constellation-journey@$identity.service"
systemctl --user enable --now "constellation-journey@$identity.timer"
systemctl --user list-timers "constellation-journey@$identity.timer"
```

Check the textfile, the service journal and the same metrics from
VictoriaMetrics after the next scrape. Then confirm that a scheduled run
advances the actual last-attempt timestamp. A manual run alone only witnesses
manual execution. For approved rollback, restore the earlier definition and
rule revisions, or disable the timer and stop the service before retiring its
own `.prom`, `.lock`, and config. For a retired authenticated journey,
remove its private file and revoke its now-unused credential through the
service's normal credential owner. Leave shared scraper state alone.

## Observe and alert

All series use `journey`, `service` and `vantage` labels. The scraper supplies
its usual site and scrape identity labels. `constellation_journey_outcome`
is one-hot by `step` and `outcome`, including `step="overall"`. Successful
attempts, semantic failures, timeouts, transport failures, access refusals,
runner failures, and skipped steps have distinct values. Duration and
last-success timestamp gauges also have `step` labels. First and last attempt
timestamps and consecutive failures are per journey. Timestamps are Unix
seconds and durations are seconds. No last success emits zero.

`constellation_journey_data_state` is one-hot by step and state. States
include current, stale, unknown, unavailable, unconfigured and not checked.
`constellation_journey_data_age_seconds` is present only when the runner can
calculate the source age from a declared timestamp. The Workbench check
preserves an explicit stale feed, an unconfigured source, and an unavailable
source separately. Its reported handover sync status remains unknown. An
explicit handover export freshness objective can still flag an old export.

Metric history survives runner restarts for the same definition. A changed
definition starts new history because an earlier result checked a different
contract. Each attempt atomically replaces the measurement and history in
one textfile. Logs contain only configured step IDs and fixed outcome codes.
Responses, URL and query text, credentials, and returned identities stay out
of the runner's textfile and journal. A broken definition, inaccessible
output, or terminated runner can leave the prior textfile in place. Alert on
its last attempt age even while node_exporter continues scraping it.

Put journey rules in the normal site policy. Bind each required journey to the
expected `job`, `instance`, `journey`, `service`, and `vantage`, so an absent
series has a declared subject. Apply the site's definition pin, deployment
trial and existing notification routing. For a single journey configured as
shown below, the following query detects a stopped runner after 15 minutes,
or a missing series at startup. Set an alert `for` duration suited to the
scrape and timer cadence.

```promql
absent(constellation_journey_last_attempt_timestamp_seconds{job="node",instance="client.example.invalid:9100",journey="workbench-explore",service="workbench",vantage="private-client"})
or time() - constellation_journey_last_attempt_timestamp_seconds{job="node",instance="client.example.invalid:9100",journey="workbench-explore",service="workbench",vantage="private-client"} > 900
```

Use `consecutive_failures >= 2` for repeated failures, gated on a current last
attempt. Compare `time()` with the last success once it is nonzero, or with
the first attempt when no success exists yet. Suppress that last-success
condition while `outcome{step="overall",outcome="skipped"} == 1` for a current
attempt of a held journey. Set `"held": true` in the declaration to publish
that state while keeping the schedule active. Check freshness separately for
steps with a declared freshness objective. A successful serving attempt resets
its failure count. A current data reading clears the stale-data condition.
Keep alert identities tied to the declared journey and avoid using response
values in labels. A condition opens or resolves under the existing vmalert
policy and grants no correction authority.

Run the collector and journey tests locally with:

```sh
python3 -m pytest -q estate
```

The HTTP fixtures bind loopback and skip when the environment denies sockets.
The authenticated fixtures use `openssl` to generate a temporary loopback
certificate and verify it with the runner's normal TLS checks.
To exercise the browser fixture, make the installed Playwright package
available through `NODE_PATH` and set `SITE_TEST_JOURNEY_CHROMIUM` to the
approved Chromium executable. The fixture first confirms an untrusted
certificate fails, then pins the generated loopback certificate key in its
own test executable for the remaining checks.
To test the real Workbench handler, set `WORKBENCH_SOURCE` to a reviewed
Workbench checkout with Explore, including the retained incident fixture.
The cross-component test exercises the workspace, query and incident pivot,
then observes a stale and recovered source over loopback.

```sh
WORKBENCH_SOURCE=/path/to/reviewed/workbench python3 -m pytest -q estate/journeys
```
