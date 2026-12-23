# Changelog

All notable changes to whisper-wazuh. The format loosely follows
[Keep a Changelog](https://keepachangelog.com/); versions are [semver](https://semver.org/).

## [Unreleased]

## [1.4.0] — 2026-12-23

Security release. It closes weaknesses that a security review found in the installer, the connector, the
log source and the release files. **Four kinds of setup need a change before you upgrade.** No field of
`data.whisper.*` changes.

**Before you upgrade, check these four.** What to do is in
[Upgrading](https://github.com/whisper-sec/whisper-wazuh/blob/main/docs/installation.md#upgrading).

1. **You use an API key and `api_url` (or `WHISPER_API_URL`) is a plain `http://` address on another
   host.** Enrichment and the log source stop until you use an `https://` address. The old version sent
   the key unencrypted, so replace the key as well.
2. **Your indexer is on another host, and its certificate comes from a CA this manager does not know.**
   The installer stops before it changes anything. Name the CA with `--indexer-ca <path>`. It also stops
   when it would have to send the indexer password over plain `http://`.
3. **Your own script or forwarder sends events in Whisper's format from its own location, or you changed
   `WHISPER_LOGS_SPOOL`.** These events raise no Whisper alert until you add their location to rule 100500
   or 100510.
4. **Your `<options>` line in `ossec.conf` is not valid JSON.** Until now the connector ignored such a line
   without a word. The installer now stops before it changes anything, and the connector stops with
   `# Error: Invalid options` in `integrations.log`, because the line may name domains that must not be
   sent.

**After you upgrade:**

- If you ever passed `--indexer-pass` on a command line, change that indexer password. `sudo` logs the
  command, and a manager that monitors its own authentication log keeps it in an alert.
- If you use `--logs`, re-run the installer with `--logs`. Installing the new `.deb` or `.rpm` alone does
  not change a running manager.
- Upgrade the manager itself to Wazuh 4.14.12 or later. Versions before 4.14.8 let an enrolled agent read
  any file on the manager, including the Whisper key file (CVE-2026-74034). The flaw is in Wazuh, and
  this release cannot fix it.

### Security

- **A JSON log can no longer imitate a Whisper alert.** Affects every install. Anyone who could write a line
  to a monitored JSON log could raise a Whisper verdict about any address, or keep an alert about their own
  event from appearing. The rules now accept Whisper events only from the connector and the log source.
- **The API key is only sent over HTTPS**, or to the manager itself. Affects installs with a plain
  `http://` `api_url`. There is no option to switch this off. Without a key, `http://` still works.
- **The indexer password is only sent to a verified indexer.** Affects installs that used `--indexer-url`
  with another host: the certificate was not checked, so someone on the network path could have read the
  password. The installer and the uninstaller now verify it, with the CA the manager already uses for its
  indexer when there is one.
- **The indexer password can stay off the command line**, with the new `--indexer-pass-file`.
  `--indexer-pass` still works and prints a warning.
- **Internal names stay inside.** Affects installs that watch alerts with DNS names. Names that can only be
  internal, such as `printer.local`, were sent to Whisper, and so were reverse lookups of private addresses,
  although the documentation said that private addresses are not. They are now skipped, and so are multicast and
  site-local addresses. For internal names under a public domain, see `exclude_domains` below.
- **One unreadable character in a log line no longer stops the enrichment of that alert.** Affects every
  install. An alert with text that is not valid UTF-8 was dropped, so its address was never looked up.
- **The log source no longer runs as root.** Affects installs with `--logs`. The scheduler starts it as
  root, and it now continues as the `wazuh` user before it opens any file.
- **The installer no longer follows links that the `wazuh` user could prepare.** Affects every install, but
  only when that account was already taken over: it could then make a run of the installer or uninstaller
  change other files as root. Copies of `ossec.conf` now go to `/var/ossec/var/whisper-backup`, which only
  root can read.
- **The files in the release tarball belong to root.** Affects installs from the tarball that was unpacked
  as root in a directory other users can enter. The files could then belong to an ordinary user of that
  host, who could change `install.sh` before or after you ran it. Delete such a directory, and use the
  files of this release for a later uninstall. The one-line installer and the packages are not affected.
- **You can check who built a release file.** From this version, every file has a signed build attestation.
  See [Check what you downloaded](https://github.com/whisper-sec/whisper-wazuh/blob/main/docs/installation.md#check-what-you-downloaded).
- **The one-line installer checks its download** against `SHA256SUMS` of the release and stops when it does
  not match.
- **`whisper-investigate` replaces terminal control characters** in everything it prints or writes. Reports
  quote text that others wrote, such as WHOIS records.
- **An answer from the API above 16 MiB is an error**, so a wrong or hostile `api_url` cannot use up the
  manager's memory.

### Changed

- **Every failed lookup writes one `whisper: error class=…` line to `integrations.log`**, with debug off
  too. Until now only a used-up query limit did.
- **The recommended Wazuh version is 4.14.12 or later.** The bundle is verified on 4.14.12. The installer
  prints a note on an older manager and continues.
- `wazuh-logtest` needs `-l custom-whisper` to test the Whisper rules, because they check the location.
- The installer stops, and changes nothing, when one of the files it installs is a symbolic link.
- `WHISPER_WAZUH_URL` takes an `https://` address, a `file://` address or a path, and no longer plain
  `http://`.
- `whisper-investigate` returns exit code 8, no longer 1, when `--mcp-url` is an address that must not get
  the key.
- An alert counts as Whisper's own by its rule group `whisper_enrichment`, no longer by a field of the
  event.
- The log source keeps its files small on its own: the spool moves to `.1` at 100 MiB and
  `whisper-logs.log` at 10 MiB, with one old copy of each. They used to grow without a limit.

### Added

- **`exclude_domains`**, a list of domains that are never sent to Whisper, each with its subdomains. Set it
  before you watch alerts that carry your own names. Also as `WHISPER_EXCLUDE_DOMAINS`. See
  [Internal domain names](https://github.com/whisper-sec/whisper-wazuh/blob/main/docs/installation.md#internal-domain-names).
- The installer and the uninstaller have the options `--indexer-pass-file`, `--indexer-ca` and
  `--indexer-insecure`.
- `WHISPER_WAZUH_SHA256` for the one-line installer: the checksum the bundle must have, for example when it
  comes from your own mirror (`WHISPER_WAZUH_URL`).

### Fixed

- **Repeated alerts are no longer looked up again each time** on a manager where the log source ran before
  the first enrichment. It left the shared cache unwritable for the connector, which used up the query
  limit. Running the installer again repairs such a manager.
- **`uninstall.sh` no longer damages `ossec.conf`** when one of the two marker comments around the
  integration block is missing. It stops and changes nothing. If the restart fails, it also puts
  `ossec.conf` and the rules back.
- **An IPv4 address that arrives in its NAT64 form** (`64:ff9b::…`) is looked up as that IPv4 address. It
  used to be looked up as an unknown IPv6 address.
- **Running the installer again keeps the `<options>`** of the integration block. It used to remove them, so
  you had to add them again after each upgrade.
- The documentation no longer shows v1.0.0 as the version to pin. Do not pin a version older than v1.3.0:
  earlier ones can write the API key to `ossec.log`.

## [1.3.0] — 2026-12-23

Repairs the on-demand CLI and enrichment without an API key, takes the verdict from the graph's own
assessment, and adds file hash, CVE, JA3 and URL lookups. **Some field values and rules change**: read
[Upgrading](docs/installation.md#upgrading) before you update dashboards, saved searches or your own
rules.

### Added

- **File hash, CVE and JA3 lookups.** The connector reads `syscheck.sha256_after`,
  `data.vulnerability.cve` (not for `Solved` alerts) and `data.tls.ja3.hash`. Each costs one query.
  They run for alerts in the trigger groups `syscheck`, `vulnerability-detector` and `suricata`, so
  nothing changes for an existing install that watches none of these. File integrity can cause many
  lookups on a busy manager; see
  [how to narrow it](docs/installation.md#adding-file-hashes-cves-and-ja3).
- **Full URL lookups**, off by default (`extra_enrichments: ["url_lookup"]`). They can find a malicious
  file on a trusted host. The user name, password, path parameters (such as `;jsessionid=`), query
  string and fragment are removed before the URL
  is sent.
- **Threat actors and ATT&CK techniques** in `data.whisper.threat_context`, for `suspicious` and
  `known_bad` IPs and domains. Attribution data is sparse, so a missing list does not mean "no actor".
- **Domain age** in `whois.created` and `whois.age_days`.
- `whois.registrar_id`, `whois.previous_registrar_id` and `asn.org`.
- **New rules:** 100507 (domain registered in the last 30 days, level 8), 100508 (named threat actor,
  level 12), 100550 (CVE known to be exploited, level 12) and 100551 (CVE rated HIGH or CRITICAL without
  known exploitation, level 3). 100507 and 100508 replace the alert of the verdict rule they refine.
- **A log line when the query limit is used up.** `integrations.log` gets one
  `error class=rate-limit` line per run, with debug off too. Without a key it names the limits and where
  to get a free key.
- `whisper-investigate` accepts ASNs and network prefixes for the investigations that take them.
- The documentation states the limits without an API key, recommends a dedicated key for steady use, and
  lists [what each indicator type sends to Whisper](docs/installation.md#what-is-sent-to-whisper).

### Changed

- **The verdict follows the graph's own assessment** instead of a feed list frozen in July 2026. Sites
  such as GitHub and public resolvers such as `8.8.8.8`, which the graph has assessed as clean, are now
  `known_good` and no longer `suspicious` or `unknown`. Hosts with evidence against them are never below
  `suspicious`. See [the gates](docs/whisper-to-wazuh-mapping.md#6-explain--verdict--level--rule-level).
- **`threat_feed.categories` holds the graph's category slugs** (`c2`, `phishing`, `tor`,
  `blacklists`) and no longer names such as `C2 Servers`. Update filters that use the old names.
- **`risk_score` is the graph's reconciled score.** It can be lower than before for hosts that an
  allowlist vouches for. Review thresholds.
- **`asn.reputation` holds `score` and `category`** in place of the four older scores.
- **`prefix` and `prefix_threat` describe the prefix announced in BGP**, so they can differ from older
  alerts for the same IP.
- **Web links and look-alike domains are opt-in.** Add `"links"` and `"variants"` to
  `extra_enrichments` to keep `data.whisper.links` and `data.whisper.variants`.
- **Fewer queries per alert:** at most 6 for a domain (was 23) and 4 for an IP.
- **Rule 100504 says "no threat verdict for …"** instead of "no graph data for …", which was wrong for
  indicators the graph knows.
- **`whisper-investigate --format json` returns a new result object** with `markdown`, `coverage`,
  `complete` and `steps`. The old `derived` block is gone.
- **`whisper-investigate --workflow indicator-enrichment` returns the threat context** (feeds, actors,
  techniques and tags). The enrichment profile it used to return is now the default report.
- **Domain investigations such as `attack-surface` refuse an IP address** and say which kinds they take.
- `schema_version` is `1.1`. The full list of changed fields is in
  [the mapping](docs/whisper-to-wazuh-mapping.md#45-what-changed-in-11).

### Fixed

- **`whisper-investigate` works again.** It called a tool that the Whisper server no longer has, so every
  investigation failed with `Unknown tool`. Each `--workflow` name now calls its own tool, and an unknown
  name is refused with the list of valid ones.
- **IP enrichment without an API key has its network, prefix and location again.** The API refused the
  old query for callers without a key, and the alert only said
  `context enrichment degraded (query)`.
- **Rule 100506 had stopped matching.** It looked for a Cobalt Strike JARM fingerprint, and the graph no
  longer holds JARM fingerprints. It now fires on any named malware family, shows the family in the
  text, and is level 7 (was 12), because unrelated servers can share a TLS fingerprint.
- **City and registrar are readable names** and no longer ids such as `geoname:2950159` and `iana:292`.
  Searches on the old ids need `whois.registrar_id` or the new names.
- **`permalink` opens the Whisper console** (a free account is needed) instead of a page that returned
  404. It is set for IPs and domains only.
- **Withheld WHOIS contact data is no longer shown as an empty list.** The fields are left out, and
  `unmapped_summary` says that the plan does not include them.
- **The installer recognises a Wazuh 5.x manager** and stops before it changes anything, with a message
  that says the bundle supports 4.x only. It used to report `wazuh-control not found`.

### Wazuh 5.0

- [The assessment](docs/wazuh-5.md) was repeated on the 5.0.0 release. **The bundle does not work on
  Wazuh 5.0**; stay on 4.x.

### Security

- **A key file with more than one line no longer puts the API key in `ossec.log`.** Versions up to 1.2.2
  failed on such a file, and Wazuh logged the error together with the key. The connector now reads the
  first line only and never repeats a key it cannot use. If enrichment never worked for you, search
  `ossec.log` for `Invalid header value`, and replace the key if you find it there.
- **Text after `%` in an IPv6 address is dropped.** It was sent to Whisper as part of the address.
- **A line break in an alert field can no longer start a new line in `integrations.log`.**

### Removed

- The connector's built-in feed-to-category table. Categories come from the graph.
- `asn.reputation.threatDensityScore`, `graphMetricsScore`, `historicalScore` and `prefixAgeScore`.

## [1.2.2] — 2026-11-13

### Fixed

- The enrichment connector now reads the engine's coverage assessment and carries it in
  `data.whisper.coverage.data_coverage`. An indicator the engine did not assess no longer counts
  as `known_good` because of an allowlist or trust signal: it is reported as `unknown` (rule
  100504) unless a hard-bad flag or threat evidence applies. The default endpoint returns the
  coverage data. If you point the connector at an endpoint that does not, the connector falls
  back to its reduced query, which carries no score, level or feed data.

### Documentation

- Added [`docs/wazuh-5.md`](docs/wazuh-5.md), the assessment of the bundle on Wazuh 5.0.0-rc2: it
  is not compatible yet, because the XML rules, the `<integration>` hook and the 4.x indexer
  template do not apply. The README status now says so.
- The same document records a spike of an enrichment path that needs no `<integration>` hook, with
  the trigger, indexer permissions, mapping and query, and recommends no build before Wazuh 5.0
  reaches general availability. The shipped bundle is unchanged.

## [1.2.1] — 2026-10-09

### Fixed

- Corrected the project's published release status and documentation links, which pointed to an
  outdated release.

## [1.2.0] — 2026-09-10

Hardens the enrichment connector after the `wazuh/integrations` maintainer review, moves the rule
IDs out of the crowded `1002xx` band, and aligns the licence metadata with the MIT relicense.
**Upgrading from 1.1.0 changes rule IDs**; see the notes under each item.

### Changed

The first two changes come from the maintainer review of the `wazuh/integrations` submission.

- **Rule IDs moved out of the `100200`–`100249` band.** Enrichment is now `100500`–`100506` and
  the agent-activity log source `100510`–`100515`: a uniform `+300` shift, structure and levels
  unchanged. The old band collided with three integrations already in `wazuh/integrations`
  (`1password`, `socradar_ti_feeds`, `endian_mercury_utm`) and with the `100200` starting point
  Wazuh's own custom-rules docs use. analysisd keeps only the first rule carrying a duplicated ID
  and silently drops the rest, so a colliding ruleset stopped working with nothing but a line in
  `ossec.log`. **Upgrading:** re-run `install.sh` with the same flags as the original install
  (add `--logs` if the log source is installed, or its old `100210`–`100215` rules stay on disk),
  re-add any `<options>` you had (the installer re-renders the block), and repoint dashboards or
  saved searches keyed on the old IDs — see [Upgrading](docs/installation.md#upgrading).
- **A wall-clock budget for the synchronous integratord callout.** integratord runs integrations
  serially, one alert at a time, and nothing bounded the total: up to nine queries per IOC, several
  IOCs per alert, each with three retries under a 60 s backoff cap. An unreachable API measured
  87 s per alert and a rate-limited one 180 s, with every other integration blocked behind it. Now
  one per-invocation `deadline` (`<options>`, default `20` s) is checked before every IOC and
  threaded into every query, so per-request timeouts and retry backoff shrink to what is left and
  a retry never sleeps past it; a SIGALRM hard ceiling at deadline + 1 s backs that up when a
  socket operation itself stalls (a dripping response, a hung resolver); the backoff cap is `5` s;
  and `max_iocs` (default `5`) bounds enrichment work per alert (cache hits do not count). An
  outage now costs seconds: measured live on integratord, a two-IOC alert against a blackholed API
  took 22 s (was 87 s) and against a 429 + `Retry-After: 60` server 17.5 s (was 180 s for one IOC).
  New skip reasons `deadline` and `max-iocs`; a context query cut by the deadline notes
  `context skipped (deadline)` and the verdict is kept.
- **Licence metadata says MIT everywhere.** The project was relicensed from Apache-2.0 to MIT
  (matching the Whisper SDKs; still GPLv2-compatible), but only `LICENSE` changed at the time. The
  package metadata (`.deb`/`.rpm`), the README, CONTRIBUTING and the `wazuh/integrations`
  submission notes now say MIT too, and the three script headers defer to the repository's
  `LICENSE` instead of naming a licence (the copy contributed to `wazuh/integrations` is under that
  repository's AGPL-3.0, and a header naming MIT there was misleading).

## [1.1.0] — 2026-07-31

Adds the **keyed tier** — the agent-activity log source — alongside the v1.0.0 enrichment
connector, and clarifies the keyless/keyed model across the docs. The enrichment path is
unchanged; the log source is opt-in (`install.sh --logs`).

### Added

- **Agent-activity log source** (`whisper-logs`, the *keyed* tier) — an opt-in (`install.sh --logs`)
  scheduled poller that pulls a tenant's own agent activity from the Whisper control plane (`op:logs`)
  and writes it into Wazuh as `data.whisper_agent.*` alerts: DNS allow/refused, egress connections,
  and identity allocation. Runs from a 60s `command`-wodle into a JSON spool (or the analysisd socket),
  keeps an incremental cursor, and raises a **telemetry-gap alert** (rule 100215) when a poll truncates
  its window rather than dropping rows silently. New rules `whisper_agent_rules.xml` (100210–100215,
  group `whisper_agent_activity` — disjoint from enrichment, no feedback loop). Reuses the connector's
  Whisper client / auth / dedup DB / socket via import — one client, one key, one cache; the enrichment
  path is unchanged. Configurable via `WHISPER_LOGS_*`. Docs: [installation](docs/installation.md#the-agent-activity-log-source---logs),
  [architecture](docs/architecture.md#the-agent-activity-log-source-the-keyed-tier), and mapping §14.

## [1.0.0] — 2026-07-27

First release — a Wazuh integration that enriches alerts with context from the Whisper
infrastructure graph. Tested on **Wazuh 4.14.5**; stdlib-only Python 3.10 (the manager's bundled
interpreter); bring your own Whisper API key.

### Added

- **Per-alert connector** (`custom-whisper`) — extracts network IOCs from matching alerts,
  enriches them against the Whisper graph, and writes back an evidence-graded enrichment alert via
  the analysisd socket (Pattern A, like the built-in VirusTotal integration). The verdict is
  derived from *evidence* (feed categories + node flags), never copied from the raw score —
  "trust never overrides threat".
- **Enrichment fields** (`data.whisper.*`) — verdict, risk_score, level, threat_feed, tags,
  ASN + reputation, prefix + registered-prefix threat, geo; for domains also DNS / WHOIS / SPF /
  web-links / lookalike variants. Confirmed-malicious node flags (C2 / malware / phishing / …)
  derive `known_bad`. Opt-in `tls_fingerprint` (Cobalt-Strike JARM → rule 100206).
- **Rules** (`whisper_rules.xml`) mapping the verdict to an alert level; the **indexer template**
  typing `data.whisper.*` (analysisd stringifies everything); a **SQLite dedup** cache so an
  indicator isn't re-looked-up on every alert within a TTL.
- **On-demand CLI** (`whisper-investigate`) — runs heavy Whisper *workflows* (e.g. the 81-step
  Threat Investigation) via the Whisper MCP server and prints a Markdown/JSON report.
- **install.sh / uninstall.sh** — safe, idempotent install (indexer template PUT, `ossec.conf`
  patch with rollback, restart + verify). `--api-key-file` provisions the API key from a file
  (never on a command line); `--group` selects the trigger rule groups.
- **Distribution** — a one-line `bootstrap.sh` installer, versioned release tarballs, and `.deb` /
  `.rpm` packages (built with `nfpm`) that stage the bundle for `apt`/`yum` and config management.
  A tagged `v*` push builds all of them, with `SHA256SUMS`, into a GitHub Release.
- **Tests & CI** — 236 unit tests + `ruff`, run on every PR (Python 3.10 & 3.12); an end-to-end
  acceptance runner (`tests/e2e/run_acceptance.py`, `make dev-acceptance`) exercising TC-01..TC-22
  against a live single-node stack.
- **Docs** — [architecture](docs/architecture.md), an
  [installation & configuration guide](docs/installation.md), the
  [Whisper→Wazuh mapping](docs/whisper-to-wazuh-mapping.md), the
  [acceptance criteria](docs/mvp-acceptance-criteria.md), and a captured
  [scenario](docs/scenarios/01-tor-ip-enrichment.md).

[Unreleased]: https://github.com/whisper-sec/whisper-wazuh/compare/v1.4.0...HEAD
[1.4.0]: https://github.com/whisper-sec/whisper-wazuh/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/whisper-sec/whisper-wazuh/compare/v1.2.2...v1.3.0
[1.2.2]: https://github.com/whisper-sec/whisper-wazuh/compare/v1.2.1...v1.2.2
[1.2.1]: https://github.com/whisper-sec/whisper-wazuh/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/whisper-sec/whisper-wazuh/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/whisper-sec/whisper-wazuh/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/whisper-sec/whisper-wazuh/releases/tag/v1.0.0