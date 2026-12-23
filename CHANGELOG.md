# Changelog

All notable changes to whisper-wazuh. The format loosely follows
[Keep a Changelog](https://keepachangelog.com/); versions are [semver](https://semver.org/).

## [Unreleased]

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

[Unreleased]: https://github.com/whisper-sec/whisper-wazuh/compare/v1.3.0...HEAD
[1.3.0]: https://github.com/whisper-sec/whisper-wazuh/compare/v1.2.2...v1.3.0
[1.2.2]: https://github.com/whisper-sec/whisper-wazuh/compare/v1.2.1...v1.2.2
[1.2.1]: https://github.com/whisper-sec/whisper-wazuh/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/whisper-sec/whisper-wazuh/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/whisper-sec/whisper-wazuh/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/whisper-sec/whisper-wazuh/releases/tag/v1.0.0