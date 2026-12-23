# Wazuh 5.0 compatibility

**Status (Wazuh 5.0.0 GA, observed 2026-12-23): not compatible.** On a 5.0.0 manager the bundle
enriches nothing: the installer refuses to run, the XML rules are not loaded, and the manager's
configuration schema rejects the `<integration>` hook that triggers the connector. **Stay on Wazuh
4.x to use this bundle.** The 4.x line is still maintained (4.14.12 was published 2026-12-21) and the
bundle is verified on **4.14.12**, the recommended minimum.

A prototype of a hook-free enrichment path (option (b), [below](#option-b-spike)) works on the same
5.0.0 images: an enrolled agent produced a finding with a public IP, and a poller on the indexer API
stored its Whisper enrichment with no manual step. It is not a shipped feature. Whether to build it is
[still open](#decision).

## What 5.0 changes

From Wazuh's own documentation for 5.0.0:

- The installation moved from `/var/ossec` to `/var/wazuh-manager`, the configuration to
  `/etc/wazuh-manager`, and `wazuh-integratord` is no longer shipped
  ([release notes](https://github.com/wazuh/wazuh/blob/v5.0.0/docs/ref/release-notes.md)).
- There is no `<integration>` section, and an integration that adds data to an alert has "no
  equivalent mechanism in 5.x"
  ([integratord migration guide](https://github.com/wazuh/wazuh/blob/v5.0.0/docs/guide/migration/integratord-notifications.md)).
- Alerts are replaced by findings. The manager's engine has no rules: detectors in the indexer match
  events against rules in Sigma format, and a rule produces findings only after a detector includes it
  ([rules](https://documentation.wazuh.com/5.0/user-manual/data-analysis/rules.html)).
- A 4.x manager cannot be upgraded in place. 5.0 needs a fresh install.

The measurements below confirm the first three on a running stack.

## Test environment

- Stack: [`wazuh/wazuh-docker`](https://github.com/wazuh/wazuh-docker) tag `v5.0.0`, `single-node/`,
  vendored under [`dev/wazuh-5-single-node/`](../dev/README.md#wazuh-50-assessment-stack). Run with
  `make dev5-up`.
- Images (all `5.0.0`, digests read from Docker Hub and pulled 2026-12-23, linux/arm64):
  - `wazuh/wazuh-manager@sha256:ae653083a01e0cd7c442e21e903e1f55184a331ef9269ecbbafee8866ad4c171`
  - `wazuh/wazuh-indexer@sha256:1be5e14fe24ad87935f8f7fd1b8a801ccb3829dac61ad7d2299ca508fd34d61e`
  - `wazuh/wazuh-dashboard@sha256:8cada682eeda00c522f2926ee7e4a944db0a8e145c72d4021f251da09fea2db1`
  - `wazuh/wazuh-agent@sha256:d87b12ff626ac3719fa6a6d3b5773fa7120788b24f76b1c3c862a9eeab1d5ef6`
- The manager's `VERSION.json` says version `5.0.0`, stage `rc3`, commit `79ad72d`. This is the GA
  image: the `v5.0.0` tag of `wazuh/wazuh` carries the same `rc3` stage label. Indexer: OpenSearch
  3.6.0 with the Wazuh plugins at 5.0.0.1.
- Host: Docker on aarch64 (Apple silicon), 7.7 GB for the Docker VM, indexer heap 1 GB,
  `vm.max_map_count = 262144`. All three services reported healthy.
- TLS material: `make dev5-certs`, which runs Wazuh's 5.0.0 certificate tool in a throwaway container
  with no network, after its SHA-256 matches the pin in the `Makefile`.
- Bundle under test: v1.2.2, unmodified, for every probe. The installer was also run from the 1.3.0
  source, which adds the 5.x check.

## Results

| Dependency | On 4.14.5 | On 5.0.0 GA (observed 2026-12-23) | Verdict |
|---|---|---|---|
| Installer (`install.sh`) | finds `/var/ossec/bin/wazuh-control`, edits `ossec.conf`, restarts | Exit 1 before any change. From 1.3.0 the message names Wazuh 5.x and links here; v1.2.2 says `wazuh-control not found under /var/ossec` | **Rejected** |
| XML rules (`whisper_rules.xml`) | loaded from `/var/ossec/etc/rules/`, alerts 1005xx | No `/var/ossec` and no rules directory. The file was copied into `/var/wazuh-manager/data/ruleset/` and the manager restarted: file still there, no mention of it in the manager log, no error | **Ignored** |
| `<integration>` hook running `custom-whisper` | integratord invokes the script per matching alert | `wazuh-manager-conf validate` on a copy of the config with the block added: `(1244): Invalid configuration at '/integration': unknown option`, exit 1. No integratord binary in the manager image | **Rejected** |
| `data.whisper.*` indexer template (`PUT _template/whisper`) | accepted; matches `wazuh-alerts-4.x-*` | HTTP 200 `{"acknowledged":true}`, but its `index_patterns` are `wazuh-alerts-4.x-*` and `wazuh-archives-4.x-*`, and no 5.0 index or template matches them | **Accepted, inert** |
| `--logs` tier: `<localfile>` json | tailed by logcollector | `Invalid configuration at '/localfile': unknown option`, exit 1 | **Rejected** |
| `--logs` tier: `<wodle name="command">` | runs the poller | `Invalid configuration at '/wodle': unknown option`, exit 1 | **Rejected** |

### Evidence

**Installer.** `make dev5-whisper-install` copies the bundle into the manager container and runs
`sh install.sh --dev --group sshd`. From the 1.3.0 source:

```text
install.sh: ERROR: this host runs a Wazuh 5.x manager (/var/wazuh-manager). This bundle supports Wazuh 4.x only; nothing was changed. See https://github.com/whisper-sec/whisper-wazuh/blob/main/docs/wazuh-5.md
make: *** [dev5-whisper-install] Error 1
```

From v1.2.2, and with the same text from v1.2.1 on the earlier rc2 image:

```text
install.sh: ERROR: wazuh-control not found under /var/ossec
```

The `.deb`/`.rpm` packages and the one-line installer activate through this same script
(`whisper-wazuh-install` and `bootstrap.sh` both run `install.sh`), so they stop at the same check.
The check looks for `/var/wazuh-manager/bin/wazuh-manager-control` first, because a 5.x agent on the
same host installs `/var/ossec/bin/wazuh-control` and would pass for a 4.x manager.

**Layout.** The manager lives under `/var/wazuh-manager`. The daemons that run are
`wazuh-manager-clusterd`, `-modulesd`, `-remoted`, `-analysisd`, `-db`, `-authd` and `-apid`. The image
holds no file named after `integratord`, `logcollector` or `execd`, no `integrations/` directory and
no `ossec.conf`. The configuration is `/etc/wazuh-manager/wazuh-manager.conf`, validated against
`wazuh-manager.schema.json` by `wazuh-manager-conf validate`, which prints `configuration is valid` for
the stock file and exits 0.

**Configuration probes.** Each block was added to a scratch copy of the stock config and run through
`wazuh-manager-conf -f <copy> validate`:

```text
<integration>...custom-whisper...</integration>  (1244): Invalid configuration at '/integration': unknown option (does not satisfy 'additionalProperties') [schema /].   rc=1
<localfile>...</localfile>                       (1244): Invalid configuration at '/localfile': unknown option ...   rc=1
<wodle name="command">...</wodle>                (1244): Invalid configuration at '/wodle': unknown option ...   rc=1
<ruleset><rule_dir>...</rule_dir></ruleset>      (1244): Invalid configuration at '/ruleset': unknown option ...   rc=1
```

**XML rules.** `/var/wazuh-manager/data/ruleset/` is the only ruleset directory, and it is empty until
the manager syncs its content from the indexer. After the restart the manager logged `[CMSync] Event
processing is now active`, and the directory held a `cmsync_standard_*` folder of JSON content
(`decoders/`, `integrations/`, `kvdbs/`, `policy.json`) beside the untouched `whisper_rules.xml`. The
log had no line that names the file or a 1005xx rule. This is not an end-to-end test of the Whisper
rules: they match the connector's own output, and nothing on 5.0 produces it.

**Indexer template and indices.** The PUT used the generated admin credential through curl's stdin
config.

```text
PUT _template/whisper  (whisper-template.json, index_patterns [wazuh-alerts-4.x-*, wazuh-archives-4.x-*])
-> {"acknowledged":true}  HTTP 200
_cat/indices/wazuh-alerts*,wazuh-archives*  -> (no rows, also after findings had been written)
```

The 5.0 indexer holds `wazuh-events-v5-<category>` and `wazuh-findings-v5-<category>` data streams (the
same eight categories for both: access-management, applications, cloud-services, network-activity,
other, security, system-activity, unclassified), a `wazuh-events-raw-v5` stream and `wazuh-states-*`
inventory indices. No template other than `whisper` names `wazuh-alerts-*` or `wazuh-archives-*`.

## Research items

The questions the rc2 assessment left open, answered on 5.0.0.

- **Is integratord back?** No. The binary is absent, the config block is rejected, and the release
  notes list its removal as a breaking change.
- **Can an installer load rules without the dashboard?** Yes, through the Content Manager REST API on
  the indexer (`/_plugins/_content_manager/`,
  [reference](https://github.com/wazuh/wazuh-indexer-plugins/blob/v5.0.0/docs/ref/modules/content-manager/api.md)).
  With the admin user, `POST /integrations` and `POST /rules` returned 201, and `POST /promote` moved
  both from `draft` to `test` to `custom`.
  - **With which permissions?** The stock action groups `plugin:content_manager/integration/create`,
    `.../rule/create` and `.../promote/*` are not enough on their own: the call was refused for
    `indices:data/read/search`, and with read access for `indices:data/write/index`. With `read` and
    `write` on `wazuh-threatintel-*` added, a non-admin user created an integration and promoted it to
    `custom`.
  - **Not confirmed:** creating a rule as that non-admin user (the indexer answered 429, out of heap at
    1 GB), and a finding from a custom rule. The second also needs a detector that includes the rule,
    and none was created.
- **Can Whisper indicators be loaded into the Engine's IOC database?** Not by a supported route.
  Wazuh's [VirusTotal migration guide](https://github.com/wazuh/wazuh/blob/v5.0.0/docs/guide/migration/virustotal-migration.md)
  says the databases "cannot be extended with custom indicators", and the Content Manager API reference
  has no endpoint for them. This is from the documentation. Writing to the index directly was not
  tried.

## Build options

- **(a) Re-express the rules as Sigma content.** For: it matches how 5.0 detects, and the content can
  be loaded over an API. Against: it enriches nothing by itself. The connector still needs a trigger.
- **(b) A different trigger.** A service reads findings from the indexer and stores their enrichment.
  For: it works on 5.0.0 with documented APIs, a least-privilege user and no change to the manager.
  Against: a new component to run and support, and a new index with its own mapping.
- **(c) Hold at 4.x.** For: no new component, and 4.x stays maintained. Against: a site that moves to
  5.0 loses the enrichment.

## Option (b) spike

Observed 2026-12-23 on the stack above plus two overlays (`make dev5-agent-up`,
`make dev5-spike-setup`, `make dev5-spike-up`; see
[`dev/README.md`](../dev/README.md#spike-a-hook-free-enrichment-path-option-b-issue-67)). It is
dev-only and nothing in it ships.

- Poller runtime: `python:3.11-slim@sha256:a5b427ace4900267d93db34138e512325c6fa6af84ad5e4ed5f3b36258cc4142`,
  in its own container, so it changes nothing in the manager and holds only its own credential.
- Connector: the released v1.2.2 files, loaded as they are. The 1.3.0 connector was not run on 5.0.
- Whisper: the public tier at `graph.whisper.online`, no key.

### 1. A finding with a public IP

**Enrolment.** The agent image enrolls with a token minted on the manager API
(`POST /agents/enrollment-tokens`, body
`{"address": "wazuh.manager", "embed_ca": true, "max_uses": 1, "ttl": "600s"}`). `ttl` is a string: a
bare number is rejected with HTTP 400. One `make` recipe mints the token and passes it through the
environment, so it is never printed or put on a command line. Docker keeps it in the agent container's
config until the container is removed. The agent got id `001` and logged `Token bootstrap: enrollment
succeeded`.

**Producing the event.** The stock agent config tails `/var/ossec/logs/active-responses.log`, so two
sshd lines were appended there. Both became events in `wazuh-events-v5-system-activity`, and both
became findings in `wazuh-findings-v5-system-activity` from stock rules:

| Line | Stock rule (level `low`) |
|---|---|
| `sshd[1234]: Failed password for invalid user admin from 185.220.101.3 port 4444 ssh2` | "Failed authentication attempt - admin" (MITRE T1110) |
| `sshd[1235]: Connection closed by invalid user admin 185.220.101.1 port 4444 [preauth]` | "SSH connection closed before authentication - 185.220.101.1" (MITRE T1046) |

On rc2 the first line produced no finding. The GA content has 635 stock rules, and the one that matches
it belongs to the `normalized-authentication` integration.

The second finding, trimmed:

```json
{
  "@timestamp": "2026-12-23T00:22:05.186733883Z",
  "source": { "ip": "185.220.101.1", "port": 4444, "as": { "number": 60729 } },
  "related": { "ip": ["185.220.101.1"], "user": ["admin"], "hosts": ["whisper-spike-agent"] },
  "event": { "action": "connection-closed", "outcome": "failure",
             "index": ".ds-wazuh-events-v5-system-activity-000001", "doc_id": "GPO6II_71iS0rzNp9LsoXsTh3w8" },
  "message": "Connection closed by invalid user admin 185.220.101.1 port 4444 [preauth]",
  "wazuh": {
    "agent": { "id": "001", "name": "whisper-spike-agent" },
    "rule": { "id": "7ea5c859-c7c2-5ba9-bffa-fdf4f7aa2fda", "level": "low",
              "title": "SSH connection closed before authentication - 185.220.101.1" }
  }
}
```

The IP is at `source.ip`. The finding's `@timestamp` equals the event's, and it holds no time of its
own (see the cursor note below).

### 2. The enrichment path: a poller on the indexer API

**Trigger.** A long-running process polls `wazuh-findings-v5-*` every 30 seconds over the indexer's
HTTPS API. For each finding it takes the IPs and domains at `source.ip`, `destination.ip`, `client.ip`,
`server.ip`, `dns.question.name` and `url.domain` (only `source.ip` was observed; the rest are ECS
names) and runs them through the connector's own public-IP guard and `enrich()`.

**What has to run.** One process with Python 3.10+ (stdlib only), network access to the indexer
(`:9200`) and to `graph.whisper.online`, and one indexer credential. Nothing runs on the manager or the
agent.

**Indexer permissions.** `make dev5-spike-setup` creates one role, one user and one role mapping with
the admin credential, in a one-shot container. The role, as the 5.0.0 indexer returned it:

| Scope | Allowed |
|---|---|
| cluster | `cluster_composite_ops_ro`, `indices:data/write/bulk` |
| `wazuh-findings-v5-*`, `.ds-wazuh-findings-v5-*` | `read` (the stock action group). No write |
| `whisper-enrichment-v5*` | `read`, `indices:data/write/index`, `indices:data/write/bulk*`, `indices:admin/mapping/put` |

**Where the enrichment is stored.** In its own index, `whisper-enrichment-v5`. The findings are never
modified. There is one document per finding and IOC, with `_id = sha256("<finding _id>|<ioc>")`, written
with `PUT whisper-enrichment-v5/_create/<id>`, so a second write gets HTTP 409 instead of a duplicate.
After a restart the poller reported `created: 0, exists: 2`. The link to the finding is `finding.id` and
`finding.index`:

```json
{
  "@timestamp": "2026-12-23T00:22:54.882Z",
  "finding": { "id": "_3cFpUBGYDaRQ1ULB9X0HQ", "index": ".ds-wazuh-findings-v5-system-activity-000001",
               "timestamp": "2026-12-23T00:22:05.186733883Z", "rule": { "id": "7ea5c859-..." }, "agent": { "id": "001" } },
  "ioc": "185.220.101.1", "ioc_type": "ipv4", "field_path": "source.ip",
  "whisper": { "schema_version": "1.0", "verdict": "suspicious", "risk_score": 22.5, "level": "MEDIUM", "known": true,
               "coverage": { "granularity": "ipv4", "data_coverage": "ambiguous" },
               "threat_feed": { "feeds": ["stamparm-ipsum", "tor-exit-nodes", "..."], "sources_count": 8 },
               "tags": ["anonymizer", "blacklist", "proxy", "spam", "threat", "tor"],
               "unmapped_summary": "context enrichment degraded (query)" }
}
```

The `whisper` object is the connector's payload, unchanged. `unmapped_summary` records that v1.2.2's
optional context queries failed on this run. The verdict and the feed data do not depend on them.

**Mapping.** An index template for `whisper-enrichment-v5*`
([`dev/wazuh-5-spike/whisper-enrichment-template.json`](../dev/wazuh-5-spike/whisper-enrichment-template.json)).
Its `whisper.*` numbers, booleans and dates are typed as in the shipped `whisper-template.json`, and a
unit test keeps the two in sync.

**The query that returns it** (`make dev5-spike-query FINDING=<finding _id>` runs this as the enricher
user):

```text
POST whisper-enrichment-v5/_search
{ "query": { "term": { "finding.id": "_3cFpUBGYDaRQ1ULB9X0HQ" } } }
```

**End to end, with no manual step.** The poller was already running in both passes.

| Pass | Log line appended (UTC) | Enrichment stored (UTC) | Elapsed | Verdict |
|---|---|---|---|---|
| 1 (`185.220.101.1`) | 00:22:02 | 00:22:54 | 52 s | `suspicious` |
| 2 (`185.220.101.2`) | 00:23:16 | 00:26:55 | 3 min 39 s | `known_bad` |

The stock detector schedule read here was 2 minutes, and the poller runs every 30 seconds. That
explains the first pass, but only about 2 min 30 s of the second. The rest was not investigated.

**Things the spike found.**

- **A cursor on `@timestamp` is unsafe.** A finding is written after the event but keeps the event's
  `@timestamp`, so a high-water mark on it would skip a finding that arrives late. The poller re-reads
  a lookback window (default 60 minutes) on every poll and uses the enrichment index as its state.
  Limits: at most 10,000 findings per window, and a finding written more than one lookback late is
  missed. A production design would want an ingest-time watermark, which findings do not carry.
- **Verdicts are cached for 5 minutes per IOC** in the process, so ten findings for one IP make one set
  of API calls.
- **Write-back to the finding is possible but narrow.**
  `PUT /_plugins/_security_analytics/findings/_update` changes only the finding's `wazuh.case` object
  (tags, comments, status and similar), so it cannot hold the enrichment. With the enricher role it
  answered 207 with a per-item 403. With the admin user it stored
  `wazuh.case.tags: ["whisper:suspicious"]`. The poller does not use it.
- **The webhook path was not built or run.** An Alerting monitor with a webhook would still need a
  receiver service with the same write credentials.

## Recommendation

This is a recommendation, not a decision.

**If a 5.0 build is made, build (b) as a small separate service.** It is the only option that enriches
on 5.0.0. Ship it as its own component, not as a mode of the 4.x installer: the poller, a setup command
that creates the index template, role and user, and a service unit or container image. The verdict logic
stays in the shared connector code, so 4.x and 5.x give the same answer for the same indicator.

Leave (a) for later. Loading rules over the API works, so it can follow as an add-on, but it has nothing
to detect until (b) stores enrichments. Whether a detector can read `whisper-enrichment-v5` was not
tested.

What a build has to settle first:

- where the poller runs and who operates it
- late findings, given that a finding has no ingest time
- a dashboard view that joins `whisper-enrichment-v5` to findings
- a run with the 1.3.0 connector, and on a cluster larger than one node

Until then (c) stands: stay on 4.x.

## Decision

**Open.** The maintainer decides on [issue #68](https://github.com/whisper-sec/whisper-wazuh/issues/68)
whether a 5.0 build is made, and in which shape.

The decision of 2026-11-11 ([issue #65](https://github.com/whisper-sec/whisper-wazuh/issues/65)) stays
in force until then: hold at Wazuh 4.x, and commit no 5.0 build before this re-run on GA. The verified
version was 4.14.5 then and is 4.14.12 from v1.4.0. The re-run is now done.
