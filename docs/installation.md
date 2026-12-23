# Installation & configuration

How to install the Whisper integration on a Wazuh manager, give it a key, point it at the right
alerts, and confirm it's working. If you just want the one-liner, it's in the
[README](../README.md#install) — this is the full reference for when something doesn't behave.

For *how* it all fits together, see [architecture.md](architecture.md). For the field-by-field
detail, see [whisper-to-wazuh-mapping.md](whisper-to-wazuh-mapping.md).

---

## What you need

The integration runs entirely on the manager — you don't touch your agents.

| | | why |
|---|---|---|
| A **Wazuh manager, 4.x** (single-node or cluster; the bundle supports 4.x only and the installer refuses a 5.x manager, see [wazuh-5.md](wazuh-5.md)) | as **root** | it edits `ossec.conf`, drops files into `/var/ossec`, and restarts the manager |
| The manager's **bundled Python 3.10** | already there | the connector is stdlib-only — nothing to `pip install` |
| **TLS egress** to `graph.whisper.online` | from the manager | the enrichment API. For the on-demand CLI, also `mcp.whisper.security` |
| Your **indexer reachable** from the install host | default `https://localhost:9200`, user `admin` | the installer pushes a field-type template there first |
| *(recommended)* A **Whisper API key** | yours (BYOK), free plan available | Enrichment starts without one, within [low hourly limits](#limits-without-a-key). Use a key for steady use. Required for the *keyed* features: the [agent-activity log source](#the-agent-activity-log-source---logs) and the [on-demand CLI](#the-on-demand-cli). Create a free key on the [API keys page](https://console.whisper.security/api-keys) or compare plans at [whisper.security/pricing](https://www.whisper.security/pricing) |

Agents are optional — the connector reacts to *alerts*, wherever they come from.

**Two tiers.** The always-on **enrichment** connector queries the public Whisper graph. It works
without a key, but a caller without one gets 100 queries an hour, so we recommend a key for anything
beyond a trial. The **keyed** features, the agent-activity log source and the on-demand CLI, always
need a Whisper API key ([pricing](https://www.whisper.security/pricing)).

---

## Install

Three ways, all landing at the same `install.sh`. Pick the one that fits your setup.

### A — one-liner (quickest)

```bash
curl -sSL https://raw.githubusercontent.com/whisper-sec/whisper-wazuh/main/bootstrap.sh \
  | sudo sh -s -- --group sshd --api-key-file /path/to/your-whisper-key.txt
```

`bootstrap.sh` downloads the latest release bundle and runs its `install.sh` with the args you
pass. Pin a version with `WHISPER_WAZUH_VERSION=v1.0.0`, or point at a mirror / local file with
`WHISPER_WAZUH_URL=…`.

Piping to `sudo sh` runs remote code as root — if that makes you uneasy, use method B and read
`install.sh` first. The bootstrap does nothing more than download, unpack, and run it.

### B — download the tarball (inspect first)

```bash
curl -sSL https://github.com/whisper-sec/whisper-wazuh/releases/latest/download/whisper-wazuh.tar.gz | tar xz
cd whisper-wazuh-*
# read install.sh if you like, then:
sudo sh install.sh --group sshd --api-key-file /path/to/your-whisper-key.txt
```

### C — OS package (`.deb` / `.rpm`)

For teams that manage software with `apt`/`yum` or config management. Grab the package for your
distro from the [Releases page](https://github.com/whisper-sec/whisper-wazuh/releases), then:

```bash
sudo dpkg -i whisper-wazuh_<ver>_all.deb        # Debian/Ubuntu
sudo rpm  -i whisper-wazuh-<ver>-1.noarch.rpm   # RHEL/Alma/Rocky

# the package only STAGES the files — activate it explicitly:
sudo whisper-wazuh-install --group sshd --api-key-file /path/to/your-whisper-key.txt
```

The package installs everything to `/usr/share/whisper-wazuh` and adds `whisper-wazuh-install` /
`whisper-wazuh-uninstall` commands. It does **not** auto-activate — activation patches
`ossec.conf` and restarts the manager, which is an explicit admin step, not something a package
should do behind your back.

### What the installer does (in order)

```
  1. PUT the field-type template to the indexer   (FIRST — if the indexer is unreachable it
                                                    aborts here, before touching the manager)
  2. copy the files to /var/ossec/integrations/   (executables 750, modules 640, root:wazuh)
  3. install the rules to /var/ossec/etc/rules/
  4. create the dedup cache dir /var/ossec/var/whisper (0770)
  5. patch ossec.conf with the <integration> block (with a rollback trap — any failure
                                                     restores your original ossec.conf)
  6. restart the manager and verify integratord enabled the integration
```

It's idempotent — run it again with different flags and it re-renders the block in place.

---

## The API key (bring your own)

**Enrichment starts without a key, but we recommend one for steady use.** The connector sends the key
with every graph query when it finds one, which raises your query limits. The key also unlocks the
**keyed features**: the [agent-activity log source](#the-agent-activity-log-source---logs) and the
[on-demand CLI](#the-on-demand-cli). To compare plans, see
[whisper.security/pricing](https://www.whisper.security/pricing).

### Limits without a key

| | Queries an hour | Queries a day | Roughly, in indicators an hour |
|---|---|---|---|
| No key | 100, one at a time | 500 | 20 clean or 16 malicious domains, or 33 clean or 25 malicious IPs |
| Free key | 2,000 | 20,000 | 20 times as many |

A domain costs at most 6 queries and an IP at most 4. A malicious one costs one more query than a
clean one. A file hash, CVE or JA3 costs 1. A repeat within the dedup window (one hour by default)
costs nothing. The busiest case is a public SSH or web server: it can see more than 25 new addresses
an hour, so use a key there.

When the limit is used up, new alerts are not enriched until it resets. The connector says so in
`/var/ossec/logs/integrations.log`, **even with debug off**:

```
whisper: error class=rate-limit detail=HTTP 429 from the Whisper API: …
```

Contact data in WHOIS (registrant, email, phone) depends on your plan. Without a key and on the Free
plan it is withheld. The alert then leaves those fields out and says so in
`data.whisper.unmapped_summary`.

### Your key

The key is a per-organization secret — **you supply your own**, it never ships with the integration.

**Use a dedicated key for this integration.** Create one on the
[API keys page](https://console.whisper.security/api-keys) and use it only here, kept in the key
file below. Usage is then reported per integration, and you can revoke or rotate the key without
touching anything else that uses your account.

When present, every tier resolves it in this order:

```
   WHISPER_API_KEY  (env)   →   /var/ossec/etc/whisper.key   →   argv
```

**On a VM / bare-metal manager** — use the key file, ideally via the installer so the perms are
right:

```bash
sudo sh install.sh --group sshd --api-key-file /path/to/key.txt   # writes /var/ossec/etc/whisper.key, 640 root:wazuh
```
Or set it yourself: `printf '%s' 'YOUR-KEY' | sudo tee /var/ossec/etc/whisper.key >/dev/null &&
sudo chown root:wazuh /var/ossec/etc/whisper.key && sudo chmod 640 /var/ossec/etc/whisper.key`.
The file is read each time it's used, so **rotating the key needs no restart** — just replace the
file.

**On a containerized manager** — inject `WHISPER_API_KEY` as a container-env secret (Kubernetes
secret, Docker/Swarm secret, `.env`). It wins over the file.

> **Never put the key in `ossec.conf`.** If you do, integratord passes it as `argv`, and it shows
> up in the connector's `/proc/<pid>/cmdline` (i.e. `ps`). The `<integration>` block the installer
> writes deliberately has no `<api_key>` for exactly this reason. The shipped placeholder never
> counts as a real key: with only the placeholder, enrichment runs without a key and the keyed
> features stop with a message.

---

## Choosing trigger groups

The `--group` list decides **which alerts get enriched** — it's your cost and noise dial. Every
alert in a trigger group that carries a public IP or domain becomes one Whisper lookup (deduped by
the cache). File hashes, CVEs and JA3 fingerprints work the same way once you
[add their group](#adding-file-hashes-cves-and-ja3).

```bash
sudo sh install.sh --group sshd                 # just sshd (a good place to start)
sudo sh install.sh --group sshd,web,attack      # widen deliberately
```

Start narrow and widen as you learn the volume. Never use a group that the *enrichment* alerts
themselves carry (any group that starts with `whisper`), because it would loop.

### Adding file hashes, CVEs and JA3

From v1.3.0 the connector also reads these indicators. **Nothing changes for an existing install
until you add the group**, because the connector only sees alerts that match the filter. If you already
watch one of these groups for its IPs, the new lookups start when you upgrade.

| Group | What is looked up | Alert field | Cost | A Whisper alert means |
|---|---|---|---|---|
| `syscheck` | SHA-256 of an added or changed file | `syscheck.sha256_after` | 1 query per distinct hash, per agent, per dedup window | the hash is a known malicious file (level 12 or 14), or has weaker evidence (7) |
| `vulnerability-detector` | the CVE id; `Solved` alerts are skipped | `data.vulnerability.cve` | 1 query per distinct CVE, per agent, per dedup window | the CVE is known to be exploited (level 12), or rated high without known exploitation (3) |
| `suricata` | the JA3 of a TLS client | `data.tls.ja3.hash` | 1 query per distinct JA3, per agent, per dedup window. Suricata alerts also carry IPs and domains, at their usual cost | the fingerprint matches a known malware family (level 7). It is a lead: unrelated software can share a JA3 |

```bash
sudo sh install.sh --group sshd,vulnerability-detector --api-key-file /path/to/your-whisper-key.txt
```

**File integrity can be expensive.** A package upgrade changes hundreds of files at once, and each new
hash is one query, trusted system files included. Each lookup also writes an alert: level 3 when the
hash is known good or not known at all. On a busy manager:

- **Use a key.** 100 queries an hour do not cover one package upgrade.
- **Narrow with a rule id instead of the whole `syscheck` group.** Rule `554` is "File added to the
  system", which leaves out changes to existing files. Put it in a second block in
  `/var/ossec/etc/ossec.conf`, outside the block that `install.sh` manages, then restart the manager:

  ```xml
  <integration>
    <name>custom-whisper</name>
    <rule_id>554</rule_id>
    <alert_format>json</alert_format>
  </integration>
  ```

  Filters inside one block must all match, so the rule id needs a block of its own. Re-running
  `install.sh` leaves this block alone. `uninstall.sh` does too, so remove it by hand.
- **Set `dedup_scope` to `org`** ([options](#optional-tuning-options)) if many agents get the same files.
  A hash is then looked up once for all agents. This also applies to IPs and domains in that block.

### What is sent to Whisper

| Indicator | Sent | Not sent |
|---|---|---|
| IP | the public IP address | private, reserved and test addresses |
| Domain | the domain name. With the `variants` option, also look-alike names generated from it | |
| File hash | the SHA-256 | the file, its name and its path |
| CVE | the CVE id | the package, its version and the affected host |
| JA3 | the JA3 hash | the addresses and server name of the connection |
| URL (only with the `url_lookup` option) | scheme, host, port and path | user name, password, path parameters such as `;jsessionid=`, query string and fragment |

The alert itself, its log line, and the agent's name and id are never sent. Each request also carries
the connector's version in the `User-Agent` header, and your API key if one is set.

---

## Option reference

### `install.sh`

| flag | what it does |
|---|---|
| `--group <csv>` | rule groups that trigger enrichment (default `sshd`) |
| `--api-key-file <path>` | install the key from a file into `/var/ossec/etc/whisper.key` (640 root:wazuh); the key never touches a command line |
| `--logs` | also install the **agent-activity log source** (the keyed tier — see [below](#the-agent-activity-log-source---logs)) |
| `--skip-template` | don't push the indexer template (you manage it yourself) |
| `--indexer-url/-user/-pass` | point the template PUT at a remote indexer (default `https://localhost:9200`, `admin`; the password goes via stdin, never on the command line) |
| `--dev` | dev only — also install a test rule for exercising *domain* enrichment without a real DNS log |
| `--refresh-index` | dev only — delete today's alerts index so it re-creates with the right field types (destructive to today's alerts) |

### `uninstall.sh`

```bash
sudo sh uninstall.sh            # remove the block, files, rules; restart; leaves the key + dedup cache
sudo sh uninstall.sh --purge    # also remove the key file and the dedup cache
```

## Optional tuning (`<options>`)

The `<integration>` block can carry an `<options>` JSON string. All optional — the defaults are
sensible. Changing it needs a `wazuh-control restart`.

```xml
<options>{"dedup_ttl": 3600, "dedup_scope": "endpoint", "deadline": 20, "max_iocs": 5, "extra_enrichments": ["tls_fingerprint", "links"]}</options>
```

| option | default | meaning |
|---|---|---|
| `dedup_ttl` | `3600` (s) | how long a repeat indicator is suppressed before re-enriching |
| `dedup_scope` | `endpoint` | `endpoint` = dedup per agent; `org` = dedup globally |
| `api_url` | `https://graph.whisper.online` | a different API base URL (include the scheme — it's used verbatim) |
| `deadline` | `20` (s) | wall-clock budget for one alert's enrichment. integratord runs integrations one at a time, so this is what keeps a slow or unreachable API costing seconds, not minutes: checked before every IOC, every query's timeout and retry backoff shrink to what's left, and a hard ceiling (an alarm at deadline + 1 s) cuts even a socket operation that stalls mid-response |
| `max_iocs` | `5` | the most indicators actually enriched from a single alert (each is several graph queries). Cache hits don't count against it; the extra candidates are logged as `skip reason=max-iocs` |
| `extra_enrichments` | *(none)* | a list of opt-in lookups, see below. An unknown name is ignored |

| `extra_enrichments` | Adds | Extra queries |
|---|---|---|
| `"tls_fingerprint"` | the TLS fingerprint (JA3S or JA4S) an IPv4 address answers with. A named malware family raises rule 100506 (level 7) | 1 per IP |
| `"links"` | web links to and from a domain, and how many of its targets are threat-listed | 5 per domain |
| `"variants"` | registered look-alikes of a domain | 1 per domain |
| `"url_lookup"` | a lookup of the full URL in `data.url`, next to its host. It can find a malicious file on a trusted host. It sends the URL's path to Whisper, and a path can hold personal data or a token | 1 per URL |

`links` and `variants` were on by default before v1.3.0. Add them here to keep those fields. More
detail is in [mapping §12](whisper-to-wazuh-mapping.md#12-opt-in-tier-2-enrichments-milestone-2--32).

---

## Verify it works

Turn on the connector's debug log, trigger something, and read the log:

```bash
echo 'integrator.debug=2' | sudo tee -a /var/ossec/etc/local_internal_options.conf
sudo /var/ossec/bin/wazuh-control restart
sudo grep whisper: /var/ossec/logs/integrations.log
```

A healthy enrichment reads **`invoke` → `api` → `emit`**, with one `api` line per query (up to 4 for
an IP, 6 for a domain):

```
whisper: invoke ioc=185.220.101.1 type=ipv4 dedup_key=ipv4|185.220.101.1|000
whisper: api url=https://graph.whisper.online ms=137
…
whisper: emit dedup_key=ipv4|185.220.101.1|000 payload_bytes=1385
```

Then in the dashboard (**Discover → `wazuh-alerts-*`**) search `data.whisper.ioc:<the IP>` — you'll
see a new enrichment alert (e.g. *"Whisper: … is SUSPICIOUS (MEDIUM)"*, rule 100502) next to the
original. Note there are **two** alerts per event: the trigger, and the enrichment linked to it by
`source_ref` — see [architecture.md](architecture.md) for why.

### When nothing happens — the log tells you exactly why

| line | means | fix |
|---|---|---|
| `emit …` after `invoke`+`api` | ✅ working | — |
| `skip reason=non-global` | the indicator was a private / TEST-NET IP | expected — nothing to do |
| `skip reason=dedup` | same indicator seen within the TTL | expected — reset `dedup.db` to re-test |
| `skip reason=no-ioc` | the alert carried no supported indicator | check it actually has a public IP/domain, or a hash, CVE or JA3 |
| `skip reason=unsupported-type` | the alert carried a file path, which is not looked up | expected — nothing to do |
| `skip reason=cve-solved` | the vulnerability alert says the CVE is fixed | expected — nothing to do |
| `skip reason=max-iocs` / `deadline` | the alert had more indicators than `max_iocs`, or ran out of time | raise the option if you need them all |
| `error class=rate-limit` | the query limit is used up (written even with debug off) | [add a key](#limits-without-a-key), narrow the trigger groups, or wait for the reset |
| `error class=auth` | the API refused the key | fix `/var/ossec/etc/whisper.key` or the env var. A missing key or the placeholder is not an error: enrichment then runs without a key |
| `error class=transport` | can't reach `graph.whisper.online` | check egress / DNS / TLS from the manager |
| **no `invoke` line at all** | the alert never reached the connector | its rule group isn't in your `--group` list, or integratord isn't enabled |

Sanity that integratord even loaded it:
```bash
sudo grep "Enabling integration for: 'custom-whisper'" /var/ossec/logs/ossec.log
```

---

## The on-demand CLI

Alongside the automatic connector, `whisper-investigate` runs one deep Whisper investigation on one
indicator and prints a report, for when an analyst wants to go further than the per-alert enrichment.
It installs into `/var/ossec/integrations/` too, and it **needs an API key**.

```bash
/var/ossec/integrations/whisper-investigate 185.220.101.1
/var/ossec/integrations/whisper-investigate evil.example --workflow attack-surface --format json --out report.json
/var/ossec/integrations/whisper-investigate AS60729 --workflow bgp-hijack-exposure
```

`--workflow` picks the investigation. Some take only a domain, or only an ASN; the command says so
before it runs anything. The full list is in
[mapping §13](whisper-to-wazuh-mapping.md#13-on-demand-investigations--whisper-investigate-milestone-2--33).

> **Upgrade from v1.2.2 or earlier to use it.** Those versions call a tool the Whisper server no longer
> has, so every investigation fails with `Unknown tool`.

It reads the same API key, but **flag-first** (a CLI convention — the reverse of the connector): an
explicit `--api-key` wins, otherwise `$WHISPER_API_KEY`, otherwise the key file. It needs egress to
`mcp.whisper.security`. `/var/ossec/integrations/` isn't on `PATH`, so use the full path (or add the
dir to your `PATH`).

---

## The agent-activity log source (`--logs`)

Everything above is the **enrichment** half: it pulls threat context *into* Wazuh about the IPs and
domains your alerts already touch, and it can run without a key. The log source is the
**other half** — the *keyed* tier. If you're a Whisper customer running agents through the platform,
it pulls **your own agents' activity** back out of the Whisper control plane and drops it into Wazuh:
what each agent resolved (DNS allow/refused), what it connected out to, and when it was allocated an
identity. Two tiers: intel comes *in* (enrichment), your activity comes *out* (log source). See
[architecture.md](architecture.md#the-agent-activity-log-source-the-keyed-tier) for the shape of it.

It's **opt-in and additive** — enable it with `--logs`, and the enrichment path is left byte-for-byte
identical:

```bash
sudo sh install.sh --group sshd --api-key-file /path/to/key.txt --logs
```

That installs a small poller (`whisper-logs`), its rules (`whisper_agent_rules.xml`), and a **60-second
`command`-wodle scheduler** plus a JSON spool the logcollector tails — all in a **separate**
`whisper-logs` block in `ossec.conf`, so it never touches the enrichment `<integration>`. Because it's
the keyed tier, it **needs your tenant API key** (`WHISPER_API_KEY` env → `/var/ossec/etc/whisper.key`,
provisioned exactly as [above](#the-api-key-bring-your-own); get one at
[whisper.security/pricing](https://www.whisper.security/pricing)); without a real key the poller just
logs a message and does nothing.

Each poll writes `data.whisper_agent.*` alerts that these rules render:

| rule | fires on | level |
|---|---|---|
| `100511` | DNS the agent's policy **refused** (a block) | 6 |
| `100512` | DNS the agent **allowed** (informational — set level 0 to silence) | 3 |
| `100513` | egress **connection** (open/closed) | 3 |
| `100514` | new agent **identity** allocated | 4 |
| `100515` | **telemetry gap** — a poll hit its row limit and truncated the window | 8 |

The agent-activity rules carry a `whisper_agent_activity` group that's **disjoint** from the enrichment
groups, so these alerts can never loop back and re-trigger enrichment (`install.sh` also rejects
`--group whisper_agent_*`).

### Tuning it (`WHISPER_LOGS_*`)

The poller is configured by environment variables on the manager (all optional). Since it runs from the
wodle, set them where the manager reads its environment, then `wazuh-control restart`:

| variable | default | meaning |
|---|---|---|
| `WHISPER_LOGS_SINK` | `logcollector` | `logcollector` (append to the JSON spool, tailed) or `socket` (inject on the analysisd queue directly) |
| `WHISPER_LOGS_LIMIT` | `1000` (cap `10000`) | rows pulled per poll; hitting it raises the gap alert (rule 100515) — raise this or shorten the interval |
| `WHISPER_LOGS_KINDS` | `all` | restrict to a CSV subset of `dns,conn,alloc` |
| `WHISPER_LOGS_AGENT` | *(none)* | restrict to a single agent id |
| `WHISPER_LOGS_SPOOL` | `/var/ossec/logs/whisper-agent-activity.json` | the NDJSON spool path |
| `WHISPER_LOGS_CURSOR` | `/var/ossec/var/whisper/logs-cursor` | the incremental watermark (delete it to re-baseline to newest) |

### Verify it

```bash
sudo grep whisper-logs: /var/ossec/logs/whisper-logs.log     # expect  poll complete: emitted=N sink=logcollector
```

Then search `data.whisper_agent.kind:*` in **Discover → `wazuh-alerts-*`** for the decoded agent-activity
alerts. Common lines in `whisper-logs.log`:

| line | means |
|---|---|
| `poll complete: emitted=N` | ✅ N agent-activity events ingested |
| `no API key resolved …` | the keyed tier needs the tenant key — set `WHISPER_API_KEY` / the key file |
| `auth error (terminal)` | the key is wrong/expired for `op:logs` |
| `poll hit the limit of N rows …` | truncated window — a gap alert (100515) was raised; raise `WHISPER_LOGS_LIMIT` |

To exercise it on the dev stack: `make dev-logs-install` then `make dev-logs-smoke`.

---

## Upgrading

Re-run `install.sh` **with the same flags you used the first time**. Two things it does not do
for you:

- It only touches the log-source tier when you pass `--logs`. A re-run *without* it leaves the old
  `whisper_agent_rules.xml` and the old `whisper-logs` block in place, so if you installed the log
  source, upgrade it with `--logs` too.
- It re-renders the managed `<integration>` block from scratch, so **re-add any `<options>` you had**
  afterwards (then `wazuh-control restart`).

When in doubt, `uninstall.sh` then `install.sh` is the clean path.

**Coming from v1.2.x or earlier: some field values change in v1.3.0.** Check saved searches,
dashboards and your own rules that use these fields. Alerts indexed before the upgrade keep the old
values.

| Field | What changes |
|---|---|
| `data.whisper.threat_feed.categories` | graph slugs (`c2`, `phishing`, `tor`) instead of names (`C2 Servers`, `Phishing`, `TOR Network`) |
| `data.whisper.asn.reputation` | now `score` and `category`; the four older `*Score` keys are gone |
| `data.whisper.geo.city` | a readable name instead of `geoname:<digits>` |
| `data.whisper.whois.registrar` | a readable name instead of `iana:<number>`; the id moves to `whois.registrar_id` |
| `data.whisper.risk_score` | the graph's reconciled score, lower for hosts an allowlist vouches for |
| `data.whisper.links`, `data.whisper.variants` | opt-in, see [options](#optional-tuning-options) |
| `data.whisper.permalink` | opens the Whisper console (a free account is needed) instead of a page that returned 404 |
| `data.whisper.schema_version` | `1.1` |

Some alerts also change. Well-known sites that were `unknown` or `suspicious` now read `known_good`.
Rule 100504 says "no threat verdict" instead of "no graph data". Rule 100506 is level 7 and covers any
named malware family; the old version looked for a JARM fingerprint the graph no longer holds, so it
had stopped matching. New rules 100507 (domain registered in the last 30 days, level 8) and 100508
(named threat actor, level 12) can replace the alert of the verdict rule they refine. The full list is
in [mapping §4.5](whisper-to-wazuh-mapping.md#45-what-changed-in-11) and
[§6](whisper-to-wazuh-mapping.md#6-explain--verdict--level--rule-level).

The re-run also updates the indexer template. New field types apply from the next daily index.

**Coming from v1.1.0 or earlier:** the rule IDs moved out of the crowded `1002xx` band
(`100200–100206` → `100500–100506`, `100210–100215` → `100510–100515`), because they collided with
other integrations in `wazuh/integrations` and with the `100200` default in Wazuh's own custom-rules
docs. Repoint any dashboards, saved searches, or downstream rules keyed on the old IDs.

---

## Removing it

```bash
sudo sh uninstall.sh --purge          # from the tarball/bootstrap install
sudo whisper-wazuh-uninstall --purge  # from the package install
```

Removes the `<integration>` block (restoring `ossec.conf` in place), the files, and the rules, and
restarts the manager — and the `whisper-logs` block too if you installed `--logs` (symmetric, a no-op
if it isn't there). `--purge` also deletes the key file and the dedup cache.