# Architecture

## The short version

Wazuh is a SIEM — it collects logs, turns them into alerts, and shows them to analysts. This
project bolts threat intelligence onto that: when an alert mentions a public IP or domain, we
ask the **Whisper infrastructure graph** what it knows about that indicator, and write the answer
back into Wazuh as a new, graded alert. File hashes, CVE ids, JA3 fingerprints and full URLs work the
same way once you turn them on.

There are two ways to use that enrichment:

- **The connector** — automatic. Runs on the manager for every alert in the groups you pick, and
  enriches the indicators it finds. This is the always-on layer.
- **The CLI (`whisper-investigate`)** — manual. An analyst runs it on one indicator to get a deep
  investigation report. This is the on-demand deep-dive.

And there's a **second tier** for Whisper customers who run agents on the platform:

- **The log source (`whisper-logs`)** — automatic and *keyed*. On a schedule, it pulls your own
  agents' activity (DNS allow/refused, egress connections, identity allocation) back out of the
  Whisper control plane and into Wazuh as alerts. Where the connector/CLI bring intel about the
  outside world *in*, the log source brings your own activity *out*. See
  [its section below](#the-agent-activity-log-source-the-keyed-tier).

**Keyless vs keyed.** The enrichment connector queries the **public** Whisper graph, so it works
without an API key. A caller without a key gets 100 queries an hour and 500 a day, which is about 16 to
20 domains or 25 to 33 IPs an hour. For steady use, add a key: a free one allows 2,000 an hour. The CLI
(deep investigations) and the log source (your own agents' activity) always need a key. Get one or
compare plans at [whisper.security/pricing](https://www.whisper.security/pricing), and see
[limits without a key](installation.md#limits-without-a-key).

All of it is plain Python using only the standard library, running on the Python that already ships
with Wazuh. No extra services, no database of our own, nothing to `pip install` on the manager.

---

## The whole thing in one picture

```
   endpoints                ┌──────────────────────────── WAZUH MANAGER ────────────────────────────┐
  ┌──────────┐   logs, FIM  │                                                                        │
  │  agent   │ ───────────► │  ┌───────────┐  decode + match rules   ┌────────────┐   append         │
  │ (server, │              │  │ analysisd │ ──────────────────────► │ alerts.json│ ──┐              │
  │  laptop) │              │  └─────▲─────┘                         └────────────┘   │ ④ Filebeat   │
  └──────────┘              │        │                                                │   ships each  │
  (or raw syslog —          │        │ ③ writes the enriched alert back               │   alert       │
   agents are optional)     │        │    onto the queue socket, where analysisd      │              │
                            │        │    picks it up like any other event            │              │
                            │   queue socket                                          │              │
                            │        ▲                                                │              │
                            │        │                                                │              │
                            │  ┌─────┴────────────┐   ① integratord hands each        │              │
                            │  │  custom-whisper   │◄──  finished alert (in a trigger  │              │
                            │  │  (the connector)  │     group) to the connector       │              │
                            │  └─────────┬─────────┘                                   │              │
                            │            │ ② enrich the IOC (HTTPS)                     │              │
                            │   ┌────────┴────────┐                                    │              │
                            │   │ whisper_client  │ ───────────────────┐               │              │
                            │   └────────▲────────┘                     │              │              │
                            │            │ (shared HTTP/TLS/auth)       │              │              │
                            │  ┌─────────┴──────────┐                   │              ▼              │
                            │  │ whisper-investigate │ ──── MCP ───┐    │        ┌───────────┐        │
                            │  │  (analyst CLI)      │             │    │        │  INDEXER  │        │
                            │  └─────────▲───────────┘             │    │        │(OpenSearch)        │
                            └────────────┼─────────────────────────┼────┼────────┴─────┬─────┴────────┘
                                         │ runs it on demand       │    │              │
                                  ┌──────┴──────┐                  ▼    ▼              ▼
                                  │   analyst   │         mcp.whisper.security   ┌───────────┐
                                  │   (shell)   │         graph.whisper.online │ DASHBOARD │
                                  └─────────────┘          (the Whisper graph)   │ (web UI)  │
                                                                                 └───────────┘
```

The four Wazuh pieces (agent, manager, indexer, dashboard) are stock — we don't change them. Our
code is the two boxes inside the manager (`custom-whisper` and `whisper-investigate`) plus a
shared client, some rules, and an indexer template.

---

## How an alert actually gets enriched

This is the important flow — the numbered steps from the picture, spelled out:

```
  1. An alert fires that carries a public indicator
     e.g.  sshd rule 5710  ·  data.srcip = 185.220.101.1

  2. integratord (a post-alert hook) sees it's in a configured trigger group
     and runs  /var/ossec/integrations/custom-whisper  with the alert JSON

  3. The connector EXTRACTS the indicator
     - pulls IPs/domains from known fields (data.srcip, data.dns.rrname, …), and
       file hashes, CVE ids and JA3 values from alerts in the groups you added
     - SKIPS private/reserved IPs (10.x, 192.168.x, TEST-NET), names that can only be
       internal (printer.local), and the domains you excluded: nothing is sent for these

  4. The connector ENRICHES it against the Whisper graph  (HTTPS, with your key if set)
     - explain()  → the threat read: coverage, level, and which feeds list it
     - context    → ASN, announced prefix + its own threat reading, geo, and for
                    domains DNS / WHOIS / SPF / age
     - actors     → named threat actors and ATT&CK techniques, only when the
                    verdict is suspicious or known_bad
     At most 6 queries for a domain, 4 for an IP, 1 for anything else

  5. The connector DECIDES a verdict from the EVIDENCE  (not the raw score)
     unknown  →  known_good  →  known_bad  →  suspicious, by ordered gates
     (a HIGH score alone is evidence, not a conviction — see "why" below)

  6. The connector WRITES BACK a new alert onto the analysisd queue socket
     1:custom-whisper:{"whisper":{"verdict":"suspicious", …}}

  7. analysisd re-decodes it, OUR RULES match, and assign a LEVEL. They accept the event
     only from the connector's own location, so another log cannot imitate a verdict
     verdict "suspicious"  →  rule 100502  →  level 7

  8. The indexer TEMPLATE coerces the field types (analysisd stringifies everything),
     so numbers stay numbers and range queries work

  9. Filebeat ships the enriched alert; it shows up in the DASHBOARD next to the trigger
```

So one triggering event produces **two** alerts: the original (the sshd alert) and the
enrichment (the SUSPICIOUS alert). They're separate documents, linked by a `source_ref` field on
the enrichment. We create a new alert rather than editing the original because Wazuh's alert log
is append-only and integratord only runs *after* the alert is already written — there's nothing
in-flight to modify. This is the same pattern the built-in VirusTotal integration uses.

---

## The on-demand CLI, briefly

The connector is cheap and automatic. Sometimes an analyst wants to go deep on one indicator
instead. That's the CLI:

```
   analyst  ──►  whisper-investigate evil.example
                       │
                       │  calls one named investigation TOOL (many steps:
                       │  related domains, hosting, abuse history…)
                       ▼
                 a full Markdown / JSON report
                 (the findings, what was covered, what was left out)
```

These investigations aren't on Whisper's REST API. They are named tools on Whisper's **MCP server**,
such as `investigate_indicator` and `map_attack_surface`. So the CLI is a small MCP client that maps
each `--workflow` name to its tool ([mapping §13](whisper-to-wazuh-mapping.md#13-on-demand-investigations--whisper-investigate-milestone-2--33)).
It shares `whisper_client` with the connector so the tricky bits (the request headers the WAF wants,
TLS handling, errors) live in exactly one place.

---

## The agent-activity log source (the keyed tier)

The connector and CLI answer *"what's known about this indicator?"* — intel from the outside world.
The log source answers a different question: *"what did my own agents actually do?"* That data lives
in the Whisper control plane behind your API key, so this is the **keyed** tier.

It's a scheduled **poller** (`whisper-logs`), not an alert hook. A 60-second `command`-wodle starts it
as root, and it continues as the `wazuh` user;
each run pulls the tenant's newest activity rows since a saved cursor, decodes them per kind (DNS,
egress connection, identity allocation), and emits `data.whisper_agent.*` alerts:

```
   Whisper control plane                     the manager
   (op:logs, keyed)                           │
        │   ┌─ 60s wodle ─► whisper-logs ──► NDJSON spool ──► logcollector tails it
        └──►│                    │                                    │
            │                    └─ or ─► analysisd queue (socket) ───┤
            │                                                         ▼
            │                                        whisper_agent_rules.xml → alerts
            │                                        (dns / conn / alloc / gap)
```

Design choices worth knowing:

- **Additive, never invasive.** It's opt-in (`install.sh --logs`), lives in its own `whisper-logs`
  block in `ossec.conf`, and its rules sit in a `whisper_agent_activity` group that's *disjoint* from
  the enrichment groups — so agent-activity alerts can never loop back and re-trigger enrichment. The
  enrichment connector is unchanged, byte for byte.
- **One client, one key, one cache.** The poller imports the connector module and reuses its Whisper
  client, auth, config, dedup DB, and socket — it's literally the same machinery, not a second copy.
- **Incremental with a cursor.** Because nothing pushes to it, it pulls: a persisted `from` watermark,
  advanced each poll. The API is newest-first with a lower-bound-only filter, so if a poll hits its row
  limit the older tail can't be paged back — rather than lose it silently, the poller raises a **telemetry
  gap alert** (rule 100515) so the truncation is visible in the SIEM.

The field-by-field contract is [mapping §14](whisper-to-wazuh-mapping.md#14-log-source--agent-activity--wazuh-keyed-tier-35);
the admin how-to is in [installation.md](installation.md#the-agent-activity-log-source---logs).

---

## The moving parts

| File | What it is |
|---|---|
| `custom-whisper` + `custom-whisper.py` | The connector. Wrapper + the actual Python. integratord runs the wrapper; it execs the `.py` on Wazuh's bundled interpreter. |
| `whisper_client.py` | Shared plumbing — the HTTPS client, TLS/CA handling, the retry/error rules, the IOC parsers, key/URL resolution. Imported by both the connector and the CLI. |
| `whisper-investigate` + `whisper-investigate.py` | The on-demand analyst CLI (the MCP client + the report renderer). |
| `whisper-logs` + `whisper-logs.py` | The agent-activity poller (keyed tier). Reuses the connector's client/auth/dedup/socket via import; scheduled by a 60s wodle. Installed only with `--logs`. |
| `whisper_agent_rules.xml` | Turns the poller's `data.whisper_agent.*` events into alerts (dns refused→6, allow→3, conn→3, alloc→4, gap→8). Group `whisper_agent_activity`, disjoint from enrichment. |
| `whisper_rules.xml` | Turns a verdict into an alert level (known_bad→12, suspicious→7, …), with rules for new domains, named threat actors, malware TLS fingerprints and exploited CVEs. Without these, the enrichment is just a decoded event with no severity. |
| `whisper-template.json` | Registers the field *types* on the indexer, so `data.whisper.*` numbers/booleans index correctly (analysisd stringifies everything on the way through). |
| `dedup.db` (SQLite) | A small cache so the same indicator isn't re-looked-up on every alert within a TTL. |
| `install.sh` / `uninstall.sh` | Do the manual "copy files, patch ossec.conf, push the template, restart, verify" dance safely (with rollback), so you don't have to. |

---

## Why it's built this way

The interesting decisions, and the reasoning:

**We write a new alert, we don't touch the original.**
integratord runs after the alert is finalized and appended to an immutable log. There's no
in-flight alert to edit, and mutating alert history would be a bad idea anyway (it's a
tamper-evident audit trail). So enrichment is a new, linked alert. Idiomatic Wazuh.

**The verdict comes from evidence, never from the score.**
A high threat score doesn't make something "bad." A Tor exit node is on many lists, but they are
blocklist, spam and Tor categories, so it is `suspicious` and not `known_bad`. The graph's own coverage
answer is read first: a public resolver or a large file-hosting site that shows up on a threat list,
and that the graph has assessed as clean, is `known_good` with the listings kept as evidence. An
indicator the graph has not assessed is `unknown`, never `known_good`. This is the core design property,
and it's what the acceptance suite checks.

**Everything is stdlib-only, on Wazuh's own Python.**
No dependencies to install on the manager, no side services, no database of ours. It uses
Wazuh's interpreter, Wazuh's alert socket, and the customer's own indexer. The only external
thing is the Whisper API itself.

**Bring your own key.**
We never ship a key. The Whisper key is a per-organization secret; each deployer supplies their
own (env var for containers, a `640 root:wazuh` key file for VMs). It's deliberately kept out of
`ossec.conf` so it can't leak into a process command line, and it is only sent over HTTPS (or to the
manager itself).

**Heavy fields are opt-in; benign infrastructure stays quiet.**
The default lookups fit inside the limits of a caller without a key. TLS fingerprints, web links,
look-alike domains and full-URL lookups are opt-in, because they cost more queries, cover few
indicators or send more. And every field is signal-gated — a clean IP doesn't
sprout empty threat blocks. We dropped several proposed fields entirely because, against the
live graph, they'd have misled an analyst more than helped.

---

## What an enrichment looks like

The connector writes one `data.whisper.*` object. For the Tor IP, with graph values read on
2026-12-23:

```json
"whisper": {
  "schema_version": "1.1",
  "ioc": "185.220.101.1", "type": "ipv4",
  "verdict": "suspicious", "risk_score": 22.5, "level": "MEDIUM",
  "asn": { "number": 60729, "name": "TORSERVERS-NET", "org": "Stiftung Erneuerbare Freiheit", "country": "DE",
           "reputation": { "score": 50.0, "category": "SUSPICIOUS" } },
  "prefix": "185.220.101.0/24",
  "prefix_threat": { "level": "LOW", "score": 2.4, "is_threat": true, "threat_neighbor_count": 182 },
  "geo": { "country": "DE", "city": "Berlin (Charlottenburg-Wilmersdorf), DE" },
  "threat_feed": { "feeds": ["tor-exit-nodes", "…"], "categories": ["blacklists", "proxies", "spam", "tor"],
                   "flags": ["isThreat", "isSpam", "isBlacklist", "isTor", "isAnonymizer"], "sources_count": 8 },
  "tags": ["anonymizer", "blacklist", "spam", "threat", "tor"],
  "coverage": { "granularity": "ipv4", "data_coverage": "ambiguous" },
  "permalink": "https://console.whisper.security/investigate?q=185.220.101.1",
  "source_ref": { "rule_id": "5710", "field_path": "data.srcip" },
  "dedup_key": "ipv4|185.220.101.1|000"
}
```

`source_ref` links back to the alert that triggered it. `dedup_key` is what the cache keys on.
Nullable fields are stripped before sending — a clean indicator produces a small, quiet envelope.

---

## Where everything lives on the manager

```
  /var/ossec/integrations/custom-whisper            the connector wrapper (750 root:wazuh)
  /var/ossec/integrations/custom-whisper.py         the connector
  /var/ossec/integrations/whisper_client.py         shared client (640 root:wazuh)
  /var/ossec/integrations/whisper-investigate[.py]  the analyst CLI
  /var/ossec/etc/rules/whisper_rules.xml            verdict → alert level
  /var/ossec/etc/whisper.key                        your API key (640 root:wazuh)
  /var/ossec/var/whisper/dedup.db                   the dedup cache (0770)
  /var/ossec/var/whisper-backup/                    copies of ossec.conf before each change (0700 root)
  /var/ossec/etc/ossec.conf                         holds the <integration> trigger block
  <indexer>/_template/whisper                        the field-type template
```

For the full field-by-field mapping, the verdict gates, and the acceptance criteria, see
[`whisper-to-wazuh-mapping.md`](whisper-to-wazuh-mapping.md) and
[`mvp-acceptance-criteria.md`](mvp-acceptance-criteria.md).