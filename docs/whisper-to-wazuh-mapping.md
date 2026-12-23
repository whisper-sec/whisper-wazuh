# Whisper → Wazuh data & field mapping

**Status:** shipped in **v1.0.0**, updated for **v1.4.0** (`schema_version` 1.1) · verified on
**Wazuh 4.14.12** · resolves [#3](https://github.com/whisper-sec/whisper-wazuh/issues/3)

Wazuh has no STIX-native sink. This spec defines how results from the Whisper infrastructure
graph are projected onto Wazuh's own data model — specifically, onto the **alert JSON** that
`analysisd` indexes into `wazuh-alerts-*`. The connector (Pattern **A**, an `integratord`
custom script on the manager — see [#2](https://github.com/whisper-sec/whisper-wazuh/issues/2))
enriches a triggering alert's IOC and writes the enrichment back as a **new, analyst-visible
alert** whose payload lives under `data.whisper.*`. This document is the field-by-field
contract for that payload, the rule that renders it, where the data lives, and how re-running
enrichment stays idempotent.

It is grounded in three verified sources: the locked scope in
[#1](https://github.com/whisper-sec/whisper-wazuh/issues/1), the live Whisper graph
(node/edge schema + `explain()` output, checked 2026-07-02), and the in-tree Wazuh 4.14.5
reference integrations `integrations/virustotal.py`, `integrations/maltiverse.py` and
`ruleset/rules/0490-virustotal_rules.xml` / `0997-maltiverse_rules.xml`.

---

## 0. Quick tour (read this first)

**What this integration does, in one sentence:** when a Wazuh alert contains a public IP or a
domain, a small script on the manager asks the Whisper graph about it and posts the answer back
into Wazuh as a *new* alert the analyst sees next to the original. From v1.3.0 it can also look up
file hashes, CVE ids, JA3 fingerprints and full URLs, once you add the trigger group or option for
them (§9).

```text
  Source alert (already in Wazuh)                      Whisper graph API
  ┌───────────────────────────────┐                  ┌─────────────────────┐
  │ rule 5710 "SSH brute force"   │                  │ explain(ioc)        │
  │ data.srcip: 185.220.101.1     │                  │ + targeted lookups  │
  └───────────────┬───────────────┘                  └──────────▲──────────┘
                  │ matches the <integration> filter            │
                  ▼                                             │ ③ look up
        wazuh-integratord ──runs──► custom-whisper script ──────┘
                                        │  ① extract the IOC (data.srcip)
                                        │  ② dedup check — if seen < TTL, stop here
                                        │  ④ build the data.whisper.* JSON
                                        ▼  ⑤ send one datagram
                        /var/ossec/queue/sockets/queue  (analysisd)
                                        │
                                        ▼
                NEW alert — rule 100502 "Whisper: … is SUSPICIOUS (MEDIUM)"
                data.integration = custom-whisper · data.whisper.*
                                        │
                                        ▼
                        wazuh-alerts-*  (native Alerts view)
```

**The one-minute version:**

- The original alert is **never modified** — Wazuh alerts are append-only, so the enrichment is
  a second, linked alert (§3).
- Everything Whisper says lives in **one JSON object, `data.whisper.*`**, with a fixed field
  contract (§4) and per-indicator mapping tables (§5).
- The **verdict** (`known_good` / `known_bad` / `suspicious` / `unknown`) is derived from
  *evidence*: the graph's coverage answer, its level and the category of each listing. It is never
  copied from the score (§6). No data means `unknown`, not safe.
- A small on-disk **dedup cache** stops the same IOC producing duplicate enrichment alerts
  within a TTL (§7).
- Enrichment alerts sit in their **own rule group** that the trigger filter never watches, so
  the script can never re-trigger itself (§6, §8).

**Reading guide:**

| If you want to know… | Read |
|---|---|
| How Wazuh's alert plumbing works (socket, `data.*`, indexing) | §2 |
| Why the data lands where it lands (and what was rejected) | §3 |
| What the enrichment JSON looks like (with examples) | §4 — examples in §4.1 and §4.4 |
| Exactly which Whisper field maps to which Wazuh field | §5 |
| How good/bad/suspicious/unknown is decided, and alert severity | §6 |
| Why re-running never duplicates alerts | §7 |
| The correctness rules the implementation must obey | §8 |
| Which alert fields IOCs are extracted from | §9 |
| What's deferred, and what's still undecided | §10–§11 |
| Which lookups are opt-in, and what each one costs | §12 |
| What the on-demand CLI calls | §13 |

Everything below is the precise contract; each section opens with a one-line plain-English
summary so you can skim at the depth you need.

---

## 1. Purpose & scope

**Exit criteria (issue #3):** (a) a field-by-field mapping for each supported indicator type,
(b) a decision on where enriched data lives (side index vs. enrichment object vs. CDB list),
and (c) an idempotency / dedup strategy. All three are specified below.

**In scope (MVP):**

- **Direction:** alert **enrichment only** (Whisper → Wazuh). The threat-intel *feed* direction
  (Whisper → Wazuh, for detection) is post-MVP (§10, Pattern B).
- **Indicator triggers:** **IPv4, IPv6, Domain**, extracted from alert fields (§9). IPs are
  validated with stdlib `ipaddress`; **non-global IPs are skipped**, and so are domain names that can
  only be internal (§9).
- **Added in v1.3.0:** file hash (SHA-256), CVE id and JA3 triggers, each active only for the
  trigger groups you choose, and an opt-in full URL lookup (§5.5, §9).
- **ASN** is emitted as *context* inside IP enrichment — it is **not** a trigger.
- **Sink:** a new correlated alert via the `analysisd` queue socket, payload under
  `data.whisper.*` (§3, §4). **Not** a side index.

**Out of scope:** ASN and email *triggers*, and file paths (`syscheck.path`); CDB feed / detection
direction; dashboard plugin; backfill of historical alerts; multi-hop graph traversal. See §10.

---

## 2. Wazuh data model primer

> **In short:** a Wazuh alert is a JSON document; whatever an integration sends becomes
> `data.<name>.*`; new alerts are injected through a Unix socket with a tiny header; and the
> indexer freezes each field's type on first write — so we pin our types up front.

### 2.1 The alert JSON envelope

A Wazuh alert, as indexed into `wazuh-alerts-4.x-*`, has these top-level keys (not all are
always present):

| Key | Meaning |
|---|---|
| `timestamp` | ISO-8601 with ms + tz |
| `id` | alert id (unix-seconds.microseconds form); not used for dedup — see §7 |
| `rule` | `{id, level, description, groups[], mail, firedtimes, mitre, …}` |
| `agent` | `{id, name, ip}` — `agent.ip` absent when `agent.id == "000"` (manager) |
| `manager` | `{name}` |
| `cluster` | `{name, node}` — only when clustering is enabled |
| `decoder` | `{name, parent}` |
| `location` | log source path, or the integration location token for injected events |
| `full_log` | raw event text |
| `previous_output` | only on frequency/composite rules |
| `data` | **decoded dynamic fields** — where all custom/vendor content lives |

### 2.2 The `data.*` namespace — the one rule that governs everything

Decoder-extracted fields and JSON-decoded input keys are nested under the top-level **`data`**
object. When an integration sends a JSON event whose top-level key is `whisper`, `analysisd`
re-decodes it and the field appears in the indexed document as **`data.whisper.*`**.

> **The prefix rule (load-bearing — a common mistake):**
> In **rules XML** you match the field by its **un-prefixed** decoded name:
> `<field name="integration">…</field>`, `<field name="whisper.verdict">…</field>`.
> In **OpenSearch DSL / the dashboard** you query the **`data.`-prefixed** path:
> `data.integration`, `data.whisper.verdict`.
> The same field, two spellings depending on where you reference it.

### 2.3 Writing a new alert: the `analysisd` queue socket

The connector injects its enrichment by sending a UTF-8 datagram to the analysisd ingest socket.
Verified against `virustotal.py` / `maltiverse.py` @ v4.14.5:

- **Socket:** `AF_UNIX`, `SOCK_DGRAM`, path `{WAZUH_HOME}/queue/sockets/queue`
  (= `/var/ossec/queue/sockets/queue`). `connect → send → close`. No length prefix, **no trailing
  newline**.
- **Framing** — the string is `1:<location>:<json>`, where the leading `1` is the analysisd
  queue message-type header (a location-prefixed event). There are two forms, selected by the
  agent the enrichment is attributed to:

  ```text
  # Form A — manager / local (agent absent or agent.id == "000"):
  1:custom-whisper:{"integration":"custom-whisper","whisper":{…}}

  # Form B — real originating agent (agent.id != "000"):
  1:[001] (web01) 10.0.0.5->custom-whisper:{"integration":"custom-whisper","whisper":{…}}
  #    └─ location = "[{id}] ({name}) {ip|any}", then .replace('|','||').replace(':','|:')
  #       (colons inside the location are escaped as |:  so they don't collide with the
  #        framing delimiters)
  ```

  **Decision (confirmed, #12 Q3):** Whisper runs on the manager but enriches alerts whose
  `agent.id` is usually a real endpoint. Use **Form B** — stamp the enrichment onto the
  **originating agent** — so the new alert keeps its endpoint linkage in the native Alerts view.

- **Size guard:** `maltiverse.py` sets `MAX_EVENT_SIZE = 65535`; an oversized datagram fails with
  `errno 90` ("Message too long"). This is the origin of scope §3.8's **60 KB payload guard**:
  budget the *entire framed string* under ~64 KB, and keep the JSON well under 60 KB, falling back
  to `payload_too_large` (§8) when a full payload would overflow.

- **Script contract** (verified empirically on 4.14.5): `integratord` executes
  `/var/ossec/integrations/custom-whisper` with positional args —
  `argv[1]` = path to a temp JSON file holding the single triggering alert (one line; requires
  `<alert_format>json</alert_format>`; unlinked after the script exits) ·
  `argv[2]` = API key (`''` when unset) ·
  `argv[3]` = hook URL (from `<hook_url>`; the script ignores it as `virustotal.py` does — it must
  **not** validate the URL) ·
  `argv[4]` = `debug` or `''` ·
  `argv[5]` = options tmp file (JSON from `<options>`, `''` when unset) ·
  `argv[6]` = timeout (default `10`) · `argv[7]` = retries (default `3`) ·
  plus a literal trailing `> /dev/null 2>&1` argument when debug is off — **read args
  positionally, never rely on `argc`.** The `<options>` JSON (argv[5]) is the config channel for
  `api_url` (must be `https://`; `http://` only without a key or on loopback), `dedup_ttl`,
  `dedup_scope` (`endpoint` | `org` — §7.2), `extra_enrichments`
  (a JSON list of opt-in Tier-2 features, default none — §12), `exclude_domains` (a JSON list of
  domains that are never sent, each with its subdomains, default none — §9.1), `deadline` (the wall-clock budget
  in seconds for the whole invocation, default `20`: integratord runs integrations serially, so
  every query and every IOC is bounded by it and a retry never sleeps past it) and `max_iocs`
  (the most IOCs enriched per alert, default `5`); resolution order: options → environment
  (`WHISPER_API_URL` / `WHISPER_DEDUP_TTL` / `WHISPER_DEDUP_SCOPE` / `WHISPER_EXTRA_ENRICHMENTS` /
  `WHISPER_EXCLUDE_DOMAINS` / `WHISPER_DEADLINE` / `WHISPER_MAX_IOCS`) → built-in default. Scripts live in `/var/ossec/integrations/`,
  perms `750`, owner `root:wazuh`.

### 2.4 How `data.whisper.*` lands in the indexer

The wazuh-indexer (OpenSearch) applies `extensions/elasticsearch/7.x/wazuh-template.json`
(patterns `wazuh-alerts-4.x-*`, `wazuh-archives-4.x-*`). Relevant settings, verified @ v4.14.5:

- `index.mapping.total_fields.limit = 10000` (ample headroom — but keep `data.whisper.*` shallow).
- `date_detection = false` (date-looking strings are **not** auto-coerced to `date`).
- One dynamic template, **`string_as_keyword`**: any new string field maps to `keyword`
  (exact-match, no `.keyword` subfield). So **string `data.whisper.*` fields index with no template
  change** — this is how community custom integrations work.

> **Stringification (verified live on 4.14.5 — supersedes the earlier "first-write-wins"
> analysis):** `analysisd`'s JSON decoder converts **every leaf value to a string** before
> indexing — `7.4` → `"7.400000"`, `true` → `"true"`, `60729` → `"60729"`, and JSON `null` →
> the **literal string `"null"`**. Two consequences:
>
> 1. There is **no numeric-vs-string first-write conflict** to guard against — nothing arrives
>    numeric, so without a template every `data.whisper.*` field maps `keyword` and
>    `risk_score`/counts can never be range-queried or aggregated. The fix is the **§4.3
>    template**: type those fields numerically/boolean/date and let OpenSearch **coerce** the
>    stringified values (`"7.400000"` → `float` — coercion + range query verified live).
> 2. The connector **strips `null` values** from the payload before sending (`strip_nulls`) —
>    otherwise nullable fields (`asn.name`, `advisory`, `graph_node_id`, …) index as the
>    keyword string `"null"`. Nullable fields are *omitted* when unknown; empty **lists** are
>    kept (stable structure; they index as no-value).
>
> **Rules for `data.whisper.*`:** (1) keep it **shallow**; (2) arrays of **scalars** are fine,
> arrays of objects with *varying* keys are not; (3) never emit JSON `null`; (4) every
> non-string field must be typed in the §4.3 template — numeric/date entries carry
> `ignore_malformed` (a bad value drops the field, never the alert); booleans cannot
> (`ignore_malformed` is unsupported there), so boolean fields must only ever receive
> `"true"`/`"false"` — which the connector guarantees. Installed **before first ingest**.

---

## 3. Where enriched data lives — decision

Three sinks were considered. **Decision: (a) — the enrichment object as a new alert under
`data.whisper.*`.**

| Option | What it is | Verdict |
|---|---|---|
| **(a) Enrichment object in a new alert** `data.whisper.*` | Inject a new alert via the analysisd socket (§2.3); enrichment nests under `data.whisper.*`; original alert untouched; rendered by `whisper_rules.xml`. | **CHOSEN (MVP).** Idiomatic — exactly how in-tree `virustotal`/`maltiverse` enrich. Shows up in the native Alerts view; one store; correlatable in the dashboard. |
| **(b) Side / secondary index** (`whisper-enrichment-*`) | A standalone service reads/writes a separate indexer index. | **Rejected** (Pattern C, #2). Off the beaten path for Wazuh; enrichment would not surface as native alerts; a second store = two sources of truth. |
| **(c) CDB list** (`/var/ossec/etc/lists/…`) | Key:value lists Wazuh matches at decode/rule time. | **Post-MVP (Pattern B).** This is *detection* (match an IOC → raise a rule), a different capability from *enrichment*. Format captured in §10.1 for the feed milestone. |

The rest of this spec details option (a).

---

## 4. The enrichment envelope

> **In short:** one JSON object, `data.whisper.*`, with a fixed set of fields — the IOC's
> identity, the verdict plus its evidence, linkage back to the source alert, and bookkeeping
> (dedup key, truncation flags). Two worked examples: an IP (§4.1) and a domain (§4.4).

### 4.1 Injected JSON (what the script sends)

The script sends a flat top-level dict; its keys become `data.*`. Convention mirrors the in-tree
integrations (`{'integration': '<name>', '<name>': {…}}`):

```json
{
  "integration": "custom-whisper",
  "whisper": {
    "schema_version": "1.1",
    "ioc": "185.220.101.1",
    "type": "ipv4",
    "known": true,
    "available": true,
    "verdict": "suspicious",
    "risk_score": 22.5,
    "level": "MEDIUM",
    "permalink": "https://console.whisper.security/investigate?q=185.220.101.1",
    "graph_node_id": "ipv4/185.220.101.1",
    "source_ref": {
      "rule_id": "5710",
      "alert_id": "1751414400.123456",
      "agent_id": "001",
      "field_path": "data.srcip",
      "original_full_log": "…first 512 chars of the source alert's full_log…"
    },
    "asn": {
      "number": 60729,
      "name": "TORSERVERS-NET",
      "org": "Stiftung Erneuerbare Freiheit",
      "country": "DE",
      "reputation": { "score": 50.0, "category": "SUSPICIOUS" }
    },
    "prefix": "185.220.101.0/24",
    "prefix_threat": { "level": "LOW", "score": 2.4, "is_threat": true, "threat_neighbor_count": 182 },
    "geo": { "country": "DE", "city": "Berlin (Charlottenburg-Wilmersdorf), DE" },
    "threat_feed": {
      "feeds": ["duggytuxy-datashield-critical", "firehol-abusers-1d", "stamparm-ipsum", "tor-exit-nodes", "…"],
      "categories": ["blacklists", "proxies", "spam", "tor"],
      "flags": ["isThreat", "isSpam", "isBlacklist", "isTor", "isAnonymizer"],
      "sources_count": 8,
      "first_seen": "2026-08-26T14:45:23.568618858Z",
      "last_seen": "2026-12-23T00:01:55.250052168Z"
    },
    "tags": ["anonymizer", "blacklist", "spam", "threat", "tor"],
    "coverage": { "granularity": "ipv4", "data_coverage": "ambiguous" },
    "dedup_key": "ipv4|185.220.101.1|001",
    "truncated": false
  }
}
```

Indexed, this becomes `data.integration = "custom-whisper"`, `data.whisper.verdict = "suspicious"`,
`data.whisper.threat_feed.feeds = [...]`, etc.

The graph values above were read live on 2026-12-23 and drift with the graph. The keys and types do
not. The `source_ref` values are illustrative.

> **No `null` anywhere:** nullable fields (`advisory`, `asn.name`, `geo.city`, `whois.created`,
> `unmapped_summary`, `coverage.shared_host`, and `coverage.data_coverage` when the engine returns
> none) are **omitted** when unknown, never sent as JSON `null`: analysisd stringifies `null` into
> the literal keyword `"null"` (§2.4, verified live). Empty *lists* are kept, with the exceptions
> named in §5: withheld contact data and `threat_context` are left out entirely.

> **Why `suspicious` and not `known_bad`?** The Whisper score and level are *evidence*, not the
> verdict (§6). The graph's coverage answer is `ambiguous`, and the listings are blocklist, spam, Tor
> and proxy categories. None of them is a confirmed-bad category (C2, malware, phishing), so the
> verdict would stay `suspicious` even at level HIGH. A domain with a `known_bad` verdict is shown
> in §4.4.

### 4.2 Common envelope fields

These appear on **every** enrichment regardless of indicator type. (`ioc`, `type`, `known`,
`verdict`, `risk_score`, `permalink`, `graph_node_id`, `unmapped_summary`, `truncated` are the
fields locked in issue #1 §3.7; the rest are additions this spec introduces and flags in §11.)

| Field | Type | Description |
|---|---|---|
| `schema_version` | keyword | Envelope version. `"1.1"` from v1.3.0, `"1.0"` before. The changed fields are listed under [What changed in 1.1](#45-what-changed-in-11). |
| `ioc` | keyword | The indicator value that was enriched. A JA3 value carries the prefix `ja3:`, because a bare one looks like an MD5 file hash. A URL is the cleaned form that was sent (§9.1). |
| `type` | keyword | `ipv4` \| `ipv6` \| `domain` \| `hash` \| `cve` \| `ja3` \| `url`. |
| `known` | boolean | Whisper has a real graph **node** for this IOC. Determined by an anchored `MATCH` (or a feed listing, which implies a node) — **not** by `explain().found`, which returns `true` for any well-formed domain even with no node (verified 2026-07-06). For `hash`, `cve`, `ja3` and `url` it means the graph answered with coverage other than `no-data`. Distinct from `verdict`: "known" = *the graph knows it*, not *it is safe*. |
| `verdict` | keyword | `known_good` \| `known_bad` \| `suspicious` \| `unknown` — **evidence-derived** (§6). Never a raw copy of the Whisper score. |
| `risk_score` | float | Whisper `explain().verdictScore`, the score after the graph has reconciled listings with its allowlists. Before v1.3.0 this was the deprecated `score`, which can be higher: for `github.com` the two read 0.0 and 7.8 (2026-12-22). **Evidence surfaced, never the sole verdict.** Left out for `cve`, `ja3` and `url`. |
| `level` | keyword | Whisper `explain().level` enum (`UNKNOWN` \| `NONE` \| `INFO` \| `LOW` \| `MEDIUM` \| `HIGH` \| `CRITICAL`), verbatim. `INFO` is a real value (e.g. `8.8.8.8`) — the verdict gates treat it as no-severity (evidence must come from a category/flag). `UNKNOWN` means the engine did not assess the indicator; it never derives `known_good` (§6). `NONE` is also written when the graph gives no level, as for `ja3`. |
| `available` | boolean | Whisper `explain().available` — the scoring backend answered. `false` (degraded / `retryAfter`) forces `verdict = unknown` (§6, §11). |
| `advisory` | keyword *(omitted when unknown)* | The **top-level** `explain()` advisory (e.g. `allowlist-vouched`) — **not** a `coverage` sub-field. `allowlist-vouched` means an allowlist vouches for an otherwise listed indicator. `url-scoped-listing` means the listings are about single URLs on the host and not the host itself. **Never `null`** — nullable fields are stripped before send (§2.4). |
| `permalink` | keyword *(ip and domain types only)* | `https://console.whisper.security/investigate?q=<ioc>`. Someone without a Whisper account sees a sign-in page there; an account is free to create. Left out for `hash`, `cve`, `ja3` and `url`. |
| `graph_node_id` | keyword *(ip and domain types only)* | Stable Whisper node id (e.g. `ipv4/185.220.101.1`). |
| `coverage` | object | `granularity` ← IOC type (always present): `ipv4`, `ipv6`, `hostname`, `file-hash`, `cve`, `tls-fingerprint` or `url`. `data_coverage` ← the scalar `explain().coverage` string: `known-clean`, `malicious-evidenced`, `ambiguous`, `unassessed`, `no-data`, `listing-stopped`, `known-hash`, `known-cve` or `known-fingerprint`. It is what the verdict gates read first (§6). Omitted when absent; a non-string value is dropped with an `unmapped_summary` note (§8). It lives in this sub-field because `coverage` itself is an object in the indexer template. `shared_host` is not available at the REST layer and is **omitted** (never `null`). |
| `source_ref` | object | Linkage back to the triggering alert: `rule_id`, `alert_id`, `agent_id`, `field_path` (the `SUPPORTED_FIELD_PATHS` entry that produced the IOC, recorded in `data.`-prefixed form, e.g. `data.srcip`), `original_full_log` (truncated). |
| `dedup_key` | keyword | The idempotency key that suppressed/allowed this alert (§7). |
| `unmapped_summary` | text *(omitted when nothing was dropped)* | One-line summary of Whisper data the connector saw but did **not** map (no silent drops, §8). Absent — not `null` — when there is nothing to report (§2.4). |
| `truncated` | boolean | `true` if any list field was capped (§8). Per-list totals live beside each list. |

### 4.3 Indexer template (typed fields with coercion — implemented in #17)

`string_as_keyword` (§2.4) maps everything `keyword` because analysisd stringifies all values.
The shipped template — **`integrations/whisper/whisper-template.json`** — types the non-string
fields and relies on OpenSearch **coercion** of the stringified values (verified live: a doc with
`"risk_score": "7.400000"` indexes as `float` and answers range queries).

**Install mechanics (resolves §11 Q9, verified live on the 4.14.5 indexer):**

- The stock alerts template is a **legacy** template (`_template/wazuh`, `order: 0`, patterns
  `wazuh-alerts-4.x-*` + `wazuh-archives-4.x-*`); no composable template touches the alerts
  patterns (composable ones are all `wazuh-states-*`).
- Ours installs as a **second legacy template at `order: 1`** — legacy templates merge by order,
  so it rides on top of the stock one (merge verified live: stock fields keep their mappings).
  **Never convert it to a composable `_index_template`** — a matching composable template
  silently *disables* all legacy templates for that index, nuking the entire stock mapping.
- Install (**before the first enrichment alert** — `install.sh` does this PUT as its first step,
  so an unreachable indexer aborts the install before the manager is touched):

  ```bash
  curl -sk -u <user>:<pass> -XPUT "https://<indexer>:9200/_template/whisper" \
    -H 'Content-Type: application/json' -d @whisper-template.json
  ```

- Templates apply to **new indices only**, and `wazuh-alerts-4.x-*` roll daily — after install
  the types take effect from the next daily index (on a dev stack, delete the current day's
  index to re-create it typed).
- The legacy `_template` API rejects unknown top-level keys (verified: `400` on a `_comment`
  key) — the template file must contain only `order`/`index_patterns`/`settings`/`mappings`.

**What the template types** (everything else is a string and maps `keyword` automatically):

| Field | Type |
|---|---|
| `risk_score`, `variants.confidence`, `asn.reputation.score`, `prefix_threat.score`, `cve.epss`, `cve.cvss` | `float` |
| `asn.number`, `threat_feed.sources_count`, `links.inbound_total`/`outbound_total`/`suspicious_count`, `prefix_threat.threat_neighbor_count`, `tls.cluster_size`/`count`, `whois.age_days` | `long` |
| `known`, `available`, `truncated`, `coverage.shared_host`, `prefix_threat.is_threat`, `cve.known_exploited`, `cve.ransomware` | `boolean` |
| `threat_feed.first_seen`/`last_seen`, `whois.created` | `date` |

All numeric/date entries carry `ignore_malformed: true` — a bad value drops the **field**, never
the alert. Keep the object shallow to stay well under `total_fields.limit` (§2.4).

### 4.4 Worked example — domain (`known_bad`)

Illustrative payload for a phishing typosquat, exercising the richer domain shape (§5.2). The host
and its values are invented. Its `verdict` **does** follow the §6 chain: `level HIGH` + a
confirmed-bad `phishing` category → `known_bad`. This is the default shape without contact data in
the plan: `links` and `variants` are opt-in (§12), and the withheld contact fields are absent.

```json
{
  "integration": "custom-whisper",
  "whisper": {
    "schema_version": "1.1",
    "ioc": "paypa1-secure.example",
    "type": "domain",
    "known": true,
    "available": true,
    "verdict": "known_bad",
    "risk_score": 62.4,
    "level": "HIGH",
    "permalink": "https://console.whisper.security/investigate?q=paypa1-secure.example",
    "graph_node_id": "hostname/paypa1-secure.example",
    "source_ref": {
      "rule_id": "62123",
      "alert_id": "1751418000.987654",
      "agent_id": "004",
      "field_path": "data.dns.rrname",
      "original_full_log": "…"
    },
    "dns": {
      "a": ["203.0.113.77"], "aaaa": [], "cname": ["cdn.hosting.example"],
      "ns": ["ns1.cheap-dns.example", "ns2.cheap-dns.example"], "mx": ["mail.cheap-dns.example"]
    },
    "whois": {
      "registrar": "NameCheap, Inc.",
      "registrar_id": "iana:1068",
      "created": "2026-06-24",
      "age_days": 7
    },
    "spf": { "include": ["_spf.cheap-dns.example"], "a": [], "mx": [], "ip": [], "exists": [] },
    "threat_feed": {
      "feeds": ["openphish", "phishtank"], "categories": ["phishing"],
      "flags": ["isThreat", "isPhishing"], "sources_count": 2,
      "first_seen": "2026-06-30T08:14:00Z", "last_seen": "2026-07-01T22:40:00Z"
    },
    "tags": ["phishing", "threat"],
    "coverage": { "granularity": "hostname", "data_coverage": "malicious-evidenced" },
    "dedup_key": "domain|paypa1-secure.example|004",
    "unmapped_summary": "contact data withheld (not in this plan)",
    "truncated": false
  }
}
```

### 4.5 What changed in 1.1

v1.3.0 changes the values or the meaning of these fields. Check saved searches, dashboards,
visualisations and your own rules that use them. Alerts indexed before the upgrade keep the old
values, so a search that spans the upgrade needs both.

| Field | Before (1.0) | From 1.1 | What to change |
|---|---|---|---|
| `threat_feed.categories` | Display names from a table in the connector: `C2 Servers`, `Phishing`, `TOR Network`, `General Blacklists` | The graph's own category slugs: `c2`, `phishing`, `tor`, `blacklists`, `malware-distribution`, `popularity` | Replace the names in filters and visualisations. Every listing now has a category, so counts go up |
| `risk_score` | `explain().score` (deprecated by the graph) | `explain().verdictScore` | Review thresholds. Hosts that an allowlist vouches for read lower |
| `asn.reputation` | `threatDensityScore`, `graphMetricsScore`, `historicalScore`, `prefixAgeScore` | `score` and `category` | The four old keys are gone. Use `asn.reputation.score` and `asn.reputation.category` |
| `geo.city` | A raw id such as `geoname:2950159`, or an older name | A readable name such as `Mountain View, US` | Replace `geoname:` values |
| `whois.registrar`, `whois.previous_registrar` | A raw id such as `iana:292` | A readable name such as `MarkMonitor Inc.` | Search the id in the new `whois.registrar_id` and `whois.previous_registrar_id`. Ids do not change when a registrar is renamed |
| `whois.registered_by`, `whois.email`, `whois.phone` | Empty when the plan has no contact data, as if the domain had none | Absent when withheld, with a note in `unmapped_summary` | Do not read an absent field as "no contact" |
| `prefix`, `prefix_threat` | The registered prefix | The announced prefix | Values can differ from older alerts for the same IP |
| `permalink` | `https://graph.whisper.online/…`, which returned 404 | `https://console.whisper.security/investigate?q=<ioc>`, IP and domain types only | Nothing, unless you parse the URL |
| `links`, `variants` | On by default for domains | Opt-in (§12) | Add `"links"` and `"variants"` to `extra_enrichments` to keep them |
| `verdict` | Derived from a feed list frozen in July 2026 | Derived from the graph's coverage and per-listing category (§6) | Expect fewer `unknown` and `suspicious` alerts for well-known sites |

---

## 5. Field-by-field mapping tables

> **In short:** each row says "this fact from Whisper lands in this `data.whisper.*` field".
> Read the *Whisper source* column as *where the fact comes from* (a node property, a graph
> traversal, or the `explain()` verdict call) and the arrow column as *where it goes*.

Notation for the **Whisper source** column:

- `node.<prop>` — a property read directly off the anchored node.
- `explain().<field>` — from `CALL explain(ioc)` (the authoritative threat verdict).
- A Cypher pattern — an **anchored, directional** traversal (one per category; §8).

> **Threat evidence comes from `explain().sources[]`, not Cypher `LISTED_IN`.** Each entry carries
> `feedId`, `category`, `isThreat`, `isPopularity`, `liveness`, `weight`, `firstSeen` and `lastSeen`.
> The connector takes the category and the polarity of every listing from there. Up to v1.2.2 it
> used a static `feedId → category` table instead, which knew 47 of the 426 live feeds on
> 2026-12-22. That table is gone.

### 5.1 IPv4 & IPv6 (identical mapping)

`type` = `ipv4` / `ipv6`. IPv6 has the **same** node property set as IPv4, with one difference:
IPv6 has **no `HAS_COUNTRY` edge**, so its country comes from its ASN.

| Whisper source | → `data.whisper.*` | Type | Notes |
|---|---|---|---|
| `explain().verdictScore` / `.level` | `risk_score` / `level` | float / keyword | Verdict derived in §6, not copied. |
| `explain().sources[].feedId` | `threat_feed.feeds[]` | keyword[] | Authoritative feed list. |
| `explain().sources[]` count | `threat_feed.sources_count` | integer | `len(sources)`. |
| `min/max explain().sources[].firstSeen/lastSeen` | `threat_feed.first_seen` / `last_seen` | date (ISO-8601) | ISO-8601 from `sources[]` (node `threatFirstSeen/LastSeen` are epoch-ms — do **not** mix; §11). |
| `node.is*` (true only) — `isThreat,isTor,isC2,isMalware,isPhishing,isSpam,isBruteforce,isScanner,isBlacklist,isAnonymizer,isProxy,isVpn,isBotnet,isDga,isExfilDestination,isOfacSanctioned,isStateActor,isReputation,isWhitelist` | `threat_feed.flags[]` | keyword[] | **Positive flags only** (omit false — avoids a noisy 19-col table). Raw Whisper flag names = stable keys. |
| `explain().sources[].category` | `threat_feed.categories[]` | keyword[] | The graph's own slugs, such as `c2`, `phishing`, `malware-distribution`, `blacklists`, `tor`, `popularity`. Sorted and unique. Before v1.3.0 these were display names (§4.5). |
| normalised from flags + categories | `tags[]` | keyword[] | Lowercased convenience tags (`tor`, `c2`, `phishing`, …). They come from `flags[]`, and for `suspicious` and `known_bad` also from the categories of the threat listings. |
| `(ip)-[:ANNOUNCED_BY]->(:ANNOUNCED_PREFIX)<-[:ROUTES]-(:ASN)`; `asn.name` → int after `AS` | `asn.number` | integer | **No direct IP→ASN edge.** `ROUTES` is directed `ASN→ANNOUNCED_PREFIX`. `AS15169` → `15169`. |
| properties of the same `ASN` node | `asn.{name,org,country,reputation}` | object | See §5.3. |
| `(ip)-[:HAS_COUNTRY]->(:COUNTRY).name` (IPv4), else the country of the ASN | `geo.country` | keyword | ISO country code. IPv6 always uses the country of the ASN. Best-effort: anycast IPs report the operator HQ, not the edge (§11). |
| `(ip)-[:LOCATED_IN]->(:CITY).displayName` | `geo.city` | keyword | A readable name, e.g. `Mountain View, US`. Never a `geoname:` id. |
| `(ip)-[:ANNOUNCED_BY]->(:ANNOUNCED_PREFIX).name` | `prefix` | keyword | The prefix announced in BGP (CIDR). |
| threat properties of the same node (`threatLevel,threatScore,isThreat,threatNeighborCount`) | `prefix_threat.{level,score,is_threat,threat_neighbor_count}` | object | **#29.** Comes from the network query above, so it costs no extra call. The prefix has its own threat reading, separate from the IP's: `185.220.101.0/24` read `LOW` with 182 threat-listed neighbours on 2026-12-23 while the IP itself read `MEDIUM`. **Signal-gated:** left out for prefixes with no threat reading. BGP hijack checks are on demand (`bgp-hijack-exposure`, §13) and not per alert, because an address block with more than one origin is often legitimate. |
| reverse `RESOLVES_TO` / co-host | `related.neighbors[]` + `related.neighbors_total` | object[] + int | **Deferred / best-effort — see §11.** A plain reverse `MATCH (h:HOSTNAME)-[:RESOLVES_TO]->(ip {name})` is rejected as an unanchored 2.6 B-node scan; needs a co-hosting workflow or passive-DNS path. Omit (with a note in `unmapped_summary`) if unavailable. |
| `CALL whisper.context(ip)` | `threat_context.{actors,actor_ids,techniques,technique_ids}` | object | **#85.** Only for `suspicious` and `known_bad`. See §5.4. |
| `(ip)-[:EMITS_TLS_FINGERPRINT]->(:TLS_FINGERPRINT)` | `tls.{fingerprint,kind,family,category,cluster_size,count}` | object | **#32, #83. OPT-IN (`extra_enrichments: ["tls_fingerprint"]`, §12), IPv4 only.** A JA3S or JA4S value the address answers with; `kind` is `ja3s` or `ja4s`. When an address has several, a named `family` is preferred over `unknown`. Rule 100506 fires on a named family. `cluster_size` is the number of IPs that share the value, **not** a known-bad count. **Emitted only when the edge exists.** Coverage is thin, so a missing `tls` object says nothing about the address. |

### 5.2 Domain

`type` = `domain`. Outgoing records come from one anchored query with a typed relationship list, and
incoming records (NS, MX) from a second one, both limited per relationship type. The query is never
a broad `-[r]-` (§8). Before v1.3.0 each row below was its own query, 23 in total for one domain.

| Category | Whisper source (directional Cypher) | → `data.whisper.*` | Type | Notes |
|---|---|---|---|---|
| A | `(d:HOSTNAME{name})-[:RESOLVES_TO]->(:IPV4)` | `dns.a[]` | keyword[] | May be empty (split-horizon/private DNS). |
| AAAA | `(d)-[:RESOLVES_TO]->(:IPV6)` | `dns.aaaa[]` | keyword[] | |
| CNAME | `(d)-[:ALIAS_OF]->(:HOSTNAME)` | `dns.cname[]` | keyword[] | |
| NS | `(d)<-[:NAMESERVER_FOR]-(ns:HOSTNAME)` | `dns.ns[]` | keyword[] | **`<-` direction** — NS/MX edges point neighbour→seed. Wrong direction silently returns the domains the seed *serves*, not its own records. |
| MX | `(d)<-[:MAIL_FOR]-(mx:HOSTNAME)` | `dns.mx[]` | keyword[] | **`<-` direction** (as NS). |
| Registrar | `(d)-[:HAS_REGISTRAR]->(:REGISTRAR)`, `registrarName` and `name` | `whois.registrar` + `whois.registrar_id` | keyword | A readable name (`MarkMonitor Inc.`) and the stable id (`iana:292`). Search the id when a registrar may have been renamed. |
| Previous registrar | `(d)-[:PREV_REGISTRAR]->(:REGISTRAR)` | `whois.previous_registrar` + `whois.previous_registrar_id` | keyword | The same `REGISTRAR` node can appear under both; the current registrar wins (§8). |
| Created | `CALL whisper.history.whois(domain)`, the newest record | `whois.created` | date | `YYYY-MM-DD`. For a subdomain it is the date of the registrable parent. Left out when there is no date. |
| Domain age | days from `whois.created` to the lookup | `whois.age_days` | integer | Rule 100507 fires on 0 to 29. Left out when there is no date. |
| Registered by | `(d)-[:REGISTERED_BY]->(:ORGANIZATION)` | `whois.registered_by` | keyword | Registrant org. **Contact data**, see the note below. |
| WHOIS email | `(d)-[:HAS_EMAIL]->(:EMAIL)` | `whois.email[]` | keyword[] | **Contact data.** |
| WHOIS phone | `(d)-[:HAS_PHONE]->(:PHONE)` | `whois.phone[]` | keyword[] | **Contact data.** |
| SPF | `(d)-[:SPF_INCLUDE\|SPF_A\|SPF_MX\|SPF_IP\|SPF_REDIRECT\|SPF_EXISTS]->(…)` | `spf` | object | `{include[], a[], mx[], ip[], redirect, exists[]}` — the policy graph, not a raw record string. |
| Links (out) | `(d)-[:LINKS_TO]->(:HOSTNAME)` | `links.outbound[]` + `links.outbound_total` | keyword[] + int | **OPT-IN (`"links"`, §12) from v1.3.0.** **Cap displayed to N (e.g. 25); total is a bounded count** — hub domains exceed 1 M links and cannot be exact-counted (§8). |
| Links (in) | `(d)<-[:LINKS_TO]-(:HOSTNAME)` | `links.inbound[]` + `links.inbound_total` | keyword[] + int | Opt-in, as above. Many inbound links from legit sites = trust signal. |
| Links (suspicious) | `(d)-[:LINKS_TO]->(o:HOSTNAME) WHERE o.isThreat` (bounded 500) | `links.suspicious_count` | int | Opt-in, as above. **#30 — guilt by association:** how many outbound targets are threat-listed. **Emitted only when > 0** (a clean domain stays quiet). Verified live 2026-07-11 (`google.com` → 1). |
| Variants | in-process generator + existence check (see note) | `variants[]` | object[] | **OPT-IN (`"variants"`, §12) from v1.3.0.** `{variant, method, confidence}`. Registered look-alikes only (`exists ≠ malicious`). |
| Threat context | `CALL whisper.context(domain)` | `threat_context.{actors,actor_ids,techniques,technique_ids}` | object | Only for `suspicious` and `known_bad`. See §5.4. |
| Threat feed | `explain().sources[]` + `node.is*` | `threat_feed.{feeds[],categories[],flags[],sources_count,first_seen,last_seen}` | object | As §5.1. Domain first/last-seen come from `explain().sources[]` (HOSTNAME nodes lack `threatFirstSeen/LastSeen`). Evidence only. |
| Verdict | `explain().coverage`, `.level`, `.sources[]` + `node.is*` | `verdict` / `level` | — | §6. `risk_score` is `explain().verdictScore`. |

> **Contact data depends on the plan.** `whois.registered_by`, `whois.email` and `whois.phone` appear
> only when the API key's plan includes contact data. Keyless use and the Free plan do not include
> it. The fields are then **absent**, and `unmapped_summary` says
> `contact data withheld (not in this plan)`. They are also absent when the graph has no WHOIS record
> for the domain. An absent field does not mean the domain has no contact.

> **Variants source:** the graph has no `LOOKALIKE_OF` edge. The connector mirrors the opencti
> approach: it generates typosquat candidates in-process (`homoglyph` 0.9,
> `omission`/`transposition`/`repetition` 0.7, `tld-swap` 0.5, `hyphenation` 0.3), then confirms
> registration with a single `UNWIND` existence query.

### 5.3 ASN (context only, emitted inside IP enrichment)

Never a standalone trigger. Emitted under `data.whisper.asn` when enriching an IP.

| Whisper source | → `data.whisper.asn.*` | Type | Notes |
|---|---|---|---|
| `asn.name` → int after `AS` | `number` | integer | e.g. `AS15169` → `15169`. |
| `asn.autNumAsName`, else `asn.caidaAsName` | `name` | keyword | The short network name, e.g. `TORSERVERS-NET`. |
| `asn.orgName` | `org` | keyword | The operator, e.g. `Stiftung Erneuerbare Freiheit`. New in v1.3.0. |
| `asn.caidaOrgCountry` | `country` | keyword | The country of the operator. |
| `asn.reputationScore`, `asn.reputationCategory` | `reputation.{score,category}` | object | The graph's reputation for the whole network, e.g. 50 and `SUSPICIOUS`. It describes the network and not the address, so it does not feed the verdict. Before v1.3.0 this object had four `*Score` keys (§4.5). |

### 5.4 Threat actors and ATT&CK techniques

New in v1.3.0 (#85). For IPs and domains with the verdict `suspicious` or `known_bad`, one
`whisper.context` call adds:

| Field | Type | Notes |
|---|---|---|
| `threat_context.actors[]` | keyword[] | Actor names, e.g. `APT29`. At most 10. Rule 100508 fires on it. |
| `threat_context.actor_ids[]` | keyword[] | The matching ids, e.g. `G0016`. |
| `threat_context.techniques[]` | keyword[] | ATT&CK technique names. At most 25. |
| `threat_context.technique_ids[]` | keyword[] | The matching ids, e.g. `T1003.002`. |

> **An empty or missing actor list does not mean "no actor".** Attribution data is sparse: most
> malicious indicators have no named actor in the graph. The object is left out when there is
> nothing to show. Do not close or downgrade an alert because `threat_context` is absent.

### 5.5 File hash, CVE, JA3 and URL

New in v1.3.0 (#84). Each type makes **one** query, has its own small envelope next to the common
fields (§4.2), and runs none of the DNS, WHOIS, network or threat-context lookups. The trigger paths
are in §9 and the verdict gates in §6.

| `type` | Whisper source | → `data.whisper.*` | Notes |
|---|---|---|---|
| `hash` | `CALL explain(<sha256>)` | `threat_feed.*`, `level`, `risk_score` | Coverage is `known-hash` or `no-data`. A hash the graph has never seen is `unknown` and never `known_good`. |
| `cve` | `CALL explain(<cve id>)` and `CALL whisper.vulnPosture(…)` in one statement | `cve.{known_exploited, ransomware, epss, cvss}`, `level`, `tags[]` | `known_exploited`: the CVE is in the CISA known-exploited catalogue. `ransomware`: known use in ransomware campaigns. The tags are `known-exploited` and `ransomware`. |
| `ja3` | `CALL explain('ja3:<md5>')` | `tls.{fingerprint, kind, family, label, category}` | `kind` is `ja3`. `family` is set for malware entries only, so a browser's name never raises rule 100506. |
| `url` | `CALL whisper.assessUrl(<url>)` | `url.{path_level, host_level, path_coverage, host_coverage}`, `level` | **OPT-IN (`"url_lookup"`, §12).** Path and host are assessed separately, so a malicious file on a trusted host is visible: the path can read `CRITICAL` while the host reads `NONE`. |

---

## 6. `explain()` → verdict / level / rule-level

> **In short:** the score is *evidence*, never the answer. The verdict comes from what the graph says
> it knows about the indicator (coverage), how severe that is (level), and what kind of lists it is
> on (category). "No data" always means `unknown`, never "safe". The verdict then sets the alert's
> severity.

The connector derives `data.whisper.verdict` from `explain().coverage`, the `level` enum, the
category and polarity of each listing, and the node flags. It never uses the score alone and never
parses the human `explanation` string.

**IP and domain gates** (evaluated in order, first match wins):

| # | Condition | `verdict` |
|---|---|---|
| 1 | The scoring backend is unavailable, or the graph has no node for the indicator | `unknown` |
| 2 | Coverage is `known-clean` and the level is below `HIGH` | `known_good` |
| 3 | The node carries a hard-bad flag (C2, malware, phishing, botnet, exfiltration destination, OFAC sanctioned, state actor), **or** the level is `HIGH`/`CRITICAL` and at least one threat listing has a confirmed-bad category | `known_bad` |
| 4 | Coverage is `malicious-evidenced` or `ambiguous`, **or** the level is `LOW` or above, **or** there is a live threat listing, **or** a bad node flag is set and coverage is not `listing-stopped` | `suspicious` |
| 5 | Anything else | `unknown` |

The confirmed-bad categories are `c2`, `malware-distribution`, `phishing`, `bruteforce`, `attacks`,
`exfiltration`, `malicious-domains`, `infrastructure`, `state-actor`, `ofac-sanctions`,
`sanctions-lists`, `scam`, `crypto-scam` and `consumer-scam`. A **threat listing** is one the graph
marks `isThreat` and not `attributionOnly`: an attribution-only listing names the indicator in a
report without accusing it.

How to read the gates:

- **Known-clean comes first.** The graph has already weighed the listings against its allowlists
  when it answers `known-clean`. `8.8.8.8` appears on several threat lists, reads `INFO` and
  `known-clean` with the advisory `allowlist-vouched`, and is `known_good`.
- **A listing about one URL does not convict the host.** Sites such as `github.com` host files that
  end up on malware lists. The graph marks these with the advisory `url-scoped-listing`. The feeds
  stay in `threat_feed.*` as evidence, and the verdict for the host stays `known_good`. To see the
  verdict for the exact path, turn on `url_lookup` (§12).
- **No data is not benign.** `no-data`, `unassessed` and `listing-stopped` never reach `known_good`.
- **A hit with weaker evidence is `suspicious`.** Spam sources, scanners and general blocklists stop at
  gate 4 unless a confirmed-bad category or flag applies. Being a Tor exit, proxy or VPN is context
  and not evidence on its own.

**Gates for the other types:**

| `type` | `known_bad` | `suspicious` | `known_good` | `unknown` |
|---|---|---|---|---|
| `hash` | Level `HIGH` or `CRITICAL` | Level `LOW` or `MEDIUM` | A known-good source lists it (NSRL) | Everything else, including `no-data` |
| `cve` | Known to be exploited | Level `HIGH` or `CRITICAL` | never | Everything else |
| `ja3` | never | Category `MALWARE` | never | Everything else |
| `url` | Level `HIGH` or `CRITICAL` | Level `LOW` or `MEDIUM`, or coverage `malicious-evidenced` or `ambiguous` | The path itself is `known-clean` | Everything else, including a clean host with an unassessed path |

For all four, an unavailable backend gives `unknown`. A JA3 value describes a client's TLS settings,
and unrelated software can share it. That is why a JA3 match is a lead and never `known_bad`.

**Rules in `whisper_rules.xml`.** A base classifier at level 0 plus children, mirroring
`0490-virustotal_rules.xml` (VT uses level 12 for malicious, 3 for benign). The file itself is the
reference: [`whisper_rules.xml`](../integrations/whisper/whisper_rules.xml).

| Rule | Level | Fires on | Notes |
|---|---|---|---|
| `100500` | 0 | every enrichment event | Base classifier, no alert. From v1.4.0 it also checks where the event comes from, see below |
| `100501` | 12 | `known_bad` | VT-malicious parity |
| `100505` | 14 | `known_bad` with level `CRITICAL` | Whisper-specific escalation |
| `100502` | 7 | `suspicious` | Analyst-review band |
| `100503` | 3 | `known_good` | Informational |
| `100504` | 3 | `unknown` | Text: "Whisper: no threat verdict for …". Up to v1.2.2 it said "no graph data", which was wrong for indicators the graph knows. Set to 0 to suppress (§11 Q8) |
| `100506` | 7 | a named TLS family other than `unknown` | Refines `suspicious`, `known_good` and `unknown`; a `known_bad` IP keeps its own, higher alert. The family is in the text. The data comes from the opt-in `tls_fingerprint` (§12) or from a Suricata JA3 (§5.5). Was level 12 for the Cobalt Strike JARM only |
| `100507` | 8 | a domain registered in the last 30 days (`whois.age_days` 0 to 29) | Refines `suspicious`, `known_good` and `unknown`. A domain with no date never raises it |
| `100508` | 12 | a named threat actor (`threat_context.actors`) | Refines `suspicious` and `known_bad`; a `known_bad` with level `CRITICAL` keeps 100505 and its level 14. The actor is in the text |
| `100509` | 0 | every enrichment of type `cve` | Classifier, no alert. CVEs do not use the verdict rules above |
| `100550` | 12 | a CVE known to be exploited | |
| `100551` | 3 | a CVE rated `HIGH` or `CRITICAL` without known exploitation | Other CVEs raise no Whisper alert |

> **Rule 100506 had stopped matching.** It looked for the family `cobalt-strike-default`, a JARM
> entry. The graph holds no JARM fingerprints any more, so the rule could not fire for anyone who had
> enabled `tls_fingerprint`. From v1.3.0 it fires on any named family. It starts at level 7 because
> unrelated servers can share a JA3S or JA4S value.

Rules 100505 to 100508 hang off the verdict rules, so one of them fires **instead of** the verdict
rule it refines and never next to it. The CVE rules have their own branch. To find every alert with a
given verdict, filter on `data.whisper.verdict` and not on the rule id.

Two matching subtleties, both handled in the file:

- **`<field>` matches by substring (osmatch), not exact.** Values are anchored with
  `type="pcre2">^…$`, so a future value can never false-match.
- The field names carry **no `data.` prefix** (§2.2). Children omit `<decoded_as>` (only the base
  rule 100500 needs it), which matches the in-tree VT/maltiverse rule pattern.

**Only the connector can raise these rules.** Any JSON log can carry `"integration":"custom-whisper"`,
so the field proves nothing about the sender. From v1.4.0 rule 100500 also has a `<location>` that
matches only the connector's own events: `custom-whisper` for an alert of the manager, and
`(name) address->custom-whisper` for an alert of an agent. To test the rules with `wazuh-logtest`, pass
that location: `-l custom-whisper`. An event from your own script needs its location added to the rule.

The `whisper_enrichment` group and rule-id range `100500+` (native rules stay below 100000) matter
for feedback-loop prevention (§8). The new rules also carry a group of their own: `whisper_c2` (100506),
`whisper_new_domain` (100507), `whisper_threat_actor` (100508), `whisper_known_exploited` (100550) and
`whisper_vulnerability` (100551). Never use any `whisper…` group as a trigger.

---

## 7. Idempotency & dedup strategy

> **In short:** Wazuh alerts can't be updated, only appended — so instead of "overwrite the old
> answer" the script checks a small on-disk cache *before sending*: if this IOC was enriched
> recently (within the TTL), it stays silent. Same IOC, 500 hits, one enrichment alert.

**The core asymmetry with the sister connector.** `whisper-opencti` is idempotent by
**upsert**: STIX SCOs get spec-deterministic IDs from their key properties and SDOs/relationships
get deterministic `generate_id` UUIDv5s, so re-enriching produces the *same* IDs and OpenCTI
*updates in place*. **Wazuh has no upsert.** An injected alert is a new, immutable event appended
to `wazuh-alerts-*`; you cannot "re-write" a prior enrichment. Therefore idempotency here is
achieved by **dedup-before-emit**, not by stable IDs after the fact. Note the Wazuh alert `id`
(§2.1) is **not** the dedup key — it is unique per emitted event, so it could never *suppress* a
duplicate; dedup keys on IOC identity (`dedup_key`, below).

**Strategy:**

1. **Stable structure → stable key.** Deterministic field ordering and values (the same IOC +
   graph state always serialises identically) is what makes the dedup key itself stable. This is
   the Wazuh analogue of opencti's stable-ID guarantee.
2. **Dedup key:** `dedup_key = "{type}|{ioc}|{agent_id}"`. `agent_id` is **config-gated via the
   `dedup_scope` knob** (§2.3): `endpoint` (default) includes it — the same IOC on two hosts =
   two analyst-relevant events; `org` drops it for org-wide dedup. (Compare: opencti keys SCO
   IDs off value(+type); the Whisper Splunk add-on caches keyed by `indicator + type`,
   TTL 3600 s.)
3. **Check first — before the Whisper lookup.** On each triggering alert, compute `dedup_key`;
   if it is present and unexpired in the cache, **skip the enrichment entirely — no Whisper API
   call, no socket send** (saves API budget and makes the skip observable as a single log line).
   Otherwise enrich, emit, and record the key with a timestamp. This directly satisfies issue #1
   AC #8: *"re-running within the dedup TTL produces no duplicate enrichment alerts."*
4. **TTL:** default 3600 s (Splunk-add-on parity). After expiry a fresh enrichment alert is
   allowed — intentional re-surfacing of still-relevant context.
5. **Persistent cache — required (implemented in #15).** `integratord` **spawns the script per
   matching alert**, so an in-process dict does **not** persist between alerts and would never
   dedup. The cache is a cross-invocation **SQLite** DB at **`/var/ossec/var/whisper/dedup.db`**
   (backend decided in #12 Q2 — stdlib `sqlite3`, atomic commits, `busy_timeout` so concurrent
   script processes serialize writes; **default rollback journal, no WAL**, so no persistent
   sidecar files — flush with `rm dedup.db*`). One table `dedup(key PRIMARY KEY, ts)` (indexed on
   `ts`). `check_dedup` is a **read-only `SELECT`** (shared lock — the write lock stays off the hot
   read path); `record_dedup` prunes expired rows (`ts < now − ttl`) under the write lock it
   already holds for the upsert, so the DB stays bounded by the TTL window. The check runs
   **before** the Whisper lookup; the key is recorded **only after a successful emit** (a failed
   enrichment stays retryable). **Fail-open:** any cache error makes `check_dedup` return `false`
   (never suppress) — a duplicate alert beats silently losing all enrichment. A future timestamp
   (clock step-back) is treated as not-suppressed so a clock anomaly can't hold back enrichment.
   TTL is configurable via the `<options>.dedup_ttl` knob (§2.3), `0` disables dedup, and each
   genuine emit **resets** the window (last-seen).
   > **Concurrency note:** two processes enriching the *same* IOC can race between check and record
   > and both emit — a rare duplicate under high concurrency for one IOC (best-effort suppression,
   > not a hard lock). The race can only ever produce a *duplicate*, never suppress a legitimate
   > first enrichment.
6. `schema_version` lets the dedup/rules contract evolve without silently colliding old and new
   payload shapes.

---

## 8. Determinism guarantees (opencti #61)

> **In short:** the same input must always produce the same output — every graph query is
> precise and directional, nothing is dropped silently, every capped list says how much was cut,
> and the payload always fits the socket. These rules make the enrichment predictable and the
> dedup key stable.

Carried over from the sister connector's determinism work and issue #1 AC #4–7:

- **Directional builders with named relationship types.** One anchored query for outgoing records and
  one for incoming records (§5.2), each with an explicit list of relationship types and a limit per
  type. Never a broad undirected `MATCH (n)-[r]-(m)`. Each query already knows which end is the
  neighbour, so no column-order direction reconstruction is needed.
- **Correct edge direction.** `RESOLVES_TO` domain→IP; `ALIAS_OF` domain→CNAME; **`NAMESERVER_FOR`
  and `MAIL_FOR` read with `<-`** (neighbour→seed). Getting these backwards silently returns wrong
  data.
- **Stable, human-readable keys.** `whois.registrar` vs `whois.previous_registrar`, `dns.mx` vs
  `dns.ns` — never raw Whisper edge names. When one node qualifies for two keys, resolve
  deterministically (the current registrar wins over a previous one; dedup edges by
  `(source, target, type)` first-writer-wins).
- **No silent drops.** Whisper data the connector sees but does not map is summarised in
  `unmapped_summary`, never dropped silently. The same field says when the API held data back, such
  as `contact data withheld (not in this plan)`. (This *reverses* opencti's silent-drop default for unmappable STIX labels.)
- **Explicit truncation.** Every capped list emits both the displayed slice **and** a total:
  `links.inbound[]` + `links.inbound_total`, plus a top-level `truncated: true`. Because hub-domain
  `LINKS_TO` fan-out exceeds 1 M (exact `count()` errors), totals are **bounded counts**
  (count-up-to-ceiling), not guaranteed exact — the ceiling is documented, not hidden.
- **Cypher safety.** The IOC is passed as a **bound query parameter** (`{"parameters": {"v": …}}`
  on `POST /api/query`) — verified working, including procedure arguments, 2026-07-06. This
  supersedes the earlier opencti-era guidance to JSON-escape and inline the value: bound
  parameters eliminate the Cypher-injection surface entirely and keep the plan cacheable. Never
  string-interpolate the IOC into the query.
- **Payload guard.** Serialised `data.whisper.*` is budgeted well under 60 KB; on overflow the
  connector drops the largest optional lists first and sets `unmapped_summary` +
  `verdict`/core fields, falling back to a `payload_too_large` marker rather than a failed send
  (§2.3 size limit).

---

## 9. IOC extraction — `FIELD_PATHS`

IOCs are pulled from **one maintained table** of dotted alert-field paths, each row carrying a
type hint (drives the normaliser) and a status (`active` | `inactive`). IPs are validated with
stdlib `ipaddress` and **non-global IPs are skipped**; `ip:port` / `[ipv6]:port` suffixes are
stripped, and an IPv4 address inside an IPv6 one (`::ffff:a.b.c.d`, and NAT64's `64:ff9b::a.b.c.d`)
is unwrapped before the guard. An IP arriving via a "domain" path is still treated as an IP. From
v1.4.0 multicast and site-local addresses count as non-global.

**Domain names that can only be internal are skipped** with `skip reason=internal-domain` (v1.4.0),
also as the host of a URL. These are the names under `.local`, `.localhost`, `.localdomain`,
`.internal`, `.intranet`, `.private`, `.lan`, `.home`, `.corp`, `.arpa`, `.test`, `.example`, `.invalid`
and `.onion`. Names covered by the `exclude_domains` option are skipped with
`skip reason=excluded-domain`.

> **Validated (issue #12 Q1, 2026-07-06)** against the live 4.14.5 dev stack, the
> `wazuh-template.json` mappings, and the 4.14.5 rules/decoders source. Three starter-table
> spellings turned out **not to exist in Wazuh** and were dropped: `data.dns.question.name`
> (ECS-style — the real DNS-name paths are `dns.rrname`/`queryName`), `data.audit.remote_ip`
> (auditd decodes to bare `srcip`) and `data.remote_ip`. Suricata uses **`dest_ip`, not
> `dst_ip`** (`dst_ip` is Sophos XG only) — both are carried.

| Path (rules-XML name; query as `data.…` unless noted) | Hint | Evidence / notes |
|---|---|---|
| `srcip`, `dstip`, `audit.srcip` | ip | live-observed (sshd 5710/5715, nginx 31101) / template-mapped |
| `src_ip`, `dst_ip` | ip | Cisco FTD/ASA, Sophos FW decoders |
| `dest_ip` | ip | Suricata eve (0999 rule 99916) |
| `http.hostname`, `dns.rrname` | domain | Suricata eve (0999 rules 99917/99918) |
| `win.eventdata.ipAddress`, `.sourceIp`, `.destinationIp` | ip | Windows/Sysmon — casing verified against 0810/0840 rules |
| `win.eventdata.queryName`, `.destinationHostname` | domain | Sysmon event 22 / event 3 |
| `aws.sourceIPAddress` **and** `aws.source_ip_address` | ip | CloudTrail camelCase + Macie snake_case — both real |
| `aws.srcaddr`, `aws.dstaddr`, `aws.httpRequest.clientIp` | ip | VPC flow logs, AWS WAF |
| `aws.service.action.networkConnectionAction.remoteIpDetails.ipAddressV4`, `…portProbeAction.portProbeDetails.remoteIpDetails.ipAddressV4` | ip | GuardDuty findings (template type `ip`) |
| `src_endpoint.ip` | ip | Amazon Security Lake |
| `gcp.jsonPayload.sourceIP`, `gcp.jsonPayload.queryName` | ip / domain | GCP audit / Cloud DNS |
| `office365.ClientIP`, `ms-graph.actor.ipAddress` | ip | O365 `ClientIP` often carries `ip:port` — stripped by the normaliser |
| `ClientIP`, `OriginIP` | ip | Cloudflare WAF (0935 + 0999 rule 99902) |
| `ip_address` | ip | macOS screen-sharing auth (0999 rules 99909/99910) |
| `url` | url_host | **Host component of absolute URLs only** — nginx/apache access-log values are path-only (Q1 live evidence); squid-style absolute URLs carry a host |
| `syscheck.sha256_after` | hash | File integrity alerts; the path is top-level, not under `data.`. Active from v1.3.0, needs the `syscheck` trigger group or a rule id (below) |
| `vulnerability.cve` | cve | Vulnerability detection alerts, group `vulnerability-detector`. Skipped with `skip reason=cve-solved` when `vulnerability.status` is `Solved`. From v1.3.0 |
| `tls.ja3.hash` | ja3 | Suricata eve TLS events, group `suricata`. From v1.3.0 |
| `url` (again) | url | The full URL, **only with `extra_enrichments: ["url_lookup"]`**, in addition to the host lookup above. Absolute `http` and `https` URLs with a public host, up to 2,048 characters. User info, path parameters (`;jsessionid=`), query string and fragment are removed before sending. From v1.3.0 |
| `syscheck.path` | path | **`inactive`** — file paths are not supported; present so the extractor emits the normative `unsupported-type` line (TC-22) |

**`agent.ip` is deliberately NOT a trigger** (supersedes the starter table's row): it is present
on every agent alert, so it would enrich a public-IP agent's own address on every alert (noise —
the alert is not *about* the agent's IP) and make the `no-ioc` guard line unreachable. It remains
available as asset/entity *context*. Resolved with #12 Q1.

**Hash, CVE and JA3 lookups start only when you add their trigger group.** The connector sees an
alert only if the `<integration>` block's filter matches it, so an existing install that watches
`sshd` behaves as before. An install that already watches one of the groups below starts these lookups
when it upgrades.

| Type | Trigger group | Queries | Volume |
|---|---|---|---|
| `hash` | `syscheck` | 1 per distinct hash, per agent, per `dedup_ttl` | High on a busy manager: every added or changed file with a new hash is a lookup. Prefer a rule id such as `554` (file added) over the whole group |
| `cve` | `vulnerability-detector` | 1 per distinct CVE, per agent, per `dedup_ttl` | Bursts after a scan or a feed update |
| `ja3` | `suricata` | 1 per distinct JA3, per agent, per `dedup_ttl` | Low: clients share few values. The group also carries IPs and domains, which cost more |

How to narrow the filter, with the config to copy, is in
[installation.md](installation.md#adding-file-hashes-cves-and-ja3). Email triggers remain out of
scope.

### 9.1 What each type sends to Whisper

| Type | Sent to `graph.whisper.online` | Not sent |
|---|---|---|
| `ipv4`, `ipv6` | The public IP address | Private, link-local, multicast, reserved and TEST-NET addresses |
| `domain` | The domain name. With `"variants"`, also look-alike names generated from it | Names that can only be internal (the list in §9), and domains in `exclude_domains` |
| `hash` | The SHA-256 of the file | The file, its name and its path |
| `cve` | The CVE id | The package, its version and the host |
| `ja3` | The JA3 hash, as `ja3:<md5>` | The addresses and server name of the connection |
| `url` (opt-in) | Scheme, host, port and path | User info, path parameters, query string and fragment. Nothing when the host is an internal name or in `exclude_domains` |

No type sends the alert, the log line, the agent name or the agent id. Each request also carries the
connector's version in the `User-Agent` header, and your API key if one is set. A URL path can itself
hold a secret, such as a reset token. That is why `url_lookup` is off by default.

**An internal name under a public domain is sent**, because nothing marks it as internal. List your own
domains in `exclude_domains` before you add a trigger group whose alerts carry them, such as Sysmon DNS
queries. The key is sent over `https://` only, or to the manager itself.

---

## 10. Post-MVP & the CDB sink

### 10.1 CDB list format (Pattern B — feed / detection direction)

For the post-MVP feed milestone, Whisper indicators are pushed into **CDB lists** for real-time
matching (detection, not enrichment):

- **On disk:** plain text, one `key:value` per line, under `/var/ossec/etc/lists/<name>`
  (no extension); Wazuh compiles it to a `.cdb` binary on load. Value may be empty (`key:`).
  Keys containing colons are quoted (`"a0:a0:…":`). IP subnet keys use a trailing-dot dotted-quad
  prefix (`192.168.:` = /16, `10.1.1.1:` = /32) with `lookup="address_match_key"`.
- **Register:** `ossec.conf` → `<ruleset><list>etc/lists/<name></list>`.
- **Match in rules:** `<list field="srcip" lookup="address_match_key">etc/lists/whisper-bad-ip</list>`
  (lookups: `match_key`, `not_match_key`, `address_match_key`, `match_key_value`,
  `not_match_key_value` + `check_value`). Restart `wazuh-manager` after edits.

### 10.2 Other post-MVP items

Dashboard "enrich this" plugin (Pattern D); ASN and email triggers (as graph coverage allows);
historical-alert backfill (indexer-side reader); optional upstream to `wazuh/integrations`.

---

## 11. Design questions (from the research pass)

Flagged during requirement analysis. Kept here as the decision log — about half (items 1–3, 5, 9)
were resolved before or during the v1.0.0 build (struck through, with the resolving issue); the rest
are settled type/noise-policy calls or items deferred post-MVP, noted inline on each:

1. ~~**`SUPPORTED_FIELD_PATHS` validation.**~~ **Resolved (#12 Q1, 2026-07-06):** the §9 table
   is now validated against the live dev stack + 4.14.5 template/ruleset source; wrong
   spellings dropped, Suricata/Cloudflare/GuardDuty/Security-Lake paths added, `agent.ip`
   demoted to context.
2. ~~**Dedup cache backend & scope.**~~ **Resolved (#12 Q2 / #15, 2026-07-06):** backend =
   **SQLite** at `/var/ossec/var/whisper/dedup.db` (default journal, fail-open); default TTL
   **3600 s** (`dedup_ttl` knob); scope defaults to **per-endpoint** (`agent_id` in the key;
   `dedup_scope=org` drops it) — §7.
3. ~~**Agent attribution (Form A vs B).**~~ **Resolved (#12 Q3, 2026-07-06): Form B** — the
   enrichment alert is stamped onto the originating agent (§2.3).
4. **`related.neighbors[]` for IPs.** Reverse `RESOLVES_TO` / co-host enumeration is rejected as an
   unanchored scan. Decide the source (a Whisper co-hosting/attack-surface workflow, or
   passive-DNS/PTR) or mark the field deferred.
5. ~~**Feed polarity map.**~~ **Resolved (#14, 2026-07-06):** a static `feedId → category` map
   (43 feeds from the live graph) + prefix fallback for per-variant slugs ships in the connector
   (`FEED_CATEGORIES`), with trust / confirmed-bad / suspicious category sets driving §6.
   **Superseded in v1.3.0 (#80):** the table is gone. Category and polarity come from
   `explain().sources[]`, and the `url-scoped-listing` advisory covers sites that host many users'
   files.
6. **`owner` / `business_unit` (IP).** Issue #1 §3.5 lists these, but there is **no Whisper graph
   source** for them — they are asset-inventory (Wazuh-side) data. Either wire them from an asset
   list or mark them deferred. (`tags[]` **is** derivable from Whisper flags/categories and is
   kept.)
7. **Timestamp units.** Emit `threat_feed.first_seen`/`last_seen` as **ISO-8601** (from
   `explain().sources[]`); note that node `threatFirstSeen/LastSeen` are epoch-ms — never mix the
   two into the same keyword/date field (§2.4 type rule).
8. **`unknown` verdict level.** Level 3 (informational) vs 0 (suppress) is a team noise-policy
   call.
9. ~~**Indexer template install path.**~~ **Resolved (#17, 2026-07-11, verified live):** the
   stock alerts template is **legacy** (`_template/wazuh`, order 0); ours installs as a second
   legacy template at order 1 (merge verified). Never use a composable `_index_template` — it
   would silently disable the stock legacy template. Full mechanics in §4.3.
10. **IPv4/IPv6/domain `threat_feed` parity.** Issue #1 put `flags[]` under domain and `tags[]`
    under IP; this spec harmonises both types to the same `threat_feed.*` + `tags[]` shape for
    consistency and idempotency. Confirm the harmonisation is acceptable.

---

## 12. Opt-in Tier-2 enrichments (Milestone 2 / #32)

Lookups that cost extra queries, send more, or cover few indicators. They are **OFF by default** and
enabled one by one via `<options>.extra_enrichments` (a JSON list) or `WHISPER_EXTRA_ENRICHMENTS`
(comma-separated). An unknown name is silently ignored (a typo disables, never errors). Enable
example:

```xml
<integration>
  <name>custom-whisper</name>
  <group>sshd</group>
  <alert_format>json</alert_format>
  <options>{"extra_enrichments":["tls_fingerprint","links"]}</options>
</integration>
```

| key | adds | extra queries | notes |
|---|---|---|---|
| `tls_fingerprint` | `tls.{fingerprint,kind,family,category,cluster_size,count}` (IPv4) | 1 per IP | `(ip)-[:EMITS_TLS_FINGERPRINT]->(:TLS_FINGERPRINT)`. JA3S and JA4S values. A named family raises rule 100506 (level 7) |
| `links` | `links.{inbound,outbound,…}` (domain) | 5 per domain | On by default before v1.3.0 |
| `variants` | `variants[]` (domain) | 1 per domain | On by default before v1.3.0. Sends the generated look-alike names |
| `url_lookup` | a `url` enrichment for alerts with an absolute `data.url` | 1 per URL | Sends the URL path to Whisper (§9.1) |

### 12.1 Query budget

What one indicator costs with the defaults. Every query is accepted without a key.

| Type | Queries | |
|---|---|---|
| `domain` | at most 6 | verdict, node flags, WHOIS history, outgoing records, incoming records, and threat context only for `suspicious` or `known_bad` |
| `ipv4`, `ipv6` | at most 4 | verdict, node flags and location, network, and threat context only for `suspicious` or `known_bad` |
| `hash`, `cve`, `ja3`, `url` | 1 | |

Without a key the graph allows **100 queries an hour, 500 a day, one at a time**. That is about 20
clean or 16 malicious domains an hour, or 33 clean or 25 malicious IPs. A free key allows 2,000 an
hour and 20,000 a day. When the limit is reached the graph answers 429. The connector writes one line
to `integrations.log`, even with debug off, and stops that run. Without a key the line also names the
limits and where to get a free key:

```text
whisper: error class=rate-limit detail=HTTP 429 from the Whisper API: …; without an API key the limit is 100 queries an hour and 500 a day; a free key raises it: https://console.whisper.security/api-keys
```

If the limit runs out after the verdict query, the alert is still sent with the verdict, and
`unmapped_summary` names the part that is missing.

### 12.2 The TLS fingerprint catalogue

On 2026-12-22 the graph held 2,846 `EMITS_TLS_FINGERPRINT` edges, all JA3S and JA4S. By family:
`unknown` 1,234 addresses, `win.formbook` 696, `win.remcos` 23, `Gomorrah` 23, and smaller ones such
as `win.pure_rat` and `win.bianlian`. It held no JARM fingerprints. A JA3S or JA4S value describes
how a server answers a TLS handshake. Unrelated servers with the same software and settings share it,
so a match is a lead to follow and not proof.

### 12.3 Evaluated and dropped

Grounded live 2026-07-12. This data would mislead, not help:

- **CNAME chain depth** — the graph *flattens* chains (apex → all members), so `ALIAS_OF*1..5` reports depth 1 for a true depth-3 chain; the existing 1-hop `dns.cname` already has the member set; depth *anti-correlates* with threat (deepest chains are major-CDN banks).
- **CT observations** — `CT_OBSERVATION` is a stale ~21 h snapshot (8 k nodes); **0 hits** on every established domain; 0/500 sampled were threats; absence maximally ambiguous.
- **Origin de-cloaking** (`whisper.origins`) — does not de-cloak; returns a heuristic union of links/mx/spf (the real A-record is absent); 1.3–8.2 s, non-deterministic; **severe false-attribution risk**.
- **Cohost count** — bounded query works but the signal doesn't separate threat (Tor exit = 1) from benign (Microsoft = 34 933); absence ambiguous (8.8.8.8 = 0 false-zero); redundant with `explain().coverage.sharedHost`.

The strategic finding: **per-alert deep-infra is largely exhausted** — the graph's remaining
investigative value lives in the heavy on-demand *workflows* (Milestone 2 / #33), not more
per-alert fields.

---

## 13. On-demand investigations — `whisper-investigate` (Milestone 2 / #33)

The per-alert connector answers "is this IOC bad, briefly?" A Whisper **investigation** answers "tell
me everything and why". It is too expensive to run per alert, so it is an **analyst-triggered CLI**,
`whisper-investigate`, installed alongside the connector in `/var/ossec/integrations/`. It needs an
API key.

```sh
whisper-investigate evil.example                                       # default: indicator, Markdown
whisper-investigate 185.220.101.1                                      # an IP works too
whisper-investigate evil.example --workflow attack-surface             # a different investigation
whisper-investigate AS60729 --workflow bgp-hijack-exposure             # one that takes an ASN
whisper-investigate evil.example --format json --out r.json            # machine-readable
```

**Transport.** Investigations are not on the REST `/api/query` surface. They are **named tools** on
the MCP server (`mcp.whisper.security`), called over MCP Streamable HTTP. The CLI is a minimal stdlib
MCP client: `initialize`, then `notifications/initialized`, then `tools/call` with the tool's name and
one argument. It sends the key in the same `X-API-Key` header as the connector, echoes the
`Mcp-Session-Id`, and reads a response that is **either** `application/json` **or**
`text/event-stream`. The call is synchronous: it returns the whole report. The shared HTTP, TLS and
auth code lives in `whisper_client.py`, which the connector and the CLI both import.

> Up to v1.2.2 the CLI called one tool named `run_workflow`. The server no longer has it, so every
> investigation failed with `Unknown tool`. From v1.3.0 each slug calls its own tool.

**Slugs.** The `--workflow` names are unchanged:

| `--workflow` | MCP tool | Argument | Takes |
|---|---|---|---|
| `indicator` (default) | `investigate_indicator` | `indicator` | domain, IP, ASN, prefix |
| `indicator-enrichment` | `get_threat_context` | `indicator` | domain, IP |
| `attack-surface` | `map_attack_surface` | `domain` | domain |
| `typosquat` | `find_typosquats` | `domain` | domain |
| `subdomain-takeover` | `find_subdomain_takeovers` | `domain` | domain |
| `bgp-hijack-exposure` | `check_bgp_hijack_exposure` | `asn` | ASN |
| `build-takedown-evidence-package` | `build_takedown_package` | `domain` | domain |
| `infrastructure-mapping` | `map_infrastructure` | `target` | domain, IP, ASN, prefix |
| `supply-chain` | `map_supply_chain` | `domain` | domain |
| `nameserver-hijack-dns-consistency` | `audit_dns_delegation` | `domain` | domain |
| `route-health` | `check_route_health` | `target` | ASN, prefix |

An ASN can be written `AS60729` or `60729`. The CLI refuses an unknown slug, or an indicator the tool
does not take, before it calls the server, and says what is valid.

**Internal names.** The CLI looks up what the analyst typed, private addresses and internal names
included. The skip list in §9 and `exclude_domains` apply to the automatic connector only.

**Report.** The Markdown report is the server's own, followed by two sections from the CLI:

- **Coverage** says how many steps returned data and how many were empty, truncated, failed or
  skipped, and whether the investigation is incomplete. **Absence is a gap, not a verdict:** no data is
  never shown as "clean".
- **Truncations** lists what the server left out of the report.

`indicator-enrichment` has no server-side report. The CLI prints the feeds, actors, techniques, tags
and signals it returns. The note on actors in §5.4 applies there too.

`--format json` prints the server's result object, plus `ioc`, `workflow` and `tool`. For the
investigations it holds `markdown`, `coverage`, `complete` and `steps`, plus `truncations` when something
was left out and `summary` where the server writes one (today only for `indicator`). The `derived` block of earlier versions is gone, so scripts that read it need a change.

Reports quote text that others wrote, such as WHOIS records. From v1.4.0 the CLI replaces terminal control
characters in everything it prints or writes to `--out`.

**Config / auth.** `--api-key` (flag-first for a CLI) → `$WHISPER_API_KEY` → the key file;
`--mcp-url` / `$WHISPER_MCP_URL` overrides the server and must be HTTPS (or loopback); `--timeout` (default 90 s).
Exit codes: 0 ok · 1 other failure · 2 bad arguments or unknown slug · 3 unrecognizable indicator, or
one the tool does not take · 8 no key, the key was refused, or the server address must not get the key
(v1.4.0; exit code 1 before). IOC detection reuses the connector's
`parse_ip`/`classify_domain` but **not** the `is_global` guard: an analyst may investigate a private
address on purpose.

## 14. Log source — agent activity → Wazuh (keyed tier, #35)

§1–§11 above describe the **graph-enrichment** connector (`custom-whisper`) — intel pulled
INTO Wazuh, keyless/graph tier. This section describes the second, independent surface: the
**agent-activity log source** (`whisper-logs`), the **keyed tier** of the RULE-14 two-tier
design. It reads the caller's OWN tenant activity logs OUT of the Whisper control plane and
feeds them to the manager as decoded `data.whisper_agent.*` alerts. It requires the tenant API
key (the same key + endpoint enrichment already uses) and **leaves enrichment untouched** —
`whisper-logs.py` reuses the enrichment module's Whisper client, auth, config, dedup DB, and
socket helpers via `importlib` (one client, one dedup DB), adding no second copy.

### 14.1 The `op:logs` contract (live-verified 2026-07-14)

Source: `POST https://graph.whisper.online/api/query`, body
`{"query":"CALL whisper.agents({op:'logs', args:{from:<epoch-ms>, limit:<n>}})"}`, tenant key
in `X-API-Key`. The task's original assumed record shape was idealized and wrong in three ways;
the live contract is:

- **Outer proxy envelope** — `columns=[op,ok,status,result,error,retry_after]`,
  `rows=[{op,ok,status,result,error,retry_after}]`. `execute_query()` is transport-compatible
  (no top-level `success`; it returns the OUTER `rows`). The log source unwraps `rows[0]`,
  mapping the inner `status` onto the enrichment error taxonomy (401/403 → auth-terminal,
  429/5xx → transport, other ≥400/`ok:false` → query).
- **Inner `result` is COLUMNAR** — `result.columns` + `result.rows` (array-of-arrays). A record
  is `dict(zip(columns, row))`; unused columns are `null` per kind. Columns:
  `ts, kind, qname, qtype, rcode, decision, source, answer, latency_ms, agent, peer, bytes_up,
  bytes_down, duration_ms, reason, client_src, packets_up, packets_down`.
- **`ts` is epoch-MILLISECONDS** (int, e.g. `1784002495932`), not ISO.
- **Rows carry only a bare `agent` id** (e.g. `a0123456789abcdef`) — **no `/128`, no fqdn**.
  Address/fqdn resolve separately via `op:identity` (also columnar: `address,fqdn,ptr,state`),
  cached per poll; identity failures degrade to an id-only alert, never abort the poll.

Per-kind populated columns (verified against real rows):

| kind  | populated columns |
|-------|-------------------|
| dns   | `qname, qtype, rcode, decision(allow\|refused), source, answer, latency_ms, agent` |
| conn  | `peer(host:port), reason(open\|closed), bytes_up/down, packets_up/down, duration_ms, client_src(reduced subnet), agent` |
| alloc | `ts, kind, agent` only (address/fqdn via `op:identity`) |

### 14.2 The `from` watermark & incremental cursor

`from` is the **only** working filter (inclusive lower bound) — the task-assumed `since` arg is
**silently ignored** and `to` did **not** filter (both verified live). Results are returned
**newest-first (descending)**, so classic forward multi-page draining is impossible with a
lower-bound-only API; the poller therefore does **one request per poll** (`from:<cursor>,
limit:N`), emits every returned row, and advances the cursor to `max(ts)+1`. If a poll returns at
least `limit` rows the window was truncated — with a lower-bound-only, newest-first API the older
rows below the oldest returned `ts` cannot be paged back, so rather than drop them silently the
poller **emits a telemetry-gap alert** (`kind=gap` → rule 100515, §14.5) recommending a larger
`WHISPER_LOGS_LIMIT` (cap 10000) or a shorter interval. The gap is thus visible in the SIEM, not
just in `whisper-logs.log`.
The cursor is persisted at `/var/ossec/var/whisper/logs-cursor` (`{"from":<epoch-ms>}`,
written atomically) — the native-equivalent checkpoint, like the azure/aws wodles' state files.

Because `from` is inclusive and several events share a millisecond, rows on the boundary are
re-fetched next poll; a composite-key dedup (`agent|ts|kind|(qname\|peer)|(decision\|reason)`)
in a **new `logs_seen` table inside the existing `dedup.db`** (reusing `_dedup_connect()`,
busy-timeout, fail-open) suppresses the re-emit across the boundary and across poller restarts.
`logs_seen` rows are pruned once they fall a retention window below the cursor.

### 14.3 Ingest path & the two sinks

- **PRIMARY (`WHISPER_LOGS_SINK=logcollector`, default):** the poller appends one JSON object
  per line — `{"integration":"whisper-logs","whisper_agent":{…}}` — to the NDJSON spool
  `/var/ossec/logs/whisper-agent-activity.json`; a `<localfile><log_format>json</log_format>`
  stanza tails it and analysisd's JSON decoder flattens it to `data.whisper_agent.*` (exactly
  how enrichment lands `data.whisper.*`). No location-framing/escaping.
- **ALTERNATIVE (`WHISPER_LOGS_SINK=socket`):** reuses the enrichment `send_event()` machinery
  to inject each event on the analysisd queue socket (the JSON `integration` field, not the
  cosmetic location prefix, is what the rules match).
- **Scheduler:** a self-contained `<wodle name="command">` runs the poller every 60s with
  `ignore_output` (the poller writes only to the spool + its own log, never stdout, so the
  scheduler ingests no event of its own). A systemd timer is an equivalent alternative.
- **User:** the wodle starts the poller as root. From v1.4.0 it continues as the owner of
  `/var/ossec/var/whisper` (the `wazuh` user) before it opens any file, and stops when it cannot.
- **Size:** from v1.4.0 the poller moves the spool to `<spool>.1` at 100 MiB and `whisper-logs.log` to
  `whisper-logs.log.1` at 10 MiB, and keeps one old copy of each.

### 14.4 Field mapping (columnar record → `data.whisper_agent.*`)

Common: `ts→ts_ms` (long epoch-ms) **and** `ts` (ISO-8601 UTC, derived); `kind→kind` (drives
the rule); `agent→agent_id`, plus `address`(/128) + `fqdn` from cached `op:identity`. dns:
`decision→decision` (dns-only), `qname/qtype/rcode/source/answer/latency_ms→dns.*`. conn:
`peer→conn.dst` (+ split `conn.dst_host`/`conn.dst_port`), `reason→conn.state`,
`bytes_up/bytes_down/packets_up/packets_down/duration_ms→conn.*`, `client_src→conn.client_src`.
alloc: `address/fqdn` from `op:identity`. Nulls are stripped before send (same reason as §2.4 —
analysisd would index a JSON `null` as the literal string `"null"`).

### 14.5 Rules & the loop guard

`whisper_agent_rules.xml`, ids **100510–100549**, group `whisper,whisper_agent_activity,`
(disjoint from the enrichment `whisper_enrichment` group and its 100500–100509 and 100550–100559
bands). Base
**100510** (level 0): `decoded_as json` + `integration ^whisper-logs$` + (from v1.4.0) a `<location>`
that is the default spool path or `custom-whisper`, which the socket sink uses. **With another
`WHISPER_LOGS_SPOOL`, change that `<location>` too**, or no alert is raised. To test these rules, pass
the spool path to `wazuh-logtest -l`. Children key on
`whisper_agent.kind`/`decision` (no `data.` prefix, pcre2-anchored): **100511** dns
`decision=refused` → level 6 (policy block); **100512** dns `decision=allow` → level 3 (info;
set level 0 to suppress the noise); **100513** conn → level 3; **100514** alloc → level 4;
**100515** `kind=gap` → level 8 (a poll hit the row limit and truncated its window — see §14.2).
The `whisper_agent_activity` token is in **no** `<integration>` trigger filter, and the poller
writes to its own spool/socket (not via integratord), so these alerts can never form a
feedback loop.

### 14.6 Config keys (key via env/keyfile only, REDACTED)

Reuses `WHISPER_API_KEY` (env → `/var/ossec/etc/whisper.key` → argv) and `WHISPER_API_URL`.
New: `WHISPER_LOGS_SINK` (`logcollector`|`socket`, default `logcollector`), `WHISPER_LOGS_SPOOL`
(default `/var/ossec/logs/whisper-agent-activity.json`), `WHISPER_LOGS_CURSOR` (default
`/var/ossec/var/whisper/logs-cursor`), `WHISPER_LOGS_LIMIT` (default 1000, cap 10000),
`WHISPER_LOGS_AGENT` (optional filter, validated `^(agent-)?a?[0-9a-f]+$` before it is inlined),
`WHISPER_LOGS_KINDS` (default all). `from`/`limit` are ints → injection-safe by construction;
the agent filter is regex-validated before it is bound. **The API key is never written to any
committed file, sample, or ossec.conf** (it would leak into the wodle child's `/proc` cmdline);
it resolves at runtime only.

---

## Change log / provenance

- **v1.12 (2026-12-23):** security hardening, shipped in v1.4.0. No field of the envelope changes. Rules
  100500 and 100510 check the location of the event (§6, §14.5). Internal names, multicast and site-local
  addresses are skipped, and `exclude_domains` is new (§2.3, §9). A key needs an `https://` URL (§2.3).
  The poller runs as the `wazuh` user and limits the size of its files (§14.3).
- **v1.11 (2026-12-23):** #73, #79 to #85, shipped in v1.3.0. `schema_version` is `1.1` (changed fields
  in §4.5). Verdict gates read the graph's coverage and per-listing categories (§6); the static feed
  table is gone. New `hash`, `cve`, `ja3` and `url` types (§5.5), `threat_context` (§5.4) and domain
  age (§5.2). Network data comes from the announced prefix, within the keyless query depth (§5.1).
  Links and variants are opt-in and the query budget is stated (§12). Rules 100507 to 100509, 100550
  and 100551 are new and 100506 is rewritten (§6). §13 describes the named MCP tools.
- **v1.10 (2026-11-12):** #64 — `explain()` now YIELDs `coverage`; the connector carries it in
  `data.whisper.coverage.data_coverage` (§4.2). `level` gains `UNKNOWN`. The §6 `known_good`
  gate excludes `level == UNKNOWN` and coverage `no-data`; the limitation note narrows to
  `shared_host` only.
- **v1.9 (2026-09-09):** upstream review of the `wazuh/integrations` submission. Rule IDs moved
  `100200`–`100249` → `100500`–`100549` (a `+300` shift; the old band collided with three merged
  integrations and with Wazuh's own custom-rules default), and a per-invocation wall-clock
  `deadline` plus `max_iocs` (§2.3) now bound the synchronous integratord callout. Provenance
  entries below cite rule IDs as they were at the time.
- **v1.8 (2026-07-28):** #35 — added §14 (agent-activity **log source**, keyed tier). Documents
  the live-verified columnar `op:logs` contract (epoch-ms `ts`, bare `agent` id, no `/128`/fqdn),
  the `from`-only watermark (the assumed `since`/`to` do not filter), the single-shot descending
  poll + `logs_seen` dedup, the two sinks (json localfile default / analysisd socket), the
  `data.whisper_agent.*` mapping, and rules 100210–100215 (incl. the gap alert). §1–§11
  (enrichment) unchanged.
- **v1.7 (2026-07-16):** #33 — on-demand `whisper-investigate` CLI (new §13). Shared
  `whisper_client.py` extracted from the connector (no behavior change). Transport finding:
  Whisper workflows run only via the MCP server (Streamable-HTTP JSON-RPC), not REST — validated
  live with a stdlib client.
- **v1.6 (2026-07-12):** #29/#30/#32 — Tier-1 + Tier-2 enrichment expansion (all grounded live).
  Added `prefix_threat.*` (§5.1); confirmed-malicious node flags → `known_bad` (§6 gate table);
  `links.suspicious_count` (§5.2); opt-in `tls_fingerprint` + rule 100206 + the new §12 (with the
  four dropped Tier-2 candidates). Dropped on ground truth: `asn.threat`, WHOIS dates, DMARC/DKIM,
  CNAME-chain depth, CT, origins, cohost.
- **v1.5 (2026-07-11):** #17 — indexer template + stringification findings (verified live).
  §2.4 rewritten: analysisd stringifies every value (incl. `null` → the literal string
  `"null"`), superseding the first-write-wins analysis; the connector now **strips nulls**
  before sending (nullable fields omitted when unknown; §4.1/§4.4 examples updated); §4.3
  replaced with the real shipped template (`whisper-template.json`, legacy order-1, coercion +
  `ignore_malformed`, daily-roll caveat); §11 Q9 resolved.
- **v1.4 (2026-07-06):** #15 — persistent dedup cache implemented (§7.5). Backend decided:
  **SQLite** (resolves #12 Q2), default rollback journal (single-file flush), fail-open,
  TTL-pruned, check-before-lookup / record-after-emit, sliding window. §11 Q2 marked resolved.
- **v1.3 (2026-07-06):** #14 implementation + review. Cypher uses **bound parameters** (§8, verified
  live — supersedes the inline-escaping guidance); `known`/`graph_node_id` derive from real node
  existence, **not** `explain().found` (which is `true` for any well-formed domain); §6 verdict
  gates hardened so a trust signal never overrides confirmed-bad/threat evidence, with the
  coverage/shared-host gate documented as a REST-surface limitation (residual case → §11); `level`
  enum includes `INFO`; feed-polarity map resolved (§11 Q5). No mapping-table field renames.
- **v1.2 (2026-07-06):** field-path validation resolved (#12 Q1): §9 rewritten with the
  live-stack + ruleset-verified table (wrong spellings dropped — `dns.question.name`,
  `audit.remote_ip`, `remote_ip`; Suricata `dest_ip`, Cloudflare, GuardDuty, Security Lake,
  Macie snake_case added); `agent.ip` demoted to context; `data.url` clarified as an active
  url-host trigger (absolute URLs only); `dedup_scope` knob added to §2.3/§7.2; §11 Q1 marked
  resolved; §11 Q3 resolved — **Form B** agent attribution confirmed.
- **v1.1 (2026-07-03):** acceptance-plan alignment (from the #5 verification pass): dedup check
  now explicitly runs **before** the Whisper lookup (§0 diagram + §7.3 agreed); §2.3 script
  contract extended with the empirically-verified `argv[5..7]` (options file / timeout / retries)
  and the `<options>`-driven `api_url`/`dedup_ttl` knobs; §7.5 cache path made normative
  (`/var/ossec/var/whisper/dedup.db`, flushable, TTL configurable); §4.1 example updated with the
  real AS60729 values (and `asn.name` noted as nullable — no `HAS_NAME` edge, verified live).
- **v1.0 (2026-07-02):** initial mapping spec. Derived from the locked decisions in
  [#1](https://github.com/whisper-sec/whisper-wazuh/issues/1) (scope, `data.whisper.*` schema),
  [#2](https://github.com/whisper-sec/whisper-wazuh/issues/2) (Pattern A) and
  [#4](https://github.com/whisper-sec/whisper-wazuh/issues/4) (target 4.14.5); the sister connector
  [`whisper-opencti`](https://github.com/whisper-sec/whisper-opencti) (idempotency/determinism
  model); the live Whisper graph (node/edge schema + `explain()` output, verified 2026-07-02); and
  Wazuh 4.14.5 source (`integrations/virustotal.py`, `integrations/maltiverse.py`,
  `ruleset/rules/0490-virustotal_rules.xml`, `0997-maltiverse_rules.xml`,
  `extensions/elasticsearch/7.x/wazuh-template.json`).