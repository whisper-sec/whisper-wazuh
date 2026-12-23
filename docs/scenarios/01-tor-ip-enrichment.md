# Scenario 01 — Tor exit IP enrichment

A captured, reproducible walk-through of the connector's end-to-end path: a benign-looking SSH
alert carries a public IP; the connector recognises it, asks the Whisper graph about it, and
writes back a **new** alert enriched with `data.whisper.*`.

> **Values drift, the shape must not.** The pipeline (trigger, log lines, indexing) was captured on a
> 4.14.5 dev stack in **2026-07**. The graph values were read again on **2026-12-23** and are shown in
> the envelope of v1.3.0. They will change as the graph updates. What this scenario pins is the *shape*
> of each stage — an implementation that reproduces the shape is correct.

Reproduce it (connector installed; a key in `/var/ossec/etc/whisper.key` is optional for this):

```sh
make dev-demo-enrich                 # default IOC = 185.220.101.1
make dev-demo-enrich IOC=8.8.8.8     # try another
```

---

## 1. Seed — the indicator

`185.220.101.1` — a **Tor exit node**. It is listed in several threat feeds, and its announced
prefix `185.220.101.0/24` is itself flagged (LOW, with 182 threat-listed neighbours in the same /24).
It is deliberately *not* a confirmed-bad C2/malware host — which is exactly why it exercises the
evidence-derived verdict (below).

Why this seed and not `203.0.113.45`? The latter is TEST-NET-3 (non-global); the connector's
public-IP guard skips it by design, so it would produce no enrichment.

## 2. Trigger event — the alert that fires the integration

A stock SSH failed-password line, decoded by Wazuh as `sshd` rule **5710**, carrying the IP in
`data.srcip`. `make dev-demo-enrich` injects this onto the manager's analysisd queue:

```
1:whisper-demo:Jul  7 22:35:44 host sshd[9]: Failed password for invalid user demo from 185.220.101.1 port 4444 ssh2
```

integratord runs `custom-whisper` on the alert; the connector extracts the global IP from
`data.srcip` and enriches it. Log evidence (`/var/ossec/logs/integrations.log`, `debug` on):

```
whisper: invoke ioc=185.220.101.1 type=ipv4 dedup_key=ipv4|185.220.101.1|000
whisper: api url=https://graph.whisper.online ms=137
…
whisper: emit dedup_key=ipv4|185.220.101.1|000 payload_bytes=1385
```

There is one `api` line per query, four for this IP: the verdict, the node's flags and location, its
network, and the threat context, which is only asked for `suspicious` and `known_bad`.

## 3. Whisper response — the injected envelope

The connector builds one `data.whisper.*` envelope and writes it back onto the queue as a new
event (`integration = custom-whisper`). With the values the graph returned on 2026-12-23 (nulls are
stripped before send):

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
    "source_ref": { "rule_id": "5710", "field_path": "data.srcip" },
    "coverage": { "granularity": "ipv4", "data_coverage": "ambiguous" },
    "dedup_key": "ipv4|185.220.101.1|000",
    "truncated": false,
    "threat_feed": {
      "feeds": [
        "duggytuxy-datashield-critical", "firehol-abusers-1d", "firehol-level2", "stamparm-ipsum",
        "greensnow", "stopforumspam-listed-ip-7d", "tor-exit-nodes", "firehol-anonymous"
      ],
      "categories": ["blacklists", "proxies", "spam", "tor"],
      "flags": ["isThreat", "isSpam", "isBlacklist", "isTor", "isAnonymizer"],
      "sources_count": 8,
      "first_seen": "2026-08-26T14:45:23.568618858Z",
      "last_seen": "2026-12-23T00:01:55.250052168Z"
    },
    "tags": ["anonymizer", "blacklist", "spam", "threat", "tor"],
    "asn": {
      "number": 60729, "name": "TORSERVERS-NET", "org": "Stiftung Erneuerbare Freiheit",
      "country": "DE", "reputation": { "score": 50.0, "category": "SUSPICIOUS" }
    },
    "prefix": "185.220.101.0/24",
    "prefix_threat": { "level": "LOW", "score": 2.4, "is_threat": true, "threat_neighbor_count": 182 },
    "geo": { "country": "DE", "city": "Berlin (Charlottenburg-Wilmersdorf), DE" }
  }
}
```

There is no `threat_context` object: the graph names no actor for this address. That does **not** mean
there is none, because attribution data is sparse.

> **Why `suspicious` and not `known_bad`?** The verdict is derived from *evidence*, not the raw score
> (mapping §6). The graph's coverage answer is `ambiguous`, and the listings are blocklist, spam, Tor
> and proxy categories. None of them is a confirmed-bad category (C2, malware, phishing), so the
> verdict is `suspicious`. The `prefix_threat` of the /24 rides along as context.

## 4. Resulting enrichment alert — as indexed

analysisd re-decodes the injected JSON, the whisper rules map the verdict to a severity, and the
alert lands in `wazuh-alerts-*`. **analysisd stringifies every value**; the indexer template
(`whisper-template.json`) coerces the numeric/boolean fields back at index time, so a range query
on `data.whisper.prefix_threat.score` works even though `_source` shows the string. `_source` for
this alert (subset):

```json
{
  "rule": { "id": "100502", "level": 7, "description": "Whisper: 185.220.101.1 is SUSPICIOUS (MEDIUM)" },
  "data": {
    "integration": "custom-whisper",
    "whisper": {
      "verdict": "suspicious",
      "prefix": "185.220.101.0/24",
      "prefix_threat": { "level": "LOW", "score": "2.400000", "is_threat": "true", "threat_neighbor_count": "182" },
      "asn": { "number": "60729" }
    }
  }
}
```

Field mapping: `data.whisper.prefix_threat.score` indexes as `float`, `threat_neighbor_count` as
`long`, `is_threat` as `boolean`, `level` as `keyword`. A range query such as
`score >= 2 AND is_threat: true` matches this alert.

---

**Loop guard.** The enrichment alert carries the `whisper_enrichment` group, which the
`<integration>` trigger filter never watches — so a re-decoded enrichment alert can never
re-invoke the connector (mapping §8).