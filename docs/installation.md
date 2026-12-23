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
| A **Wazuh manager 4.x, 4.14.12 or later recommended** (single-node or cluster). Versions before 4.14.8 let an enrolled agent read any file on the manager, including the Whisper key file (CVE-2026-74034). The installer refuses a 5.x manager, see [wazuh-5.md](wazuh-5.md) | as **root** | it edits `ossec.conf`, drops files into `/var/ossec`, and restarts the manager |
| The manager's **bundled Python** (3.10 on Wazuh 4.14) | already there | the connector is stdlib-only — nothing to `pip install` |
| **TLS egress** to `graph.whisper.online` | from the manager | the enrichment API. For the on-demand CLI, also `mcp.whisper.security` |
| Your **indexer reachable** from the install host | default `https://localhost:9200`, user `admin` | the installer pushes a field-type template there first. On another host, it also checks the [indexer's certificate](#indexer-on-another-host) |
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

`bootstrap.sh` downloads the latest release bundle, compares it with the `SHA256SUMS` of the same
release, and runs its `install.sh` with the args you pass. When the checksum does not match, it stops
and runs nothing. Set these variables for the `sh` that runs it
(`… | sudo WHISPER_WAZUH_VERSION=v1.4.0 sh -s -- …`):

| variable | what it does |
|---|---|
| `WHISPER_WAZUH_VERSION=v1.4.0` | installs that release instead of the latest. **Do not pin a version older than v1.3.0**: earlier versions can write the API key to `ossec.log` |
| `WHISPER_WAZUH_URL=…` | takes the bundle from a mirror (`https://` only) or a local file (`file://` or a path). No checksum is known for it, so the bootstrap says that nothing was verified |
| `WHISPER_WAZUH_SHA256=…` | the SHA-256 the bundle must have. Set it together with `WHISPER_WAZUH_URL`. The bootstrap stops when it does not match |

Piping to `sudo sh` runs remote code as root — if that makes you uneasy, use method B and read
`install.sh` first. The bootstrap does nothing more than download, check, unpack, and run it.

### B — download the tarball (inspect first)

```bash
curl -sSL https://github.com/whisper-sec/whisper-wazuh/releases/latest/download/whisper-wazuh.tar.gz | tar xz --no-same-owner
cd whisper-wazuh-*
# read install.sh if you like, then:
sudo sh install.sh --group sshd --api-key-file /path/to/your-whisper-key.txt
```

`--no-same-owner` matters when you unpack as root: the files then belong to root. The archives of
v1.3.0 and earlier name another owner. To check the archive before you unpack it, see
[Check what you downloaded](#check-what-you-downloaded).

### C — OS package (`.deb` / `.rpm`)

For teams that manage software with `apt`/`yum` or config management. Grab the package for your
distro from the [Releases page](https://github.com/whisper-sec/whisper-wazuh/releases), then:

```bash
sudo dpkg -i whisper-wazuh_<ver>_all.deb        # Debian/Ubuntu
sudo rpm  -U whisper-wazuh-<ver>-1.noarch.rpm   # RHEL/Alma/Rocky

# the package only STAGES the files — activate it explicitly:
sudo whisper-wazuh-install --group sshd --api-key-file /path/to/your-whisper-key.txt
```

The package installs everything to `/usr/share/whisper-wazuh` and adds `whisper-wazuh-install` /
`whisper-wazuh-uninstall` commands. It does **not** auto-activate — activation patches
`ossec.conf` and restarts the manager, which is an explicit admin step, not something a package
should do behind your back. The same goes for an upgrade: run `whisper-wazuh-install` again after it.

### Check what you downloaded

For methods B and C. Download the file you want from the
[Releases page](https://github.com/whisper-sec/whisper-wazuh/releases), here the tarball of v1.4.0:

```bash
v=1.4.0
base=https://github.com/whisper-sec/whisper-wazuh/releases/download/v$v
curl -fsSLO "$base/whisper-wazuh-$v.tar.gz"
curl -fsSLO "$base/SHA256SUMS"
```

**Is it complete?** Compare it with the checksum. This finds a damaged download, but `SHA256SUMS` comes
from the same place as the file, so it does not prove who made it:

```bash
grep " whisper-wazuh-$v.tar.gz$" SHA256SUMS | sha256sum -c -
```

**Was it built by this repository?** From v1.4.0 every release file has a signed build attestation.
Check it with the [GitHub CLI](https://cli.github.com/) (signed in), on any machine:

```bash
gh attestation verify "whisper-wazuh-$v.tar.gz" \
  --repo whisper-sec/whisper-wazuh \
  --signer-workflow whisper-sec/whisper-wazuh/.github/workflows/release.yml \
  --source-ref "refs/tags/v$v"
```

It works the same for the `.deb` and the `.rpm`. Keep the last two options: without them, the command
also accepts a file from another workflow or branch of the repository. The `.deb` and `.rpm` carry no
package signature of their own, so a host that requires one (`localpkg_gpgcheck=1`) refuses the `.rpm`.
Use the tarball there. Releases before v1.4.0 have no attestation.

### What the installer does (in order)

```
  1. PUT the field-type template to the indexer   (FIRST — if the indexer is unreachable or its
                                                    certificate cannot be verified, it aborts
                                                    here, before touching the manager)
  2. copy the files to /var/ossec/integrations/   (executables 750, modules 640, root:wazuh)
  3. install the rules to /var/ossec/etc/rules/
  4. create the dedup cache dir /var/ossec/var/whisper (0770)
  5. patch ossec.conf with the <integration> block (with a rollback trap — any failure
                                                     restores your original ossec.conf)
  6. restart the manager and verify integratord enabled the integration
```

It's idempotent — run it again with different flags and it re-renders the block in place. Each run
that changes `ossec.conf` first saves a copy in `/var/ossec/var/whisper-backup/`, which only root can
read. On a manager older than 4.14.12 it prints a note and continues.

### Indexer on another host

The installer sends the indexer password together with the template. So when the indexer is on another
host (`--indexer-url`, or `$INDEXER_URL` in the official manager container), it verifies the indexer's
certificate, with the first of these that exists:

1. the file you name with `--indexer-ca`
2. `$SSL_CERTIFICATE_AUTHORITIES`
3. `ssl.certificate_authorities` in `/etc/filebeat/filebeat.yml`
4. the CA in the `<indexer>` block of `ossec.conf`
5. the system's trust store

```bash
sudo sh install.sh --group sshd --api-key-file /path/to/your-whisper-key.txt \
  --indexer-url https://indexer.example.com:9200 \
  --indexer-user admin --indexer-pass-file /root/indexer-pass.txt \
  --indexer-ca /etc/filebeat/certs/root-ca.pem
```

If the certificate cannot be verified, the installer stops and nothing has changed. You then have three
ways out: name the right CA with `--indexer-ca`, install the template yourself and use
`--skip-template`, or use `--indexer-insecure`. The last one sends the password to whoever answers at
that address, so keep it for a test setup. A password is never sent to another host over plain
`http://`. An indexer on `localhost` is not verified unless you name a CA, because its certificate often
does not list `localhost`.

**Put the password in a file** (first line, readable by root only) and name it with
`--indexer-pass-file`. `--indexer-pass` still works, but prints a warning: the password is then visible in
the process list, in the shell history and in the log of `sudo`. A manager that monitors its own
authentication log also stores that line in an alert. If you used the flag before, change the password.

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

**Without a key, others decide how fast your limit goes.** Every new address or name in a watched alert
costs queries, and outsiders write those log lines. A scan from many new addresses can use up the hour,
and until the reset no alert is enriched. A key raises the limit 20 times and is the recommended setup
for any manager that watches a service open to the internet.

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

**The key only travels over HTTPS.** If `api_url` or `WHISPER_API_URL` is a plain `http://` address, the
connector and the log source refuse to send the key and stop. The connector writes `error class=auth` to
`integrations.log`, the log source writes `auth error (terminal)` to `whisper-logs.log`. The only
exception is an address on the manager itself (`localhost`, `127.0.0.0/8`, `::1`). There is no option to
switch this off. Without a key, `http://` works.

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
| IP | the public IP address | private, link-local, multicast, reserved and test addresses |
| Domain | the domain name. With the `variants` option, also look-alike names generated from it | [internal names](#internal-domain-names), and the domains you list in `exclude_domains` |
| File hash | the SHA-256 | the file, its name and its path |
| CVE | the CVE id | the package, its version and the affected host |
| JA3 | the JA3 hash | the addresses and server name of the connection |
| URL (only with the `url_lookup` option) | scheme, host, port and path | user name, password, path parameters such as `;jsessionid=`, query string and fragment. Nothing at all when the host is an internal name or in `exclude_domains` |

The alert itself, its log line, and the agent's name and id are never sent. Each request also carries
the connector's version in the `User-Agent` header, and your API key if one is set.

#### Internal domain names

Names that can only be internal are never sent. These are the names under `.local`, `.localhost`,
`.localdomain`, `.internal`, `.intranet`, `.private`, `.lan`, `.home`, `.corp`, `.arpa` (which includes
reverse lookups of private addresses), `.test`, `.example`, `.invalid` and `.onion`.

**An internal name under a public domain is sent, unless you exclude it.** To the connector,
`fileserver.corp.example.com` looks like any other domain. Before you add a group whose alerts carry
your own names, such as Sysmon DNS queries, list your domains in the
[`exclude_domains` option](#optional-tuning-options). Each one also covers its subdomains:

```xml
<options>{"exclude_domains": ["example.com", "example.net"]}</options>
```

This is about the automatic connector. `whisper-investigate` looks up what the analyst types, internal
names included.

---

## Option reference

### `install.sh`

| flag | what it does |
|---|---|
| `--group <csv>` | rule groups that trigger enrichment (default `sshd`) |
| `--api-key-file <path>` | install the key from a file into `/var/ossec/etc/whisper.key` (640 root:wazuh); the key never touches a command line |
| `--logs` | also install the **agent-activity log source** (the keyed tier — see [below](#the-agent-activity-log-source---logs)) |
| `--skip-template` | don't push the indexer template (you manage it yourself) |
| `--indexer-url <url>`, `--indexer-user <name>` | the indexer that gets the template (default `https://localhost:9200`, `admin`). See [Indexer on another host](#indexer-on-another-host) |
| `--indexer-pass-file <path>` | read the indexer password from the first line of a file |
| `--indexer-pass <password>` | works, but prints a warning: other users and logs can see it. Use the file |
| `--indexer-ca <path>` | the CA file to verify the indexer's certificate with |
| `--indexer-insecure` | do not verify the certificate of an indexer on another host. For test setups only |
| `--dev` | dev only — also install a test rule for exercising *domain* enrichment without a real DNS log |
| `--refresh-index` | dev only — delete today's alerts index so it re-creates with the right field types (destructive to today's alerts) |

### `uninstall.sh`

```bash
sudo sh uninstall.sh            # remove the block, files, rules; restart; leaves the key + dedup cache
sudo sh uninstall.sh --purge    # also remove the key file, the dedup cache and the log source's files
```

It also removes the template from the indexer, so it takes `--skip-template` and the same `--indexer-*`
flags, and checks the certificate of an indexer on another host in the same way.

## Optional tuning (`<options>`)

The `<integration>` block can carry an `<options>` JSON string. All optional — the defaults are
sensible. Changing it needs a `wazuh-control restart`.

```xml
<options>{"dedup_ttl": 3600, "dedup_scope": "endpoint", "deadline": 20, "max_iocs": 5, "extra_enrichments": ["tls_fingerprint", "links"], "exclude_domains": ["example.com"]}</options>
```

| option | default | meaning |
|---|---|---|
| `dedup_ttl` | `3600` (s) | how long a repeat indicator is suppressed before re-enriching |
| `dedup_scope` | `endpoint` | `endpoint` = dedup per agent; `org` = dedup globally |
| `api_url` | `https://graph.whisper.online` | a different API base URL. It must start with `https://`; `http://` works only [without a key](#your-key) or for the manager itself |
| `deadline` | `20` (s) | wall-clock budget for one alert's enrichment. integratord runs integrations one at a time, so this is what keeps a slow or unreachable API costing seconds, not minutes: checked before every IOC, every query's timeout and retry backoff shrink to what's left, and a hard ceiling (an alarm at deadline + 1 s) cuts even a socket operation that stalls mid-response |
| `max_iocs` | `5` | the most indicators actually enriched from a single alert (each is several graph queries). Cache hits don't count against it; the extra candidates are logged as `skip reason=max-iocs` |
| `exclude_domains` | *(none)* | a list of domains that are never sent to Whisper, each with its subdomains: as a domain, as the host of a URL or in a URL lookup. See [internal domain names](#internal-domain-names) |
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
| `skip reason=non-global` | the indicator was a private, multicast or TEST-NET IP | expected — nothing to do |
| `skip reason=internal-domain` | the name can only be internal, such as `printer.local` | expected, nothing to do |
| `skip reason=excluded-domain` | the name is covered by your `exclude_domains` | expected, nothing to do |
| `skip reason=dedup` | same indicator seen within the TTL | expected — reset `dedup.db` to re-test |
| `skip reason=no-ioc` | the alert carried no supported indicator | check it actually has a public IP/domain, or a hash, CVE or JA3 |
| `skip reason=unsupported-type` | the alert carried a file path, which is not looked up | expected — nothing to do |
| `skip reason=cve-solved` | the vulnerability alert says the CVE is fixed | expected — nothing to do |
| `skip reason=max-iocs` / `deadline` | the alert had more indicators than `max_iocs`, or ran out of time | raise the option if you need them all |
| `error class=rate-limit` | the query limit is used up | [add a key](#limits-without-a-key), narrow the trigger groups, or wait for the reset |
| `# Error: Invalid options` | the `<options>` line is not a JSON object, or `exclude_domains` is not a list of domain names (a URL or a port is not part of a name). Nothing is looked up | fix the line in `ossec.conf` and restart the manager |
| `error class=auth` | the API refused the key, or the connector refused to use it: the line then names the reason, such as a plain `http://` URL | fix `/var/ossec/etc/whisper.key`, the env var or `api_url`. A missing key or the placeholder is not an error: enrichment then runs without a key |
| `error class=transport` | can't reach `graph.whisper.online` | check egress / DNS / TLS from the manager |
| `error class=query` | the API refused the query, or its answer could not be used | try again later. If it stays, [open an issue](https://github.com/whisper-sec/whisper-wazuh/issues) with the line |
| **no `invoke` line at all** | the alert never reached the connector | its rule group isn't in your `--group` list, or integratord isn't enabled |

**A failed lookup always leaves an `error` line**, with debug off too. The other lines need debug.

Sanity that integratord even loaded it:
```bash
sudo grep "Enabling integration for: 'custom-whisper'" /var/ossec/logs/ossec.log
```

To test only the rules, give `wazuh-logtest` the connector's location with `-l custom-whisper`. From
v1.4.0 the rules accept a Whisper event from there and from nowhere else, so without `-l` it matches no
Whisper rule:
```bash
printf '%s\n' '{"integration":"custom-whisper","whisper":{"ioc":"185.220.101.1","verdict":"suspicious","level":"MEDIUM"}}' \
  | sudo /var/ossec/bin/wazuh-logtest -l custom-whisper      # rule 100502, level 7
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

The scheduler starts the poller as root, and it continues as the `wazuh` user before it opens any file.
It keeps its files small on its own, so you need no `logrotate` entry: the spool moves to
`whisper-agent-activity.json.1` at 100 MiB and `whisper-logs.log` to `whisper-logs.log.1` at 10 MiB, with
one old copy of each.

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
| `WHISPER_LOGS_SPOOL` | `/var/ossec/logs/whisper-agent-activity.json` | the NDJSON spool path. With another path, no agent-activity alert is raised until you also change the `<location>` of rule 100510 in `/var/ossec/etc/rules/whisper_agent_rules.xml`. `install.sh --logs` replaces that file, so repeat the change after an upgrade |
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
| `auth error (terminal)` | the key is wrong/expired for `op:logs`, or `WHISPER_API_URL` is a plain `http://` address: the line names the reason |
| no new line at all, and `ossec.log` says `Command 'whisper-logs' returned exit code 1` | the log source could not continue as the `wazuh` user. Run `/var/ossec/integrations/whisper-logs` as root by hand: it prints the reason |
| `poll hit the limit of N rows …` | truncated window — a gap alert (100515) was raised; raise `WHISPER_LOGS_LIMIT` |

To exercise it on the dev stack: `make dev-logs-install` then `make dev-logs-smoke`.

---

## Upgrading

Re-run `install.sh` **with the same flags you used the first time**. Two things it does not do
for you:

- It only touches the log-source tier when you pass `--logs`. A re-run *without* it leaves the old
  `whisper_agent_rules.xml` and the old `whisper-logs` block in place, so if you installed the log
  source, upgrade it with `--logs` too.
- It re-renders the managed `<integration>` block. From v1.4.0 it keeps the `<options>` of that block;
  anything else you added inside the block is lost.

When in doubt, `uninstall.sh` then `install.sh` is the clean path. This also removes your `<options>`, so
copy them first.

A new `.deb` or `.rpm` only stages the files. Run `whisper-wazuh-install` after it, or the manager keeps
the old version.

**Coming from v1.3.x or earlier: four kinds of setup need a change for v1.4.0.** If none of them is
yours, there is nothing to prepare.

| Your setup | What happens after the upgrade | What to do first |
|---|---|---|
| `api_url` or `WHISPER_API_URL` is a plain `http://` address on another host, and you use a key | the connector stops with `error class=auth` in `integrations.log`, the log source with `auth error (terminal)` in `whisper-logs.log`. There is no enrichment | use an `https://` address. The old version sent your key unencrypted over that network, so also replace the key |
| your indexer is on another host, and this manager does not know the CA of its certificate, or the URL is plain `http://` and you give a password | `install.sh` stops before it changes anything. The old version stays in place | add `--indexer-ca <path>` and use `https://`, see [Indexer on another host](#indexer-on-another-host) |
| your own script or forwarder sends events in Whisper's format (`"integration":"custom-whisper"` or `"whisper-logs"`), from a file or another location. This includes a changed `WHISPER_LOGS_SPOOL` | those events raise no Whisper alert | add your location to the `<location>` of rule 100500 or 100510, in `whisper_rules.xml` or `whisper_agent_rules.xml` under `/var/ossec/etc/rules/`. `install.sh` replaces both files, so repeat the change after each upgrade |
| the `<options>` line in `ossec.conf` is not a JSON object, for example because a quote is missing | `install.sh` stops before it changes anything. If the line breaks later, nothing is looked up, and `integrations.log` says `# Error: Invalid options`. Until now the connector ignored such a line without a word | correct the line, see [Optional tuning](#optional-tuning-options) |

Also check these:

- **Did you ever pass `--indexer-pass` on the command line?** `sudo` logs it, and a manager that monitors
  its own authentication log keeps it in an alert. Change that password, and use `--indexer-pass-file`.
- **Do you use `--logs`?** Re-run the installer with `--logs`. It also repairs files that the old version
  left with the wrong owner. On such a manager, repeated alerts were looked up again each time, which used
  up the query limit.
- **Is one of the installed files a symbolic link**, for example `/var/ossec/etc/whisper.key`? The
  installer stops, names it and changes nothing. Put a regular file there.
- **Do your alerts carry internal names?** Names such as `printer.local` are no longer sent. For names
  under a public domain, set [`exclude_domains`](#internal-domain-names).
- **Do you count lines in `integrations.log`?** Every failed lookup now writes one, with debug off too.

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
if it isn't there). `--purge` also deletes the key file, the dedup cache and the files of the log source.
The copies of `ossec.conf` in `/var/ossec/var/whisper-backup/` stay. If the restart fails, `ossec.conf`
and the rules go back to what they were.
