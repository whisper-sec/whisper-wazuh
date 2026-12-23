# whisper-wazuh

Whisper integration for [Wazuh](https://wazuh.com/) — enrich Wazuh alerts and indicators
with relationship context from the Whisper infrastructure graph.


## Status

**Released — [v1.4.0](https://github.com/whisper-sec/whisper-wazuh/releases/tag/v1.4.0).**
Milestones 1 (MVP), 2 (Enrichment Expansion), and 3 (Release &
Distribution) are complete: a working per-alert connector plus an on-demand investigation CLI,
verified end-to-end on **Wazuh 4.14.12**, and shipped as a tarball, `.deb`/`.rpm` packages, and a
one-line installer (see [Install](#install) and the [changelog](CHANGELOG.md)). Since then, an
opt-in **agent-activity log source** (the keyed tier — `install.sh --logs`) brings a tenant's own
agent DNS/egress/identity activity into Wazuh. Listed on
[whisper.security/open](https://www.whisper.security/open) as:
"Installed from the GitHub releases. It is not in the Wazuh catalogue yet."
The bundle supports Wazuh 4.x only, [4.14.12 or later recommended](#requirements). For 5.x, see
[Wazuh 5.0 compatibility](docs/wazuh-5.md).
See the [milestones](https://github.com/whisper-sec/whisper-wazuh/milestones) and
[issues](https://github.com/whisper-sec/whisper-wazuh/issues) for what's next.

## Documentation

- [**Wazuh integration overview**](https://www.whisper.security/docs/integrations/wazuh/overview) on whisper.security — the product documentation for this connector.
- [**Architecture**](docs/architecture.md) — how the whole solution fits together (start here).
- [**Installation & configuration**](docs/installation.md) — the full admin guide: install methods, the API key, trigger groups, verify, and troubleshooting.
- [Wazuh 5.0 compatibility](docs/wazuh-5.md) — what happens on a 5.x manager, and what is open.
- [Whisper→Wazuh mapping](docs/whisper-to-wazuh-mapping.md) — the field-by-field mapping, verdict gates, and enrichment envelope.
- [MVP acceptance criteria](docs/mvp-acceptance-criteria.md) — the TC-01..TC-22 test matrix and definition of done.

## Install

### Requirements

- **Wazuh manager 4.x, 4.14.12 or later recommended.** Versions before 4.14.8 let an enrolled agent read
  any file on the manager, including the Whisper key file (CVE-2026-74034).
- Root on the manager, and TLS egress from it to `graph.whisper.online`.

**Upgrading?** Read [Upgrading](docs/installation.md#upgrading) first. 1.4.0 refuses some setups that
1.3.0 accepted, and 1.3.0 changed some field values and rules.

### Three ways

Pick whichever fits. All three run the same `install.sh` on the manager.

**A — one-line bootstrap** (easiest):
```bash
curl -sSL https://raw.githubusercontent.com/whisper-sec/whisper-wazuh/main/bootstrap.sh \
  | sudo sh -s -- --group sshd --api-key-file /path/to/your-whisper-key.txt
```
It checks the bundle against the release's `SHA256SUMS` before it runs anything.

**B — download the tarball** (inspect before running as root):
```bash
curl -sSL https://github.com/whisper-sec/whisper-wazuh/releases/latest/download/whisper-wazuh.tar.gz | tar xz --no-same-owner
cd whisper-wazuh-*
sudo sh install.sh --group sshd --api-key-file /path/to/your-whisper-key.txt
```

**C — OS package** (`.deb`/`.rpm`, for `apt`/`yum` + config management):
```bash
# grab the package for your distro from the Releases page, then:
sudo dpkg -i whisper-wazuh_<ver>_all.deb        # Debian/Ubuntu  (RHEL: rpm -U …noarch.rpm)
sudo whisper-wazuh-install --group sshd --api-key-file /path/to/your-whisper-key.txt
```
The package stages the files to `/usr/share/whisper-wazuh` and adds a `whisper-wazuh-install`
command; it does **not** auto-activate (activation patches `ossec.conf` and restarts the manager,
so it's an explicit admin step).

For B and C, you can [check what you downloaded](docs/installation.md#check-what-you-downloaded)
before you run it.

All three push the indexer template, drop the files, patch `ossec.conf` (with rollback), restart,
and verify. Enrichment starts on the next alert in a trigger group that carries a public IP or
domain. File hashes, CVE ids and JA3 fingerprints are looked up too once you add their trigger group
(`syscheck`, `vulnerability-detector`, `suricata`). Read
[what each one costs](docs/installation.md#adding-file-hashes-cves-and-ja3) first, and
[what is sent to Whisper](docs/installation.md#what-is-sent-to-whisper).

**API key:** enrichment starts **without a key**, limited to 100 queries an hour and 500 a day. That is
about 16 to 20 domains or 25 to 33 IPs an hour. **For steady use, add a key:** a free one allows 2,000
an hour and 20,000 a day. Without a key, a burst of new addresses in your logs is enough to use up the
hour. The on-demand CLI and the `--logs` log source always need a key. Create a **dedicated key** for
this integration on the [API keys page](https://console.whisper.security/api-keys), keep it in the key
file, and compare plans at [whisper.security/pricing](https://www.whisper.security/pricing). To try
enrichment without a key, leave out `--api-key-file`. (Containerized manager? Skip `--api-key-file` and
inject `WHISPER_API_KEY` as a container-env secret instead.) When the limit is used up,
`integrations.log` says so; see [limits without a key](docs/installation.md#limits-without-a-key).

**Verify:** search `data.whisper.ioc:<the IP>` in the dashboard. A new enrichment alert appears next to the original.
If it does not, [turn on the connector's log](docs/installation.md#verify-it-works); by default it only
records failed lookups. See [Architecture](docs/architecture.md) for how it all fits together, and
[`uninstall.sh`](integrations/whisper/uninstall.sh) to remove it cleanly.

## Branching

- `main` — release-only, stable.
- `develop` — default integration branch; feature branches open PRs here.

## Local development

A single-node Wazuh stack (manager + indexer + dashboard) for local testing lives under
[`dev/`](dev/). From the repo root:

```bash
make dev-init      # one-time: TLS cert + /etc/hosts + trust CA (sudo)
make dev-up        # start, with Traefik domain access
make dev-agent-up  # add an agent that generates real test alerts
make help          # list all dev targets
```

See [dev/README.md](dev/README.md) for the full guide (domains, ports, agent/test data, reset).

## License

MIT — see [LICENSE](LICENSE).
