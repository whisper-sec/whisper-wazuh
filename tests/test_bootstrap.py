"""bootstrap.sh: what it downloads, what it verifies, and that it runs nothing when that fails.

curl is a stub that serves files from a directory, so no test leaves this machine.
"""

import hashlib
import io
import os
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

BOOTSTRAP = Path(__file__).resolve().parent.parent / 'bootstrap.sh'
RELEASES = 'https://github.com/whisper-sec/whisper-wazuh/releases'

# Notes its arguments, then answers from $FAKE/served/<last part of the URL>, or fails like a 404.
CURL = """#!/bin/sh
echo "$*" >> "$FAKE/curl-calls"
url= out= effective=
while [ $# -gt 0 ]; do
    case "$1" in
        -o) out="$2"; shift ;;
        -w) effective=1; shift ;;
        --proto | --proto-redir) shift ;;
        -*) ;;
        *) url="$1" ;;
    esac
    shift
done
[ -z "$effective" ] || { printf '%s' "$LATEST"; exit 0; }
cat "$FAKE/served/${url##*/}" > "$out" 2>/dev/null || exit 22
"""


def _bundle(version, extra=''):
    """A release tarball whose install.sh writes down its arguments."""
    script = f'#!/bin/sh\nprintf "%s\\n" "{version}" "$@" > "$FAKE/installed"\nexit "${{EXIT:-0}}"\n{extra}'
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w:gz') as tar:
        info = tarfile.TarInfo(f'whisper-wazuh-{version}/install.sh')
        info.size, info.mode = len(script), 0o755
        tar.addfile(info, io.BytesIO(script.encode()))
    return buffer.getvalue()


class Host:
    def __init__(self, tmp_path):
        self.tmp = tmp_path
        self.served = tmp_path / 'served'
        self.bin = tmp_path / 'fakebin'
        self.scratch = tmp_path / 'scratch'
        for d in (self.served, self.bin, self.scratch):
            d.mkdir()
        self.command('curl', CURL)

    def command(self, name, text):
        (self.bin / name).write_text(text)
        (self.bin / name).chmod(0o755)

    def release(self, version, bundle=None, sums=None):
        name = f'whisper-wazuh-{version}.tar.gz'
        bundle = bundle or _bundle(version)
        (self.served / name).write_bytes(bundle)
        digest = hashlib.sha256(bundle).hexdigest()
        (self.served / 'SHA256SUMS').write_text(sums or f'{digest}  {name}\n{digest}  whisper-wazuh.tar.gz\n')
        return digest

    def run(self, *args, script=None, path=None, **env):
        clean = {k: v for k, v in os.environ.items() if not k.startswith('WHISPER_')}
        full = {
            **clean,
            'PATH': path or f'{self.bin}:{os.environ["PATH"]}',
            'TMPDIR': str(self.scratch),
            'FAKE': str(self.tmp),
            'LATEST': f'{RELEASES}/tag/v1.4.0',
            **env,
        }
        # On stdin, like the documented one-liner.
        text = BOOTSTRAP.read_text() if script is None else script
        command = ['sh', '-s', '--', *args]
        return subprocess.run(command, input=text, capture_output=True, text=True, env=full, timeout=30)

    @property
    def installed(self):
        """[version, *arguments] of the install.sh that ran, or None."""
        path = self.tmp / 'installed'
        return path.read_text().splitlines() if path.exists() else None

    @property
    def curl_calls(self):
        path = self.tmp / 'curl-calls'
        return path.read_text().splitlines() if path.exists() else []


@pytest.fixture()
def host(tmp_path):
    return Host(tmp_path)


def _assert_nothing_ran(host, r):
    assert r.returncode == 1, r.stdout + r.stderr
    assert host.installed is None
    assert list(host.scratch.iterdir()) == []


class TestRelease:
    def test_latest_is_resolved_once(self, host):
        """The bundle and its checksums come from one tag, also when a release appears in between."""
        host.release('1.4.0')
        r = host.run('--group', 'sshd,web', '--api-key-file', '/path with space/key')
        assert r.returncode == 0, r.stderr
        assert host.installed == ['1.4.0', '--group', 'sshd,web', '--api-key-file', '/path with space/key']
        latest, bundle, sums = host.curl_calls
        assert latest.endswith(f'{RELEASES}/latest')
        assert f'{RELEASES}/download/v1.4.0/whisper-wazuh-1.4.0.tar.gz ' in bundle
        assert f'{RELEASES}/download/v1.4.0/SHA256SUMS ' in sums
        assert 'SHA-256 matches SHA256SUMS of v1.4.0' in r.stdout
        assert list(host.scratch.iterdir()) == []

    def test_every_download_is_https_only(self, host):
        host.release('1.4.0')
        assert host.run().returncode == 0
        for call in host.curl_calls:
            assert '--proto =https --proto-redir =https' in call

    def test_pinned_version(self, host):
        host.release('1.3.0')
        assert host.run(WHISPER_WAZUH_VERSION='v1.3.0').returncode == 0
        assert host.installed == ['1.3.0']
        assert len(host.curl_calls) == 2

    def test_changed_bundle_is_refused(self, host):
        host.release('1.4.0')
        (host.served / 'whisper-wazuh-1.4.0.tar.gz').write_bytes(_bundle('1.4.0', extra='# changed\n'))
        r = host.run()
        _assert_nothing_ran(host, r)
        assert 'does not match SHA256SUMS of v1.4.0' in r.stderr

    @pytest.mark.parametrize(
        'name',
        ['whisper-wazuh.tar.gz', 'whisper-wazuh-1.4.0.tar.gz.sig', 'old/whisper-wazuh-1.4.0.tar.gz', 'x'],
    )
    def test_only_the_line_of_the_bundle_counts(self, host, name):
        digest = host.release('1.4.0')
        (host.served / 'SHA256SUMS').write_text(f'{digest}  {name}\n')
        r = host.run()
        _assert_nothing_ran(host, r)
        assert 'has no line for whisper-wazuh-1.4.0.tar.gz' in r.stderr

    def test_the_right_line_is_picked_among_others(self, host):
        digest = host.release('1.4.0')
        other = '0' * 64
        lines = [
            f'{other}  whisper-wazuh-1.4.0.tar.gz.sig',
            f'{other}  ./whisper-wazuh_1.4.0_all.deb',
            f'{digest} *whisper-wazuh-1.4.0.tar.gz',  # binary mode of sha256sum
        ]
        (host.served / 'SHA256SUMS').write_text('\n'.join(lines) + '\n')
        assert host.run().returncode == 0

    def test_two_lines_for_the_bundle_are_refused(self, host):
        digest = host.release('1.4.0')
        name = 'whisper-wazuh-1.4.0.tar.gz'
        (host.served / 'SHA256SUMS').write_text(f'{digest}  {name}\n{"0" * 64}  {name}\n')
        _assert_nothing_ran(host, host.run())

    @pytest.mark.parametrize('missing', ['SHA256SUMS', 'whisper-wazuh-1.4.0.tar.gz'])
    def test_failed_download(self, host, missing):
        host.release('1.4.0')
        (host.served / missing).unlink()
        r = host.run()
        _assert_nothing_ran(host, r)
        assert 'download failed' in r.stderr

    @pytest.mark.parametrize('tag', ['1.4.0', 'latest-1', 'v1/../../x', 'v1.4.0 x', 'releases'])
    def test_not_a_release_tag(self, host, tag):
        r = host.run(WHISPER_WAZUH_VERSION=tag)
        _assert_nothing_ran(host, r)
        assert 'not a release tag' in r.stderr
        assert host.curl_calls == []

    def test_exit_code_of_the_installer_is_passed_on(self, host):
        host.release('1.4.0')
        assert host.run(EXIT='3').returncode == 3
        assert list(host.scratch.iterdir()) == []

    def test_shasum_where_sha256sum_is_missing(self, host, tmp_path):
        """And the digest it prints is compared all the same."""
        host.release('1.4.0')
        only = tmp_path / 'only'
        only.mkdir()
        for tool in 'awk cat cut find gzip head mktemp python3 rm sh tar tr'.split():
            if shutil.which(tool):
                (only / tool).symlink_to(shutil.which(tool))
        host.command(
            'shasum',
            '#!/bin/sh\n[ "$1 $2" = "-a 256" ] || exit 64\nexec python3 -c '
            '"import hashlib, sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest(), \' -\')"\n',
        )
        path = f'{host.bin}:{only}'
        r = host.run(path=path)
        assert r.returncode == 0, r.stderr
        (host.tmp / 'installed').unlink()
        (host.served / 'whisper-wazuh-1.4.0.tar.gz').write_bytes(b'changed')
        _assert_nothing_ran(host, host.run(path=path))


class TestOtherSource:
    def test_local_path_without_a_digest_says_so(self, host, tmp_path):
        path = tmp_path / 'my bundle.tar.gz'
        path.write_bytes(_bundle('1.4.0'))
        r = host.run('--dev', WHISPER_WAZUH_URL=str(path))
        assert r.returncode == 0, r.stderr
        assert host.installed == ['1.4.0', '--dev']
        assert 'nothing verified this bundle' in r.stdout
        assert host.curl_calls == []

    @pytest.mark.parametrize('url', ['https://mirror.example/x.tar.gz', 'file:///srv/x.tar.gz', 'PATH'])
    def test_digest_is_checked(self, host, url):
        (host.served / 'x.tar.gz').write_bytes(_bundle('1.4.0'))
        url = url.replace('PATH', str(host.served / 'x.tar.gz'))
        digest = hashlib.sha256(_bundle('1.4.0')).hexdigest()
        r = host.run(WHISPER_WAZUH_URL=url, WHISPER_WAZUH_SHA256='0' * 64)
        _assert_nothing_ran(host, r)
        assert 'does not match WHISPER_WAZUH_SHA256' in r.stderr

        digest = hashlib.sha256((host.served / 'x.tar.gz').read_bytes()).hexdigest()
        r = host.run(WHISPER_WAZUH_URL=url, WHISPER_WAZUH_SHA256=digest.upper())
        assert r.returncode == 0, r.stderr
        assert host.installed == ['1.4.0']
        assert 'nothing verified' not in r.stdout

    def test_a_mirror_is_https_and_a_file_is_only_a_file(self, host):
        for url, protocol in (('https://mirror.example/x', '=https'), ('file:///x', '=file')):
            host.run(WHISPER_WAZUH_URL=url)
            assert f'--proto {protocol} ' in host.curl_calls[-1]

    @pytest.mark.parametrize('url', ['https://bob:s3cret@mirror.example/none', '/nonexistent/s3cret'])
    def test_the_value_of_the_mirror_url_is_not_printed(self, host, url):
        r = host.run(WHISPER_WAZUH_URL=url)
        _assert_nothing_ran(host, r)
        assert 'WHISPER_WAZUH_URL' in r.stderr
        assert 'mirror.example' not in r.stdout + r.stderr
        assert 'bob' not in r.stdout + r.stderr

    @pytest.mark.parametrize('url', ['http://mirror.example/x.tar.gz', 'ftp://mirror.example/x.tar.gz'])
    def test_other_protocols_are_refused(self, host, url):
        r = host.run(WHISPER_WAZUH_URL=url)
        _assert_nothing_ran(host, r)
        assert 'must be an https:// or file:// URL' in r.stderr
        assert host.curl_calls == []

    def test_a_digest_also_counts_for_a_release(self, host):
        host.release('1.4.0')
        r = host.run(WHISPER_WAZUH_SHA256='0' * 64)
        _assert_nothing_ran(host, r)
        assert 'does not match WHISPER_WAZUH_SHA256' in r.stderr


class TestScript:
    def test_a_truncated_download_runs_nothing(self, host):
        """Cut after every line, and at every character of the last one, which calls main."""
        host.release('1.4.0')
        text = BOOTSTRAP.read_text()
        assert text.endswith('main "$@"; }\n')
        lines = text.splitlines(keepends=True)
        cuts = {len(''.join(lines[:n])) for n in range(len(lines))}
        cuts |= set(range(len(text) - len(lines[-1]), len(text) - 1))
        for cut in sorted(cuts):
            r = host.run('--group', 'web', script=text[:cut])
            assert host.curl_calls == [] and host.installed is None, (cut, r.stdout)
            assert list(host.scratch.iterdir()) == []

    def test_the_owner_recorded_in_the_bundle_is_not_used(self):
        """Older bundles name a user of the build machine. Only root can see the effect."""
        assert 'tar -xz --no-same-owner -f "$BUNDLE"' in BOOTSTRAP.read_text()

    def test_the_documented_pin_is_not_an_old_version(self):
        """1.0.0 to 1.2.2 can write the API key to ossec.log."""
        header = BOOTSTRAP.read_text().split('set -eu')[0]
        assert 'WHISPER_WAZUH_VERSION=v1.4.0' in header
        assert 'older than v1.3.0' in header
