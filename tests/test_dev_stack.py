"""The compose files under dev/: they run with the public default passwords, on a developer's machine.

So every port is published on 127.0.0.1 only and every image is pinned by digest. Both are easy to
lose when the files are vendored again from upstream, which publishes on all interfaces and pins a tag.
"""

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
STACK = ROOT / 'dev' / 'wazuh-single-node'
UNTRUST = STACK / 'scripts' / 'dev-untrust-ca.sh'
COMPOSE_FILES = sorted(
    p for p in (ROOT / 'dev').rglob('*.y*ml') if re.search(r'^services:', p.read_text(), re.M)
)


def _problems(text):
    """What is unsafe in a compose file. Only the one form this repository uses is accepted, so a
    port or an image written in any other way is reported too."""
    problems = []
    lines = [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith('#')]
    ports_indent = None
    for line in lines:
        indent = len(line) - len(line.lstrip())
        entry = line.strip()
        if ports_indent is not None:
            if entry.startswith('- ') and indent >= ports_indent:
                if not re.fullmatch(r'- "127\.0\.0\.1:\d+:\d+(/udp)?"', entry):
                    problems.append(f'port: {entry}')
                continue
            if indent > ports_indent:
                problems.append(f'port: {entry}')
                continue
            ports_indent = None
        if entry.startswith('ports:'):
            ports_indent = indent
            if entry != 'ports:':
                problems.append(f'port: {entry}')
        elif entry.startswith('network_mode:'):
            problems.append(f'port: {entry}')
        elif entry.startswith('image:') and not re.fullmatch(
            r'image: [\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}', entry
        ):
            problems.append(f'image: {entry}')
    return problems


def test_the_compose_files_are_found():
    names = {p.name for p in COMPOSE_FILES if p.parent == STACK}
    assert names == {
        'docker-compose.yml',
        'docker-compose.agent.yml',
        'docker-compose.traefik.yml',
        'generate-indexer-certs.yml',
    }


@pytest.mark.parametrize('path', COMPOSE_FILES, ids=lambda p: f'{p.parent.name}/{p.name}')
def test_ports_on_loopback_and_images_by_digest(path):
    text = path.read_text()
    assert re.search(r'^\s+image: ', text, re.M)
    assert _problems(text) == []


@pytest.mark.parametrize(
    ('old', 'new'),
    [
        ('- "127.0.0.1:9200:9200"', '- "9200:9200"'),
        ('- "127.0.0.1:9200:9200"', '- 9200:9200'),
        ('- "127.0.0.1:9200:9200"', '- "0.0.0.0:9200:9200"'),
        ('- "127.0.0.1:9200:9200"', '- "[::]:9200:9200"'),
        ('- "127.0.0.1:9200:9200"', '- 9200'),
        ('- "127.0.0.1:9200:9200"', '- target: 9200\n        published: 9200'),
        ('ports:\n      - "127.0.0.1:9200:9200"', 'ports: ["9200:9200"]'),
        ('ports:\n      - "127.0.0.1:9200:9200"', 'ports:\n    - "9200:9200"'),
        ('ports:\n      - "127.0.0.1:9200:9200"', 'network_mode: host'),
        ('wazuh-indexer:4.14.12@sha256:', 'wazuh-indexer:4.14.12 # sha256:'),
        ('wazuh-indexer:4.14.12@sha256:', 'wazuh-indexer@sha256:'),
    ],
)
def test_the_check_catches_an_unsafe_edit(old, new):
    text = (STACK / 'docker-compose.yml').read_text()
    assert old in text
    assert _problems(text.replace(old, new))


def test_the_wazuh_images_have_one_version():
    text = ''.join(p.read_text() for p in COMPOSE_FILES if p.parent == STACK)
    versions = dict(re.findall(r'image: wazuh/wazuh-(manager|indexer|dashboard|agent):([\d.]+)@', text))
    assert set(versions) == {'manager', 'indexer', 'dashboard', 'agent'}
    assert len(set(versions.values())) == 1


def test_traefik_gets_its_own_certificate_and_not_the_ca_key():
    """dev-init.sh makes the developer's machine trust the CA whose key lies in the same directory."""
    text = (STACK / 'docker-compose.traefik.yml').read_text()
    mounted = re.findall(r'^\s+- \./config/certs(\S*?):', text, re.M)
    assert sorted(mounted) == ['/wildcard.crt', '/wildcard.key']


# --- make dev-untrust-ca ---------------------------------------------------------------------------
def test_untrust_removes_what_dev_init_adds():
    trust = (STACK / 'scripts' / 'dev-init.sh').read_text()
    untrust = UNTRUST.read_text()
    for location in (
        '/Library/Keychains/System.keychain',
        '/usr/local/share/ca-certificates/whisper-wazuh-root.crt',
    ):
        assert location in trust and location in untrust
    assert os.access(UNTRUST, os.X_OK)
    assert './scripts/dev-untrust-ca.sh' in (ROOT / 'Makefile').read_text()


@pytest.mark.skipif(shutil.which('openssl') is None, reason='openssl is not installed')
class TestUntrustOnMacos:
    """The macOS branch against a fake `security`: a real run needs sudo and changes the machine."""

    SECURITY = """#!/bin/sh
echo "$1" >> "$STATE/calls"
case "$1" in
  find-certificate) cat "$STATE/keychain" 2>/dev/null ;;
  verify-cert) test -e "$STATE/trusted" ;;
  remove-trusted-cert) test ! -e "$STATE/stuck" && rm "$STATE/trusted" ;;
  delete-certificate) grep -q "$3" "$STATE/keychain" && rm "$STATE/keychain" ;;
esac
"""

    @pytest.fixture
    def machine(self, tmp_path):
        scripts = tmp_path / 'stack' / 'scripts'
        certs = tmp_path / 'stack' / 'config' / 'certs'
        bindir = tmp_path / 'bin'
        state = tmp_path / 'state'
        for d in (scripts, certs, bindir, state):
            d.mkdir(parents=True)
        shutil.copy(UNTRUST, scripts)
        tools = {
            'uname': '#!/bin/sh\necho Darwin\n',
            'sudo': '#!/bin/sh\nexec "$@"\n',
            'security': self.SECURITY,
        }
        for name, body in tools.items():
            (bindir / name).write_text(body)
            (bindir / name).chmod(0o755)
        ca = certs / 'root-ca.pem'
        subj = '/OU=Wazuh/O=Wazuh/L=California'
        subprocess.run(
            ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-subj', subj]
            + ['-keyout', str(certs / 'root-ca.key'), '-out', str(ca)],
            check=True,
            capture_output=True,
            timeout=60,
        )
        out = subprocess.run(
            ['openssl', 'x509', '-in', str(ca), '-noout', '-fingerprint', '-sha1'],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        ).stdout
        (state / 'keychain').write_text('SHA-1 hash: ' + out.strip().split('=')[1].replace(':', '') + '\n')
        (state / 'trusted').touch()
        return tmp_path

    def _run(self, machine):
        env = {
            **os.environ,
            'PATH': f'{machine / "bin"}:{os.environ["PATH"]}',
            'STATE': str(machine / 'state'),
        }
        script = machine / 'stack' / 'scripts' / UNTRUST.name
        return subprocess.run(['bash', str(script)], env=env, capture_output=True, text=True, timeout=30)

    def test_trust_and_certificate_are_removed(self, machine):
        r = self._run(machine)
        assert r.returncode == 0, r.stderr
        assert not (machine / 'state' / 'trusted').exists()
        assert not (machine / 'state' / 'keychain').exists()
        (machine / 'state' / 'calls').write_text('')
        r = self._run(machine)  # a second run finds nothing and changes nothing
        assert r.returncode == 0 and 'Nothing to do' in r.stdout
        assert set((machine / 'state' / 'calls').read_text().split()) <= {'find-certificate', 'verify-cert'}

    def test_a_ca_that_stays_trusted_is_an_error(self, machine):
        (machine / 'state' / 'stuck').touch()
        r = self._run(machine)
        assert r.returncode != 0
        assert 'still trusts' in r.stderr

    def test_without_the_certificate_file_it_says_what_to_do(self, machine):
        (machine / 'stack' / 'config' / 'certs' / 'root-ca.pem').unlink()
        r = self._run(machine)
        assert r.returncode != 0
        assert 'Keychain Access' in r.stderr
        assert (machine / 'state' / 'trusted').exists()
