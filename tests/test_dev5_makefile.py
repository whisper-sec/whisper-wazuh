"""The Wazuh 5.0 dev targets in the Makefile (#70, #74), and the 4.x demo that takes an IOC too.

`make dev5-certs` downloads a third-party script and runs it. What keeps that safe is in the recipe:
no `sudo`, the pinned checksum verified before anything runs, and the scripts run only in a container
with no network. These tests read the recipe `make -n` prints. The input checks of the targets that
take a value are run for real, against a fake `docker`. No container is started.
"""

import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
MAKEFILE = ROOT / 'Makefile'
COMPOSE = ROOT / 'dev' / 'wazuh-5-single-node' / 'docker-compose.yml'
HELPERS = ('certificates-conf.sh', 'credentials-conf.sh')
CHECKSUM = 'sha256sum -c'

pytestmark = pytest.mark.skipif(shutil.which('make') is None, reason='make is not installed')


# --- dev5-certs ----------------------------------------------------------------------------------
def _dry_run(makefile):
    r = subprocess.run(
        ['make', '-n', '-f', str(makefile), 'dev5-certs'],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r.returncode == 0, r.stderr
    return r.stdout


def _commands(recipe):
    """The simple commands of a recipe, as word lists. A quoted `-c` script stays one word."""
    lexer = shlex.shlex(recipe.replace('\\\n', ' '), posix=True, punctuation_chars=';&|\n')
    lexer.whitespace = ' \t'
    lexer.whitespace_split = True
    commands, current = [], []
    for token in lexer:
        if set(token) <= set(';&|\n'):
            commands.append(current)
            current = []
        elif not (not current and re.fullmatch(r'\w+=\S*', token)):  # a leading VAR=value is not the command
            current.append(token)
    return [c for c in [*commands, current] if c]


def _problems(recipe):
    """What is unsafe in a dev5-certs recipe; empty when all three properties hold."""
    problems = []
    if re.search(r'\bsudo\b', recipe):
        problems.append('sudo is used')
    containers = [c for c in _commands(recipe) if c[:2] == ['docker', 'run']]
    for c in containers:
        if '--network none' not in ' '.join(c):
            problems.append('a container has a network')
    for c in _commands(recipe):
        if c not in containers and any(h in word for h in HELPERS for word in c):
            problems.append('a helper runs on the host')
    scripts = [c[-1] for c in containers]
    for helper in HELPERS:
        if not any(helper in s for s in scripts):
            problems.append(f'{helper} is not run in a container')
    for s in scripts:
        # `&&` right after the check: a mismatch must stop before the downloaded tool runs.
        if HELPERS[0] in s and not re.search(rf'{CHECKSUM} -\s*&&.*{HELPERS[0]}', s):
            problems.append('the checksum is not verified before the tool runs')
    return problems


def test_dev5_certs_recipe_is_safe():
    assert _problems(_dry_run(MAKEFILE)) == []


@pytest.mark.parametrize(
    ('old', 'new', 'expected'),
    [
        ("$(RUN5_TOOL) 'bash tools", "sudo $(RUN5_TOOL) 'bash tools", 'sudo is used'),
        ('docker run --rm --network none', 'docker run --rm', 'a container has a network'),
        (
            "$(RUN5_TOOL) 'bash tools/utils/deployment/credentials-conf.sh'",
            'bash tools/utils/deployment/credentials-conf.sh',
            'a helper runs on the host',
        ),
        (
            'echo "$(WAZUH5_CERTS_TOOL_SHA256)  wazuh-certs-tool.sh" | sha256sum -c - && ',
            '',
            'the checksum is not verified before the tool runs',
        ),
        (
            'echo "$(WAZUH5_CERTS_TOOL_SHA256)  wazuh-certs-tool.sh" | sha256sum -c - && '
            'bash tools/utils/deployment/certificates-conf.sh --cert --copy --priv',
            'bash tools/utils/deployment/certificates-conf.sh --cert --copy --priv && '
            'echo "$(WAZUH5_CERTS_TOOL_SHA256)  wazuh-certs-tool.sh" | sha256sum -c -',
            'the checksum is not verified before the tool runs',
        ),
    ],
    ids=['sudo', 'network', 'helper-on-host', 'checksum-removed', 'checksum-after'],
)
def test_dev5_certs_check_catches_an_unsafe_edit(tmp_path, old, new, expected):
    text = MAKEFILE.read_text()
    assert old in text
    edited = tmp_path / 'Makefile'
    edited.write_text(text.replace(old, new))
    assert expected in _problems(_dry_run(edited))


# --- image pins and ports --------------------------------------------------------------------------
def test_dev5_images_are_pinned_by_the_same_digests_everywhere():
    pin = re.compile(r'wazuh/wazuh-(\w+)(?::5\.0\.0)?@(sha256:[0-9a-f]{64})')
    compose = COMPOSE.read_text()
    images = re.findall(r'^\s+image: (.+)$', compose, re.M)
    assert len(images) == 3 and all(pin.fullmatch(i) for i in images)
    agent = (COMPOSE.parent / 'docker-compose.agent.yml').read_text()
    pins = dict(pin.findall(compose) + pin.findall(agent))
    assert set(pins) == {'manager', 'indexer', 'dashboard', 'agent'}
    assert re.search(r'^WAZUH5_IMAGE\s*:=\s*(\S+)$', MAKEFILE.read_text(), re.M).group(1) == images[0]
    for name, digest in pin.findall((ROOT / 'docs' / 'wazuh-5.md').read_text()):
        assert pins[name] == digest


def test_dev5_ports_are_published_on_loopback_only():
    published = re.findall(r'^\s+- "?((?:[\d.]+:)?\d+:\d+)"?$', COMPOSE.read_text(), re.M)
    assert len(published) == 5
    assert all(p.startswith('127.0.0.1:') for p in published)


# --- IOC and FINDING -------------------------------------------------------------------------------
IOC_TARGETS = ('dev5-agent-demo', 'dev-demo-enrich')


def _make(tmp_path, target, **variables):
    """Run a target with a fake `docker` first on PATH. Returns the result and docker's calls."""
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    calls = tmp_path / 'docker-calls'
    (bindir / 'docker').write_text(f'#!/bin/sh\nprintf "%s\\n" "IOC=$IOC" "$@" >> "{calls}"\n')
    (bindir / 'sleep').write_text('#!/bin/sh\n')
    for tool in bindir.iterdir():
        tool.chmod(0o755)
    env = {**os.environ, 'PATH': f'{bindir}:{os.environ["PATH"]}'}
    r = subprocess.run(
        ['make', '-f', str(MAKEFILE), target, *(f'{k}={v}' for k, v in variables.items())],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return r, calls.read_text().splitlines() if calls.exists() else []


@pytest.mark.parametrize(
    'template',
    [
        "1.2.3.4'; touch {marker}; echo '",
        '1.2.3.4`touch {marker}`',
        '1.2.3.4"; touch {marker}; echo "',
        '1.2.3.4\ntouch {marker}',
        "fe80::1%'; touch {marker}; echo '",
        'fe80::1%eth0',
        'abc',
        '1.2.3',
        '1.2.3.4 5.6.7.8',
        '',
    ],
)
@pytest.mark.parametrize('target', IOC_TARGETS)
def test_demo_rejects_anything_but_an_address(tmp_path, target, template):
    marker = tmp_path / 'marker'
    r, docker_calls = _make(tmp_path, target, IOC=template.format(marker=marker))
    assert r.returncode != 0
    assert 'IOC must be an IP address' in r.stderr
    assert not marker.exists()
    assert docker_calls == []


@pytest.mark.parametrize('ioc', ['185.220.101.2', '2001:4860:4860::8888'])
@pytest.mark.parametrize('target', IOC_TARGETS)
def test_demo_passes_the_address_through_the_environment(tmp_path, target, ioc):
    r, docker_calls = _make(tmp_path, target, IOC=ioc)
    assert r.returncode == 0, r.stderr
    assert f'IOC={ioc}' in docker_calls  # docker's environment
    assert docker_calls[docker_calls.index('-e') + 1] == 'IOC'
    assert not any(ioc in arg for arg in docker_calls if not arg.startswith('IOC='))


@pytest.mark.parametrize(
    'template', ['`touch {marker}`', 'abc"; touch {marker}; "', 'a b', 'a/b', 'a\nb', '']
)
def test_spike_query_rejects_anything_but_a_finding_id(tmp_path, template):
    marker = tmp_path / 'marker'
    r, docker_calls = _make(tmp_path, 'dev5-spike-query', FINDING=template.format(marker=marker))
    assert r.returncode != 0
    assert not marker.exists()
    assert docker_calls == []


@pytest.mark.parametrize('finding', ['JsDGEat4QqhaplO7jpIakQ', '-a_B9'])
def test_spike_query_passes_a_finding_id(tmp_path, finding):
    r, docker_calls = _make(tmp_path, 'dev5-spike-query', FINDING=finding)
    assert r.returncode == 0, r.stderr
    assert docker_calls[-3:] == ['query', '--', finding]
