"""The workflows that build and publish what customers run as root.

A release is made once per tag and cannot be tried out first, so the shell steps of release.yml are
taken out of the file and run here: in a temporary git repository, with a fake `gh`. The rest are
checks on the text, because the unit tier has no YAML parser: what is pinned, and which job holds
which token.
"""

import hashlib
import os
import re
import shutil
import subprocess
import tarfile
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / '.github' / 'workflows'
RELEASE = WORKFLOWS / 'release.yml'
CONTRACT = WORKFLOWS / 'contract.yml'
REQUIREMENTS = ROOT / '.github' / 'requirements'

ALL_WORKFLOWS = pytest.mark.parametrize('path', sorted(WORKFLOWS.glob('*.yml')), ids=lambda p: p.name)


# --- reading a workflow ----------------------------------------------------------------------------
def _code(text):
    """The text without comments that take a whole line."""
    return '\n'.join(line for line in text.splitlines() if not line.lstrip().startswith('#')) + '\n'


def _jobs(path):
    """Job name -> the text of that job."""
    body = _code(path.read_text()).split('\njobs:\n', 1)[1]
    parts = re.split(r'^  ([\w-]+):\n', body, flags=re.M)
    return dict(zip(parts[1::2], parts[2::2], strict=True))


def _steps(job):
    """The steps of a job, each as its own text."""
    return re.split(r'^      - ', job.split('    steps:\n', 1)[1], flags=re.M)[1:]


def _script(path, step_name):
    """The shell script of a `run: |` step."""
    steps = [s for job in _jobs(path).values() for s in _steps(job)]
    (step,) = (s for s in steps if s.startswith(f'name: {step_name}\n'))
    return textwrap.dedent(step.split('        run: |\n', 1)[1])


def _write_permissions(job):
    return set(re.findall(r'^      ([\w-]+): write\b', job, re.M))


# --- pins and tokens -------------------------------------------------------------------------------
def test_actions_are_pinned_by_commit():
    uses = [u for p in WORKFLOWS.glob('*.yml') for u in re.findall(r'uses: (.+)', p.read_text())]
    assert uses
    pins = {}
    for use in uses:
        m = re.fullmatch(r'([\w./-]+)@([0-9a-f]{40}) # v\d+\.\d+\.\d+', use)
        assert m, f'not pinned by commit with its version: {use}'
        assert pins.setdefault(m[1], m[2]) == m[2], f'{m[1]} is pinned to two commits'


@ALL_WORKFLOWS
def test_checkout_leaves_no_token_on_disk(path):
    for job in _jobs(path).values():
        for step in _steps(job):
            assert 'actions/checkout@' not in step or 'persist-credentials: false' in step


@ALL_WORKFLOWS
def test_shell_steps_take_values_from_the_environment(path):
    """A `${{ }}` in a script is pasted into it as code."""
    for name, job in _jobs(path).items():
        for step in _steps(job):
            assert '${{' not in step.partition('run:')[2], f'{name}: {step.splitlines()[0]}'


@ALL_WORKFLOWS
def test_python_packages_are_installed_by_hash(path):
    for line in re.findall(r'.*\bpip3? install.*', _code(path.read_text())):
        m = re.search(
            r'pip install --require-hashes --only-binary :all: -r (\.github/requirements/\S+?\.txt)', line
        )
        assert m, line
        assert (ROOT / m[1]).is_file()


@pytest.mark.parametrize('path', sorted(REQUIREMENTS.glob('*.txt')), ids=lambda p: p.name)
def test_every_requirement_has_a_version_and_a_hash(path):
    entries = _code(path.read_text()).replace('\\\n', ' ').splitlines()
    assert entries
    for entry in entries:
        assert re.match(r'[\w-]+==\d\S* .*--hash=sha256:[0-9a-f]{64}', entry), entry


def test_only_the_publish_job_can_write_and_it_builds_nothing():
    jobs = _jobs(RELEASE)
    assert set(jobs) == {'bundle', 'packages', 'publish'}
    assert '\npermissions:\n  contents: read\n\njobs:' in _code(RELEASE.read_text())
    assert _write_permissions(jobs['publish']) == {'contents', 'id-token', 'attestations'}
    assert not _write_permissions(jobs['bundle']) and not _write_permissions(jobs['packages'])
    for tool in ('actions/checkout', 'actions/setup-', 'go install', 'nfpm.yaml', 'pip '):
        assert tool not in jobs['publish'], tool
    # The job that states the checksum of the tarball runs no third-party tool.
    used = set(re.findall(r'uses: ([\w/-]+)@', jobs['bundle']))
    assert used == {'actions/checkout', 'actions/upload-artifact'}


def test_the_contract_job_that_runs_packages_cannot_write():
    jobs = _jobs(CONTRACT)
    assert '\npermissions:\n  contents: read\n\n' in _code(CONTRACT.read_text())
    assert not _write_permissions(jobs['contract'])
    assert 'secrets.WHISPER_API_KEY' in jobs['contract']
    assert _write_permissions(jobs['issue']) == {'issues'}
    assert 'secrets.' not in jobs['issue'] and 'pip ' not in jobs['issue']


# --- running the steps -----------------------------------------------------------------------------
def _fake_gh(tmp_path, issue=''):
    """A `gh` that writes its arguments to `calls`. Returns the PATH that finds it first."""
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    gh = bindir / 'gh'
    gh.write_text(f'#!/bin/sh\necho "$@" >> calls\ncase "$1 $2" in "issue list") echo "{issue}" ;; esac\n')
    gh.chmod(0o755)
    return f'{bindir}:{os.environ["PATH"]}'


def _run(script, cwd, **env):
    """Run a step as the runner does: bash, stop at the first error."""
    return subprocess.run(
        ['bash', '-e', '-c', script],
        cwd=cwd,
        env={**os.environ, 'GITHUB_OUTPUT': str(cwd / 'output'), **env},
        capture_output=True,
        text=True,
        timeout=60,
    )


def _outputs(cwd):
    return dict(line.split('=', 1) for line in (cwd / 'output').read_text().splitlines())


def _client(tmp_path, version):
    target = tmp_path / 'integrations' / 'whisper'
    target.mkdir(parents=True)
    (target / 'whisper_client.py').write_text(f"CONNECTOR_VERSION = '{version}'\n")
    return target


class TestVersionCheck:
    STEP = 'Check that the tag matches CONNECTOR_VERSION'

    def test_matching_tag(self, tmp_path):
        _client(tmp_path, '1.4.0')
        r = _run(_script(RELEASE, self.STEP), tmp_path, GITHUB_REF_NAME='v1.4.0')
        assert r.returncode == 0, r.stdout
        assert _outputs(tmp_path) == {'version': '1.4.0'}

    @pytest.mark.parametrize(
        ('version', 'tag'), [('1.4.0', 'v1.4.1'), ('1.4.0-rc1', 'v1.4.0-rc1'), ('', 'v')]
    )
    def test_refused(self, tmp_path, version, tag):
        _client(tmp_path, version)
        r = _run(_script(RELEASE, self.STEP), tmp_path, GITHUB_REF_NAME=tag)
        assert r.returncode != 0
        assert '::error::' in r.stdout
        assert not (tmp_path / 'output').exists()


@pytest.mark.skipif(shutil.which('git') is None, reason='git is not installed')
def test_only_a_commit_on_main_is_released(tmp_path):
    def git(*args):
        config = ['-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false']
        subprocess.run(['git', *config, *args], cwd=tmp_path, check=True, capture_output=True, timeout=30)

    script = _script(RELEASE, 'Check that the tagged commit is on main')
    git('init', '-q')
    git('commit', '-q', '--allow-empty', '-m', 'one')
    git('commit', '-q', '--allow-empty', '-m', 'two')
    git('update-ref', 'refs/remotes/origin/main', 'HEAD')  # what the full checkout fetches
    assert _run(script, tmp_path, GITHUB_REF_NAME='v1.4.0').returncode == 0
    git('checkout', '-q', 'HEAD~1')
    assert _run(script, tmp_path, GITHUB_REF_NAME='v1.4.0').returncode == 0
    git('commit', '-q', '--allow-empty', '-m', 'not on main')
    r = _run(script, tmp_path, GITHUB_REF_NAME='v1.4.0')
    assert r.returncode != 0
    assert 'not on main' in r.stdout


def _is_gnu_tar():
    r = subprocess.run(['tar', '--version'], capture_output=True, text=True)
    return 'GNU tar' in r.stdout


gnu_only = pytest.mark.skipif(
    not _is_gnu_tar() or shutil.which('sha256sum') is None,
    reason='needs GNU tar and sha256sum, as on the runner',
)


@gnu_only
class TestBundle:
    STEP = 'Build the install bundle (tarball)'

    def _build(self, tmp_path, script):
        (_client(tmp_path, '1.4.0') / 'install.sh').write_text('#!/bin/sh\n')
        for name in ('README.md', 'CHANGELOG.md'):
            (tmp_path / name).write_text(name)
        return _run(script, tmp_path, VERSION='1.4.0')

    def test_everything_is_owned_by_root(self, tmp_path):
        r = self._build(tmp_path, _script(RELEASE, self.STEP))
        assert r.returncode == 0, r.stdout + r.stderr
        bundle = tmp_path / 'whisper-wazuh-1.4.0.tar.gz'
        with tarfile.open(bundle) as tar:
            members = tar.getmembers()
        assert {m.name for m in members} == {
            'whisper-wazuh-1.4.0',
            'whisper-wazuh-1.4.0/README.md',
            'whisper-wazuh-1.4.0/CHANGELOG.md',
            'whisper-wazuh-1.4.0/install.sh',
            'whisper-wazuh-1.4.0/whisper_client.py',
        }
        assert {(m.uid, m.gid, m.uname, m.gname) for m in members} == {(0, 0, '', '')}
        assert _outputs(tmp_path) == {'sha256': hashlib.sha256(bundle.read_bytes()).hexdigest()}

    def test_another_owner_stops_the_release(self, tmp_path):
        script = _script(RELEASE, self.STEP)
        assert '--owner=0' in script
        r = self._build(tmp_path, script.replace('--owner=0', '--owner=1001'))
        assert r.returncode != 0
        assert 'not owned by 0/0' in r.stdout
        assert not (tmp_path / 'output').exists()


@pytest.mark.skipif(shutil.which('sha256sum') is None, reason='sha256sum is not installed')
class TestPublish:
    STEP = 'Check the tarball and write SHA256SUMS'
    TARBALL, DEB, RPM = (
        'whisper-wazuh-1.4.0.tar.gz',
        'whisper-wazuh_1.4.0_all.deb',
        'whisper-wazuh-1.4.0-1.noarch.rpm',
    )

    def _publish(self, tmp_path, stated):
        (tmp_path / 'bundle').mkdir()
        (tmp_path / 'packages').mkdir()
        (tmp_path / 'bundle' / self.TARBALL).write_bytes(b'tarball')
        (tmp_path / 'packages' / self.DEB).write_bytes(b'deb')
        (tmp_path / 'packages' / self.RPM).write_bytes(b'rpm')
        # Whatever else the packages job hands over is not published.
        (tmp_path / 'packages' / 'whisper-wazuh.tar.gz').write_bytes(b'other')
        sha256 = hashlib.sha256(stated).hexdigest()
        return _run(_script(RELEASE, self.STEP), tmp_path, VERSION='1.4.0', BUNDLE_SHA256=sha256)

    def test_assets_and_checksums(self, tmp_path):
        """The names and the SHA256SUMS lines are those of v1.3.0: bootstrap.sh reads both."""
        r = self._publish(tmp_path, b'tarball')
        assert r.returncode == 0, r.stdout + r.stderr
        dist = tmp_path / 'dist'
        assert {p.name for p in dist.iterdir()} == {
            self.TARBALL,
            'whisper-wazuh.tar.gz',
            self.DEB,
            self.RPM,
            'SHA256SUMS',
        }
        tarball, deb, rpm = (hashlib.sha256(b).hexdigest() for b in (b'tarball', b'deb', b'rpm'))
        assert (dist / 'SHA256SUMS').read_text() == (
            f'{tarball}  {self.TARBALL}\n'
            f'{tarball}  whisper-wazuh.tar.gz\n'
            f'{deb}  ./{self.DEB}\n'
            f'{rpm}  ./{self.RPM}\n'
        )

    def test_the_release_is_made_from_an_existing_tag_with_all_files(self, tmp_path):
        assert self._publish(tmp_path, b'tarball').returncode == 0
        script = _script(RELEASE, 'Create the GitHub Release')
        r = _run(script, tmp_path, PATH=_fake_gh(tmp_path), GITHUB_REF_NAME='v1.4.0')
        assert r.returncode == 0, r.stderr
        words = (tmp_path / 'calls').read_text().split()
        assert words[:3] == ['release', 'create', 'v1.4.0']
        assert {w for w in words if w.startswith('dist/')} == {
            f'dist/{p.name}' for p in (tmp_path / 'dist').iterdir()
        }
        assert '--verify-tag' in words
        assert 'GH_REPO: ' in _jobs(RELEASE)['publish']  # there is no checkout to read it from

    def test_a_changed_tarball_is_not_published(self, tmp_path):
        r = self._publish(tmp_path, b'what the bundle job built')
        assert r.returncode != 0
        assert not (tmp_path / 'dist').exists()


# --- the contract issue ----------------------------------------------------------------------------
@pytest.mark.parametrize('report', ['1 failed, 9 passed.\n', None], ids=['report', 'no-report'])
@pytest.mark.parametrize('number', ['42', ''], ids=['issue-open', 'no-issue'])
def test_a_failed_contract_run_reaches_one_issue(tmp_path, number, report):
    path = _fake_gh(tmp_path, issue=number)
    if report:
        (tmp_path / 'report').mkdir()
        (tmp_path / 'report' / 'contract-report.md').write_text(report)
    r = _run(
        _script(CONTRACT, 'Open or update the issue'),
        tmp_path,
        PATH=path,
        TITLE='the title',
        RUN_URL='https://example.com/run/1',
    )
    assert r.returncode == 0, r.stderr
    body = (tmp_path / 'issue.md').read_text()
    assert 'https://example.com/run/1' in body
    assert (report or 'The run failed before it wrote a report. See its log.') in body
    last = (tmp_path / 'calls').read_text().splitlines()[-1]
    expected = 'issue comment 42 ' if number else 'issue create --title the title --label bug '
    assert last == f'{expected}--body-file issue.md'
