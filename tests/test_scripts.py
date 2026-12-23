"""#18 — install.sh / uninstall.sh: POSIX-sh syntax + safety invariants.

These scripts run as root on a manager and edit ossec.conf, so they can't rely on live
integration testing alone — a few structural guardrails catch regressions in CI. The second half
runs both scripts for real against a fake WAZUH_PATH (see FakeManager).
"""

import base64
import http.server
import os
import shutil
import ssl
import stat
import subprocess
import sys
import threading
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
WHISPER = ROOT / 'integrations' / 'whisper'
INSTALL = WHISPER / 'install.sh'
UNINSTALL = WHISPER / 'uninstall.sh'


def _text(p):
    return p.read_text()


class TestSyntax:
    def test_install_parses_as_posix_sh(self):
        # `sh -n` = parse-only; catches bashisms the manager's /bin/sh (dash/busybox) would reject
        r = subprocess.run(['sh', '-n', str(INSTALL)], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr

    def test_uninstall_parses_as_posix_sh(self):
        r = subprocess.run(['sh', '-n', str(UNINSTALL)], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr

    def test_release_scripts_parse_as_posix_sh(self):
        """bootstrap.sh + the packaging wrappers (#42) run on strangers' hosts — keep them
        POSIX-sh clean so /bin/sh (dash/busybox) doesn't choke on a bashism."""
        for rel in (
            'bootstrap.sh',
            'packaging/whisper-wazuh-install',
            'packaging/whisper-wazuh-uninstall',
            'packaging/postinstall.sh',
        ):
            r = subprocess.run(['sh', '-n', str(ROOT / rel)], capture_output=True, text=True)
            assert r.returncode == 0, f'{rel}: {r.stderr}'


class TestSafetyInvariants:
    def test_no_password_on_curl_cmdline(self):
        """The indexer credential must go via `curl -K -` (stdin), never `-u user:pass`
        (visible in ps/proc) — the scripts' own secret-handling policy."""
        for p in (INSTALL, UNINSTALL):
            for line in _text(p).splitlines():
                stripped = line.strip()
                if stripped.startswith('#'):
                    continue
                assert '-u "$INDEXER_USER_ARG:$INDEXER_PASS_ARG"' not in line, p.name

    def test_scripts_have_a_rollback_trap(self):
        """What the trap does on a failure and on a signal is tested in TestRollback."""
        for p in (INSTALL, UNINSTALL):
            t = _text(p)
            assert 'trap cleanup EXIT' in t, p.name
            assert 'ROLLBACK_CONF' in t, p.name  # armed around the ossec.conf write

    def test_ossec_write_is_in_place(self):
        """Must overwrite ossec.conf in place (cat >), not mv — mv changes the inode and can
        break perms/hardlinks; a root:root conf breaks the manager."""
        for p in (INSTALL, UNINSTALL):
            t = _text(p)
            assert 'cat "$TMP_CONF" > "$OSSEC_CONF"' in t, p.name
            for line in t.splitlines():  # never mv onto ossec.conf
                assert not ('mv ' in line and 'OSSEC_CONF' in line), f'{p.name}: {line}'

    def test_ossec_conf_owner_and_mode_are_left_alone(self):
        """An in-place write keeps both, so nothing may set them to a fixed value: an admin can have
        made the file tighter than the stock 660. TestInstall checks the mode and the inode."""
        for p in (INSTALL, UNINSTALL):
            for line in _text(p).splitlines():
                assert not ('"$OSSEC_CONF"' in line and ('chown' in line or 'chmod' in line)), line

    def test_shared_part_is_identical(self):
        """Both scripts carry the same TLS, marker and backup code, so each still works alone."""
        begin, end = '# ==== shared by install.sh and uninstall.sh: begin', 'uninstall.sh: end ===='
        parts = [_text(p).split(begin, 1)[1].split(end, 1)[0] for p in (INSTALL, UNINSTALL)]
        assert parts[0] == parts[1]
        assert 'idx_curl()' in parts[0] and 'check_markers()' in parts[0]

    def test_template_put_before_manager_mutation(self):
        """Ordering: the template PUT (section 0) must precede the file/ossec.conf writes
        so an unreachable indexer aborts before the manager is touched."""
        t = _text(INSTALL)
        put_pos = t.index('_template/whisper')
        cp_pos = t.index('installing integration script')
        assert put_pos < cp_pos

    def test_loop_guard_lists_all_emitted_groups(self):
        """The --group loop-guard must reject every group the enrichment rules carry."""
        root = ET.parse(INSTALL.parent / 'whisper_rules.xml').getroot()
        emitted = root.get('name') + ''.join(g.text for g in root.iter('group') if g is not root)
        guard = next(line for line in _text(INSTALL).splitlines() if line.startswith('EMITTED_GROUPS='))
        guarded = set(guard.split('"')[1].split())
        assert {g for g in emitted.split(',') if g} <= guarded

    def test_dev_precondition_covers_test_rule(self):
        """--dev copies whisper_test_rules.xml, so it must be added to the existence
        precondition (else a missing file slips through to an ossec.conf patch)."""
        t = _text(INSTALL)
        assert 'REQUIRED="$REQUIRED whisper_test_rules.xml"' in t

    def test_refresh_index_requires_dev(self):
        assert '--refresh-index requires --dev' in _text(INSTALL)

    def test_api_key_file_option(self):
        """--api-key-file (#42) installs the key FROM A FILE — never on argv — into the key
        file at 640 root:wazuh, and rejects an empty/placeholder file."""
        t = _text(INSTALL)
        assert '--api-key-file' in t and 'API_KEY_FILE_ARG' in t
        # the mode and content of the installed file: TestInstall.test_api_key_file_is_installed
        assert 'empty or holds the placeholder' in t
        # the key content must come from the FILE, not a bare argv value (no `--api-key)` handler)
        assert '--api-key)' not in t

    def test_required_includes_shared_module_and_cli(self):
        """The connector ImportErrors without whisper_client.py, and the on-demand CLI (#33)
        must ship too — install.sh copies an explicit list, so both must be in REQUIRED and the
        cp block (else a runtime ImportError / missing tool on the manager)."""
        t = _text(INSTALL)
        for f in ('whisper_client.py', 'whisper-investigate', 'whisper-investigate.py'):
            assert 'REQUIRED=' in t and f in t.split('REQUIRED=', 1)[1].split('\n', 1)[0], f
            assert f in t  # also copied/chowned
        # uninstall removes them
        u = _text(UNINSTALL)
        for f in ('whisper_client.py', 'whisper-investigate', 'whisper-investigate.py'):
            assert f in u, f


WAZUH5_DOC_URL = 'https://github.com/whisper-sec/whisper-wazuh/blob/main/docs/wazuh-5.md'


class TestWazuh5Detection:
    """#69: a 5.x manager is refused with a message that says so, before anything is changed."""

    @staticmethod
    def _executable(path):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('#!/bin/sh\nexit 0\n')
        path.chmod(0o755)

    @staticmethod
    def _run(tmp_path, *, as_root=False):
        """Run install.sh against the fake layout. `id` can be faked, so the root-only checks are
        reachable; `curl` always is, so a regression cannot reach a real indexer."""
        bindir = tmp_path / 'fakebin'
        bindir.mkdir()
        curl_log = tmp_path / 'curl-called'
        (bindir / 'curl').write_text(f'#!/bin/sh\n: > "{curl_log}"\nexit 7\n')
        (bindir / 'curl').chmod(0o755)
        if as_root:
            (bindir / 'id').write_text('#!/bin/sh\necho 0\n')
            (bindir / 'id').chmod(0o755)
        env = {
            **os.environ,
            'PATH': f'{bindir}:{os.environ["PATH"]}',
            'WAZUH_PATH': str(tmp_path / 'ossec'),
            'WAZUH5_PATH': str(tmp_path / 'wazuh-manager'),
        }
        r = subprocess.run(['sh', str(INSTALL)], capture_output=True, text=True, env=env, timeout=30)
        return r, curl_log.exists()

    @pytest.mark.parametrize('with_wazuh_control', [False, True])
    def test_refuses_a_5x_manager(self, tmp_path, with_wazuh_control):
        self._executable(tmp_path / 'wazuh-manager' / 'bin' / 'wazuh-manager-control')
        if with_wazuh_control:  # a 5.x agent on the same host
            self._executable(tmp_path / 'ossec' / 'bin' / 'wazuh-control')
            (tmp_path / 'ossec' / 'etc').mkdir()
            (tmp_path / 'ossec' / 'etc' / 'ossec.conf').write_text('<ossec_config>\n</ossec_config>\n')
        before = sorted(tmp_path.rglob('*'))

        r, curl_called = self._run(tmp_path, as_root=True)

        assert r.returncode == 1
        assert 'Wazuh 5.x' in r.stderr
        assert 'Wazuh 4.x only' in r.stderr
        assert WAZUH5_DOC_URL in r.stderr
        assert 'wazuh-control not found' not in r.stderr
        assert not curl_called
        assert [p for p in sorted(tmp_path.rglob('*')) if 'fakebin' not in p.parts] == before

    def test_5x_message_comes_before_the_root_check(self, tmp_path):
        self._executable(tmp_path / 'wazuh-manager' / 'bin' / 'wazuh-manager-control')
        r, _ = self._run(tmp_path)
        assert r.returncode == 1
        assert 'Wazuh 5.x' in r.stderr
        assert 'must run as root' not in r.stderr

    def test_neither_layout_keeps_the_wazuh_control_message(self, tmp_path):
        r, curl_called = self._run(tmp_path, as_root=True)
        assert r.returncode == 1
        assert f'wazuh-control not found under {tmp_path / "ossec"}' in r.stderr
        assert 'Wazuh 5.x' not in r.stderr
        assert not curl_called


# --- running the scripts against a fake manager ------------------------------------------------

BLOCK = """  <!-- whisper-integration:begin (managed by install.sh - do not edit inside) -->
  <integration>
    <name>custom-whisper</name>
    <group>sshd</group>
    <alert_format>json</alert_format>
  </integration>
  <!-- whisper-integration:end -->
"""
STOCK_CONF = """<ossec_config>
  <global>
    <jsonout_output>yes</jsonout_output>
  </global>
  <indexer>
    <enabled>yes</enabled>
    <ssl>
      <certificate_authorities>
        <ca>/nonexistent/root-ca.pem</ca>
      </certificate_authorities>
    </ssl>
  </indexer>
</ossec_config>

<ossec_config>
  <localfile>
    <location>/var/log/syslog</location>
  </localfile>
</ossec_config>
"""
INTEGRATIONS = {
    'custom-whisper': 0o750,
    'custom-whisper.py': 0o750,
    'whisper-investigate': 0o750,
    'whisper-investigate.py': 0o750,
    'whisper_client.py': 0o640,
}


def _write_script(path, body):
    path.write_text('#!/bin/sh\n' + body + '\n')
    path.chmod(0o755)


@pytest.fixture(scope='session')
def stubs(tmp_path_factory):
    """The commands that need root or a manager, for FakeManager. Written once for all tests: macOS
    checks every new executable, which takes longer than the scripts themselves. FAKE is the
    directory of the test."""
    bindir = tmp_path_factory.mktemp('stubs')
    _write_script(bindir / 'id', 'echo 0')
    _write_script(bindir / 'sleep', 'exit 0')
    _write_script(bindir / 'manager-python', f'exec "{sys.executable}" "$@"')
    _write_script(bindir / 'chown', 'echo "chown $*" >> "$FAKE/calls"')
    # Like the real one, it empties tmp/ when it starts the manager.
    _write_script(
        bindir / 'wazuh-control',
        """
        if [ "$1" = info ]; then cat "$FAKE/version"; exit; fi
        echo "wazuh-control $1" >> "$FAKE/calls"
        cp "$WAZUH_PATH/etc/ossec.conf" "$FAKE/conf-at-restart"
        ls "$WAZUH_PATH/etc/rules" > "$FAKE/rules-at-restart"
        [ -n "${TMP_SURVIVES:-}" ] || rm -rf "$WAZUH_PATH"/tmp/*
        [ -z "${RESTART_SIGNAL:-}" ] || kill -s "$RESTART_SIGNAL" $PPID
        [ -z "${RESTART_FAILS:-}" ] || exit 1
        grep -q '<name>custom-whisper</name>' "$WAZUH_PATH/etc/ossec.conf" \\
            && echo "Enabling integration for: 'custom-whisper'." >> "$WAZUH_PATH/logs/ossec.log"
        exit 0
        """,
    )
    _write_script(
        bindir / 'curl',
        """
        if [ -n "${REAL_CURL:-}" ]; then exec "$REAL_CURL" "$@"; fi
        echo "curl $*" >> "$FAKE/calls"
        cat > "$FAKE/curl-config"
        [ -z "${CURL_EXIT:-}" ] || exit "$CURL_EXIT"
        case "$*" in *http_code*) printf '%s' "${CURL_CODE:-200}" ;; esac
        """,
    )
    if subprocess.run(['stat', '-c', '%a', '/'], capture_output=True).returncode:  # BSD, macOS
        _write_script(
            bindir / 'stat',
            """
            [ "$1" = -L ] && { follow=-L; shift; }
            case "$2" in %u:%g:%a) f=%u:%g:%Lp ;; %U:%G) f=%Su:%Sg ;; *) exit 64 ;; esac
            exec /usr/bin/stat ${follow:-} -f "$f" "$3"
            """,
        )
        _write_script(bindir / 'mv', '[ "$1" = -fT ] || exec /bin/mv "$@"; shift; exec /bin/mv -fh "$@"')
    return bindir


class FakeManager:
    """A WAZUH_PATH in a temporary directory. Apart from the stubs, the scripts call the real tools."""

    def __init__(self, tmp_path, stubs):
        self.tmp = tmp_path
        self.root = tmp_path / 'ossec'
        self.conf = self.root / 'etc' / 'ossec.conf'
        self.stubs = stubs
        self.filebeat = tmp_path / 'filebeat.yml'
        self.env = {}
        for d in ('bin', 'etc/rules', 'integrations', 'logs', 'var', 'tmp'):
            (self.root / d).mkdir(parents=True)
        self.conf.write_text(STOCK_CONF)
        self.conf.chmod(0o660)
        (self.root / 'logs' / 'ossec.log').write_text('')
        (self.root / 'bin' / 'wazuh-control').symlink_to(stubs / 'wazuh-control')
        python = self.root / 'framework' / 'python' / 'bin' / 'python3'
        python.parent.mkdir(parents=True)
        python.symlink_to(stubs / 'manager-python')
        (tmp_path / 'version').write_text('v4.14.12\n')

    def run(self, script, *args, **env):
        clean = {k: v for k, v in os.environ.items() if not k.startswith(('INDEXER_', 'SSL_CERT'))}
        full = {
            **clean,
            'PATH': f'{self.stubs}:{os.environ["PATH"]}',
            'FAKE': str(self.tmp),
            'WAZUH_PATH': str(self.root),
            'WAZUH5_PATH': str(self.tmp / 'wazuh-manager'),
            'FILEBEAT_YML': str(self.filebeat),
            **self.env,
            **env,
        }
        command = ['sh', str(script), *map(str, args)]
        return subprocess.run(command, capture_output=True, text=True, env=full, timeout=60)

    def install(self, *args, **env):
        return self.run(INSTALL, *args, **env)

    def uninstall(self, *args, **env):
        return self.run(UNINSTALL, *args, **env)

    def calls(self, prefix=''):
        path = self.tmp / 'calls'
        lines = path.read_text().splitlines() if path.exists() else []
        return [line for line in lines if line.startswith(prefix)]

    def forget_calls(self):
        (self.tmp / 'calls').unlink(missing_ok=True)

    def snapshot(self):
        """Every path with its type, inode, mode and content: equal only if nothing was touched."""
        found = {}
        for p in sorted(self.root.rglob('*')):
            st = p.lstat()
            content = os.readlink(p) if p.is_symlink() else p.read_bytes() if p.is_file() else ''
            found[str(p.relative_to(self.root))] = (stat.S_IFMT(st.st_mode), st.st_ino, st.st_mode, content)
        return found

    def backups(self):
        return sorted((self.root / 'var' / 'whisper-backup').glob('ossec.conf.pre-whisper.*'))


@pytest.fixture()
def manager(tmp_path, stubs):
    return FakeManager(tmp_path, stubs)


def _mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def _assert_refused(manager, before, r):
    """The script stopped before it changed anything, and cleaned up after itself."""
    assert r.returncode == 1, r.stdout + r.stderr
    assert manager.snapshot() == before
    assert not manager.calls('wazuh-control')


class TestInstall:
    def test_fresh_install(self, manager):
        r = manager.install('--skip-template')
        assert r.returncode == 0, r.stderr
        for name, mode in INTEGRATIONS.items():
            installed = manager.root / 'integrations' / name
            assert installed.read_bytes() == (WHISPER / name).read_bytes()
            assert _mode(installed) == mode, name
        assert _mode(manager.root / 'etc' / 'rules' / 'whisper_rules.xml') == 0o660
        assert _mode(manager.root / 'etc' / 'whisper.key') == 0o640
        assert _mode(manager.root / 'var' / 'whisper') == 0o770
        # the block goes before the first closing tag, and nothing else in the file changes
        expected = STOCK_CONF.replace('</ossec_config>', BLOCK + '</ossec_config>', 1)
        assert manager.conf.read_text() == expected
        assert not (manager.root / 'integrations' / 'whisper-logs').exists()

    def test_backup_goes_to_a_root_only_directory(self, manager):
        assert manager.install('--skip-template').returncode == 0
        directory = manager.root / 'var' / 'whisper-backup'
        assert _mode(directory) == 0o700
        assert f'chown -h root:root {directory}' in manager.calls('chown')
        (backup,) = manager.backups()
        assert backup.read_text() == STOCK_CONF
        assert not list((manager.root / 'etc').glob('ossec.conf.*'))

    @pytest.mark.parametrize('mode', [0o660, 0o640])
    def test_ossec_conf_keeps_its_inode_and_mode(self, manager, mode):
        manager.conf.chmod(mode)
        inode = manager.conf.stat().st_ino
        for run in (manager.install, manager.uninstall):
            assert run('--skip-template').returncode == 0
            assert (manager.conf.stat().st_ino, _mode(manager.conf)) == (inode, mode)
            assert not [c for c in manager.calls('chown') if c.endswith(str(manager.conf))]

    def test_second_install_leaves_identical_files_alone(self, manager):
        """A file that is mounted on its own cannot be replaced, so an identical one is not."""
        assert manager.install('--skip-template', '--dev').returncode == 0
        before = manager.snapshot()
        assert manager.install('--skip-template', '--dev').returncode == 0
        after = manager.snapshot()
        for name in before:
            if 'whisper-backup' not in name and name != 'logs/ossec.log':
                assert after[name] == before[name], name

    @pytest.mark.parametrize(
        'options',
        [
            '<options>{"exclude_domains": ["example.com"], "note": "a\\\\b & \\"c\\""}</options>',
            '<options>{\n  "exclude_domains": ["example.com"]\n}</options>',
        ],
        ids=['one line', 'several lines'],
    )
    def test_second_install_keeps_the_options(self, manager, options):
        """Losing them would send the names that exclude_domains keeps inside."""
        manager.install()
        end = '</alert_format>\n'
        manager.conf.write_text(manager.conf.read_text().replace(end, f'{end}    {options}\n'))
        before = manager.conf.read_text()
        assert options in before
        r = manager.install()
        assert r.returncode == 0, r.stderr
        assert 'keeping the <options>' in r.stdout
        assert manager.conf.read_text() == before

    @pytest.mark.parametrize(
        'options',
        ['{"max_iocs": 5,}', '["example.com"]', '{"exclude_domains": ["https://example.com/"]}'],
    )
    def test_options_the_connector_refuses_stop_the_install(self, manager, options):
        """The connector would stop on every alert, after an install that reported success."""
        manager.install()
        manager.forget_calls()
        end = '</alert_format>\n'
        text = manager.conf.read_text().replace(end, f'{end}    <options>{options}</options>\n')
        manager.conf.write_text(text)
        before = manager.snapshot()
        r = manager.install()
        _assert_refused(manager, before, r)
        assert 'cannot use the <options>' in r.stderr
        assert 'Traceback' not in r.stderr

    def test_the_last_of_two_options_counts(self, manager):
        manager.install()
        end = '</alert_format>\n'
        lines = '    <options>{broken</options>\n    <options>{"max_iocs": 5}</options>\n'
        manager.conf.write_text(manager.conf.read_text().replace(end, end + lines))
        assert manager.install().returncode == 0
        assert lines in manager.conf.read_text()

    def test_options_in_a_comment_stay_off(self, manager):
        manager.install()
        end = '</alert_format>\n'
        note = '    <!-- <options>{"max_iocs": 1}</options> -->\n'
        manager.conf.write_text(manager.conf.read_text().replace(end, end + note))
        assert manager.install().returncode == 0
        assert '<options>' not in manager.conf.read_text()

    def test_identical_files_are_recognised_without_cmp(self, manager, tmp_path):
        """wazuh-manager:4.14.5 has no cmp."""
        tools = 'awk basename cat chmod cp date dirname find grep head mkdir mktemp mv rm rmdir sed sh'
        tools += ' sha256sum stat tail tr wc'
        if shutil.which('sha256sum') is None:
            pytest.skip('needs sha256sum')
        only = tmp_path / 'only'
        only.mkdir()
        for tool in tools.split():
            (only / tool).symlink_to(shutil.which(tool))
        path = f'{manager.stubs}:{only}'
        assert manager.install('--skip-template', PATH=path).returncode == 0
        key = manager.root / 'etc' / 'whisper.key'
        changed = manager.root / 'integrations' / 'custom-whisper'
        changed.write_text('older version')
        inodes = key.stat().st_ino, changed.stat().st_ino
        assert manager.install('--skip-template', PATH=path).returncode == 0
        assert key.stat().st_ino == inodes[0]
        assert changed.read_bytes() == (WHISPER / 'custom-whisper').read_bytes()

    def test_upgrade_replaces_changed_files_and_modes(self, manager):
        assert manager.install('--skip-template').returncode == 0
        script = manager.root / 'integrations' / 'custom-whisper.py'
        script.write_text('older version')
        rules = manager.root / 'etc' / 'rules' / 'whisper_rules.xml'
        rules.chmod(0o666)
        assert manager.install('--skip-template').returncode == 0
        assert script.read_bytes() == (WHISPER / 'custom-whisper.py').read_bytes()
        assert _mode(script) == 0o750
        assert _mode(rules) == 0o660

    def test_api_key_file_is_installed(self, manager, tmp_path):
        source = tmp_path / 'my-key'
        source.write_text('  k-1234 \nsecond line\n')
        r = manager.install('--skip-template', '--api-key-file', source)
        key = manager.root / 'etc' / 'whisper.key'
        assert r.returncode == 0, r.stderr
        assert key.read_text() == 'k-1234\n'
        assert _mode(key) == 0o640
        assert 'k-1234' not in r.stdout + r.stderr
        # a run without the option keeps the key and corrects the mode
        key.chmod(0o644)
        assert manager.install('--skip-template').returncode == 0
        assert (key.read_text(), _mode(key)) == ('k-1234\n', 0o640)

    def test_files_are_prepared_with_their_owner_in_a_private_directory(self, manager):
        """Owner and mode are set before the move, on files that only root can reach."""
        assert manager.install('--skip-template', '--dev').returncode == 0
        prepared = [c for c in manager.calls('chown') if c.startswith('chown root:wazuh')]
        assert len(prepared) == len(INTEGRATIONS) + 3  # two rule files and the key
        for call in prepared:
            assert f'{manager.root}/tmp/whisper.' in call

    @pytest.mark.parametrize('script', [INSTALL, UNINSTALL])
    def test_nothing_is_left_in_tmp(self, manager, script):
        assert manager.install('--skip-template').returncode == 0
        r = manager.run(script, '--skip-template', RESTART_FAILS='1', TMP_SURVIVES='1')
        assert r.returncode == 1
        assert list((manager.root / 'tmp').iterdir()) == []

    @pytest.mark.parametrize(
        'version, noted',
        [
            ('v4.9.2', True),
            ('v4.14.5', True),
            ('v4.14.11', True),
            ('v4.14.12', False),
            ('v4.15.0', False),
            ('', False),
        ],
    )
    def test_note_on_an_old_manager(self, manager, version, noted):
        (manager.tmp / 'version').write_text(version + '\n')
        r = manager.install('--skip-template')
        assert r.returncode == 0  # a note, never a stop
        assert ('4.14.12 or later is recommended' in r.stdout) is noted
        assert ('CVE-2026-74034' in r.stdout) is noted

    def test_an_option_without_its_value_is_named(self, manager):
        for script, option in ((INSTALL, '--group'), (UNINSTALL, '--indexer-ca')):
            r = manager.run(script, option)
            assert r.returncode == 1
            assert f'{option} needs a value' in r.stderr


class TestSymlinks:
    """Most directories below WAZUH_PATH can be written by the wazuh user, and the scripts run as
    root: a link at a destination stops them before anything is changed."""

    DESTINATIONS = [
        'etc/ossec.conf',
        'etc/whisper.key',
        'etc/rules',
        'etc/rules/whisper_rules.xml',
        'etc/rules/whisper_test_rules.xml',
        'var/whisper',
        'var/whisper-backup',
        *(f'integrations/{name}' for name in INTEGRATIONS),
    ]

    @staticmethod
    def _link(manager, name):
        """Replace a destination by a link to something with the same content outside WAZUH_PATH."""
        path = manager.root / name
        target = manager.tmp / 'outside'
        if path.exists():
            shutil.move(path, target)
        elif name.startswith('var/'):
            target.mkdir()
        else:
            target.write_text('not ours')
        path.symlink_to(target)
        if os.geteuid() == 0:  # a link that root made to the rules directory is accepted
            os.lchown(path, 1000, 1000)
        return target

    @staticmethod
    def _state(target):
        content = sorted(p.name for p in target.iterdir()) if target.is_dir() else target.read_bytes()
        return _mode(target), target.stat().st_ino, content

    @pytest.mark.parametrize('name', DESTINATIONS)
    def test_install_refuses(self, manager, name):
        target = self._link(manager, name)
        before, outside = manager.snapshot(), self._state(target)
        r = manager.install('--dev')
        _assert_refused(manager, before, r)
        assert f'{manager.root / name} is a symbolic link. Nothing was changed' in r.stderr
        assert self._state(target) == outside
        assert manager.calls() == []  # the indexer was not asked either

    @pytest.mark.parametrize('name', ['etc/ossec.conf', 'etc/rules', 'var/whisper-backup'])
    def test_uninstall_refuses(self, manager, name):
        assert manager.install('--skip-template').returncode == 0
        manager.forget_calls()
        target = self._link(manager, name)
        before, outside = manager.snapshot(), self._state(target)
        r = manager.uninstall()
        _assert_refused(manager, before, r)
        assert 'is a symbolic link' in r.stderr
        assert self._state(target) == outside
        assert manager.calls() == []

    def test_a_directory_in_place_of_a_file_is_refused(self, manager):
        (manager.root / 'integrations' / 'custom-whisper').mkdir()
        before = manager.snapshot()
        r = manager.install('--skip-template')
        _assert_refused(manager, before, r)
        assert 'is not a regular file' in r.stderr


class TestMarkers:
    INSTALLED = STOCK_CONF.replace('</ossec_config>', BLOCK + '</ossec_config>', 1)
    BEGIN = '<!-- whisper-integration:begin (managed by install.sh - do not edit inside) -->'
    END = '<!-- whisper-integration:end -->'
    LOGS_BEGIN, LOGS_END = '<!-- whisper-logs:begin -->', '<!-- whisper-logs:end -->'
    BROKEN = {
        'no end': INSTALLED.replace(END, ''),
        'no begin': INSTALLED.replace(BEGIN, ''),
        'two begins': INSTALLED.replace(BEGIN, f'{BEGIN}\n{BEGIN}'),
        'two ends': INSTALLED.replace(END, f'{END}\n{END}'),
        'two blocks': INSTALLED.replace(BLOCK, BLOCK + BLOCK),
        'wrong order': INSTALLED.replace(BEGIN, '@').replace(END, BEGIN).replace('@', END),
        'on one line': INSTALLED.replace(f'{BEGIN}\n', f'{BEGIN} {END}\n').replace(f'  {END}\n', ''),
        'logs block without end': INSTALLED.replace(BLOCK, f'{BLOCK}{LOGS_BEGIN}\n'),
        'logs block without begin': INSTALLED.replace(BLOCK, f'{BLOCK}{LOGS_END}\n'),
        'interleaved': INSTALLED.replace(BEGIN, f'{BEGIN}\n{LOGS_BEGIN}') + f'{LOGS_END}\n',
    }

    @pytest.mark.parametrize('script', [INSTALL, UNINSTALL], ids=lambda p: p.name)
    @pytest.mark.parametrize('case', BROKEN)
    def test_broken_markers_stop_the_script(self, manager, script, case):
        assert self.BROKEN[case] != self.INSTALLED
        manager.conf.write_text(self.BROKEN[case])
        before = manager.snapshot()
        r = manager.run(script)
        _assert_refused(manager, before, r)
        assert 'marker comments' in r.stderr and 'Nothing was changed' in r.stderr
        assert not manager.calls('curl')

    @pytest.mark.parametrize('script', [INSTALL, UNINSTALL], ids=lambda p: p.name)
    def test_a_closing_tag_on_a_marker_line_stops_the_script(self, manager, script):
        shared = f'</ossec_config> {self.END}\n'
        conf = self.INSTALLED.replace(f'  {self.END}\n</ossec_config>\n', shared)
        assert shared in conf and conf.count('</ossec_config>') == 2
        manager.conf.write_text(conf)
        before = manager.snapshot()
        r = manager.run(script)
        _assert_refused(manager, before, r)
        assert 'would lose a closing </ossec_config> line' in r.stderr
        assert not manager.calls('curl')


class TestRollback:
    @pytest.fixture()
    def installed(self, manager):
        assert manager.install('--skip-template', '--dev').returncode == 0
        manager.forget_calls()
        return manager

    @staticmethod
    def _files(manager):
        """The manager as it was before the run, apart from the new backup and the log."""
        ignored = ('var/whisper-backup', 'logs/ossec.log', 'tmp')
        return {k: v for k, v in manager.snapshot().items() if not k.startswith(ignored)}

    @pytest.mark.parametrize('script', [INSTALL, UNINSTALL], ids=lambda p: p.name)
    @pytest.mark.parametrize(
        'env', [{'RESTART_FAILS': '1'}, {'RESTART_SIGNAL': 'TERM'}, {'RESTART_SIGNAL': 'HUP'}], ids=str
    )
    def test_failed_restart_or_signal(self, installed, script, env):
        """The restart is reached with the new file in place, and the old one comes back."""
        conf, before = installed.conf.read_text(), self._files(installed)
        args = ['--skip-template'] + (['--dev', '--group', 'web'] if script == INSTALL else [])
        r = installed.run(script, *args, **env)
        assert r.returncode == 1
        assert installed.calls('wazuh-control') == ['wazuh-control restart']
        assert (installed.tmp / 'conf-at-restart').read_text() != conf
        assert self._files(installed) == before
        assert 'rolling back ossec.conf from' in r.stderr
        assert 'install complete' not in r.stdout and 'removed and' not in r.stdout
        assert list((installed.root / 'tmp').iterdir()) == []
        assert not list((installed.root / 'var' / 'whisper-backup').glob('removed-rules.*'))

    def test_uninstall_backs_up_first(self, installed):
        conf = installed.conf.read_text()
        kept = installed.backups()
        assert installed.uninstall('--skip-template').returncode == 0
        (backup,) = set(installed.backups()) - set(kept)
        assert backup.read_text() == conf


class TestUninstall:
    @pytest.fixture()
    def installed(self, manager):
        assert manager.install('--skip-template', '--dev').returncode == 0
        manager.forget_calls()
        return manager

    def test_removes_what_install_added(self, installed):
        r = installed.uninstall('--skip-template')
        assert r.returncode == 0, r.stderr
        assert installed.conf.read_text() == STOCK_CONF
        assert list((installed.root / 'integrations').iterdir()) == []
        assert list((installed.root / 'etc' / 'rules').iterdir()) == []
        assert (installed.tmp / 'rules-at-restart').read_text() == ''  # gone before the restart
        assert (installed.root / 'etc' / 'whisper.key').exists()
        assert list((installed.root / 'tmp').iterdir()) == []
        assert not list((installed.root / 'var' / 'whisper-backup').glob('removed-rules.*'))

    def test_second_uninstall_changes_nothing(self, installed):
        assert installed.uninstall('--skip-template').returncode == 0
        before = installed.snapshot()
        r = installed.uninstall('--skip-template')
        assert r.returncode == 0
        assert 'nothing to remove there' in r.stdout
        assert installed.snapshot() == before

    def test_template_is_removed(self, installed):
        r = installed.uninstall()
        assert r.returncode == 0
        assert 'https://localhost:9200/_template/whisper' in installed.calls('curl')[-1]
        assert '-XDELETE' in installed.calls('curl')[-1]
        assert 'WARNING' not in r.stderr

    def test_refused_template_removal_is_reported(self, installed):
        r = installed.uninstall(CURL_CODE='401')
        assert r.returncode == 0
        assert 'could not remove the template (HTTP 401)' in r.stderr

    def test_unreachable_indexer_does_not_block_the_uninstall(self, installed):
        r = installed.uninstall(CURL_EXIT='7')
        assert r.returncode == 0
        assert 'indexer unreachable' in r.stderr
        assert installed.conf.read_text() == STOCK_CONF


REMOTE = 'https://indexer.example:9200'


class TestIndexerTls:
    """What the scripts ask curl to do. TestIndexerWithRealCurl shows that curl does it."""

    @pytest.fixture()
    def ca(self, tmp_path):
        def make(name):
            path = tmp_path / name
            path.write_text('pem')
            return path

        return make

    @staticmethod
    def _curl(manager, *args, **env):
        r = manager.install('--indexer-url', REMOTE, *args, **env)
        assert r.returncode == 0, r.stderr
        return manager.calls('curl')[-1].split()

    def test_remote_indexer_is_verified_with_the_system_store(self, manager):
        words = self._curl(manager)
        assert '-k' not in words and '--cacert' not in words

    @pytest.mark.parametrize('script', [INSTALL, UNINSTALL], ids=lambda p: p.name)
    @pytest.mark.parametrize('url', ['https://localhost:9200', 'https://127.0.0.1:9200/', 'https://[::1]'])
    def test_loopback_is_not_verified(self, manager, script, url):
        assert manager.run(script, '--indexer-url', url).returncode == 0
        assert all('-k' in call.split() for call in manager.calls('curl'))
        assert manager.calls('curl')

    @pytest.mark.parametrize('url', ['https://127.0.0.1.example', 'https://localhost.example:9200'])
    def test_a_name_that_only_looks_like_loopback_is_verified(self, manager, url):
        assert manager.install('--indexer-url', url).returncode == 0
        assert '-k' not in manager.calls('curl')[-1].split()

    def test_order_of_the_ca_files(self, manager, ca):
        """--indexer-ca, the environment, filebeat.yml, ossec.conf: the first file that exists."""
        flag, env, filebeat, ossec = (ca(n) for n in ('flag.pem', 'env.pem', 'filebeat.pem', 'ossec.pem'))
        manager.conf.write_text(STOCK_CONF.replace('/nonexistent/root-ca.pem', str(ossec)))
        manager.filebeat.write_text(f'output.elasticsearch:\n  ssl.certificate_authorities: {filebeat}\n')
        sources = {'SSL_CERTIFICATE_AUTHORITIES': str(env)}
        assert f'--cacert {flag}' in ' '.join(self._curl(manager, '--indexer-ca', flag, **sources))
        for path in (env, filebeat, ossec):
            assert f'--cacert {path} ' in ' '.join(self._curl(manager, **sources))
            path.unlink()
        assert '--cacert' not in self._curl(manager, **sources)

    @pytest.mark.parametrize(
        'text',
        [
            "output.elasticsearch:\n  ssl.certificate_authorities: ['CA']\n",
            'output.elasticsearch:\n  ssl.certificate_authorities: ["/nonexistent/a.pem", "CA"] # both\n',
            'output.elasticsearch:\n  ssl.certificate_authorities: [ /nonexistent/a.pem, CA ]\n',
            'output.elasticsearch:\n  ssl.certificate_authorities: [\n    # old one\n    "CA",\n  ]\n',
            'output.elasticsearch:\n  ssl.certificate_authorities:\n    - CA\n  username: x\n',
            "output.elasticsearch:\n  ssl.certificate_authorities:\n  # - /x\n  - 'CA'   # current\n",
            'output.elasticsearch.ssl.certificate_authorities:\n  - CA\n',
            'output:\n  elasticsearch:\n    ssl:\n      certificate_authorities: ["CA"]\n',
            'output.elasticsearch:\r\n  ssl.certificate_authorities: CA\r\n',
        ],
    )
    def test_ca_in_filebeat_yml(self, manager, ca, text):
        path = ca('root ca.pem' if '"CA"' in text else 'root-ca.pem')
        manager.filebeat.write_bytes(text.replace('CA', str(path)).encode())
        assert f'--cacert {path} ' in ' '.join(self._curl(manager)) + ' '

    @pytest.mark.parametrize(
        'text',
        [
            'output.elasticsearch:\n  #ssl.certificate_authorities: ["CA"]\n',
            'output.elasticsearch:\n  ssl.certificate_authorities:\n  # - CA\n  ssl.key: CA\n',
            'setup.kibana:\n  ssl.certificate_authorities: ["CA"]\n',
            'output.elasticsearch:\n  ssl.certificate: "CA"\n',
        ],
    )
    def test_other_files_named_in_filebeat_yml_are_not_the_ca(self, manager, ca, text):
        manager.filebeat.write_text(text.replace('CA', str(ca('root-ca.pem'))))
        assert '--cacert' not in self._curl(manager)

    @pytest.mark.parametrize(
        'block, used',
        [
            (
                '<indexer><ssl><certificate_authorities><ca>CA</ca></certificate_authorities></ssl></indexer>',
                1,
            ),
            ('<indexer>\n<ca>/nonexistent</ca>\n<ca>\n  CA\n</ca>\n</indexer>', 1),
            ('<indexer>\n<!-- <ca>CA</ca> -->\n</indexer>', 0),
            ('<!--\n<indexer><ca>CA</ca></indexer>\n-->', 0),
            ('<other><ca>CA</ca></other>', 0),
        ],
    )
    def test_ca_in_ossec_conf(self, manager, ca, block, used):
        path = ca('root-ca.pem')
        manager.conf.write_text(f'<ossec_config>\n{block.replace("CA", str(path))}\n</ossec_config>\n')
        assert (f'--cacert {path}' in ' '.join(self._curl(manager))) is bool(used)

    @pytest.mark.parametrize('script', [INSTALL, UNINSTALL], ids=lambda p: p.name)
    @pytest.mark.parametrize('code', ['60', '51', '77'])
    def test_failed_verification_stops_and_names_the_ways_out(self, manager, script, code):
        manager.conf.write_text(TestMarkers.INSTALLED)
        before = manager.snapshot()
        r = manager.run(script, '--indexer-url', REMOTE, CURL_EXIT=code)
        _assert_refused(manager, before, r)
        for option in ('--indexer-ca', '--skip-template', '--indexer-insecure'):
            assert option in r.stderr
        assert 'Nothing was changed' in r.stderr

    def test_unreachable_indexer_stops_the_install(self, manager):
        before = manager.snapshot()
        r = manager.install(CURL_EXIT='7')
        _assert_refused(manager, before, r)
        assert 'indexer unreachable' in r.stderr and '--skip-template' in r.stderr

    @pytest.mark.parametrize('script', [INSTALL, UNINSTALL], ids=lambda p: p.name)
    def test_insecure_is_an_explicit_choice(self, manager, script):
        r = manager.run(script, '--indexer-url', REMOTE, '--indexer-insecure')
        assert r.returncode == 0
        assert all('-k' in call.split() for call in manager.calls('curl'))
        assert 'WARNING: --indexer-insecure' in r.stderr

    def test_ca_and_insecure_exclude_each_other(self, manager, ca):
        before = manager.snapshot()
        r = manager.install('--indexer-url', REMOTE, '--indexer-insecure', '--indexer-ca', ca('ca.pem'))
        _assert_refused(manager, before, r)

    @pytest.mark.parametrize('script', [INSTALL, UNINSTALL], ids=lambda p: p.name)
    def test_a_missing_ca_file_is_an_error(self, manager, script):
        before = manager.snapshot()
        r = manager.run(script, '--indexer-url', REMOTE, '--indexer-ca', '/nonexistent/ca.pem')
        _assert_refused(manager, before, r)
        assert '/nonexistent/ca.pem not found' in r.stderr

    @pytest.mark.parametrize('script', [INSTALL, UNINSTALL], ids=lambda p: p.name)
    @pytest.mark.parametrize(
        'url',
        [
            'https://bob:s3cret@indexer.example:9200',
            'https://bob:s3cret#1@indexer.example:9200',
            'https://bob:s3cret/1@indexer.example:9200',
            'http://localhost@indexer.example:9200',
            'https://localhost@example',
        ],
    )
    def test_a_credential_in_the_url_is_refused_and_not_printed(self, manager, script, url):
        """curl would use the other credential, and what comes before the @ can look like loopback."""
        before = manager.snapshot()
        r = manager.run(script, '--indexer-url', url, INDEXER_PASSWORD='other')
        _assert_refused(manager, before, r)
        assert 'holds a user or password' in r.stderr
        assert 's3cret' not in r.stdout + r.stderr

    @pytest.mark.parametrize('script', [INSTALL, UNINSTALL], ids=lambda p: p.name)
    def test_a_value_after_an_equals_sign_is_refused_and_not_printed(self, manager, script):
        before = manager.snapshot()
        r = manager.run(script, '--indexer-pass=s3cret')
        _assert_refused(manager, before, r)
        assert '--indexer-pass: give the value after a space' in r.stderr
        assert 's3cret' not in r.stdout + r.stderr

    @pytest.mark.parametrize('script', [INSTALL, UNINSTALL], ids=lambda p: p.name)
    @pytest.mark.parametrize(
        'url',
        [
            'http://indexer.example:9200',
            'HTTP://indexer.example:9200',
            'indexer.example:9200',
            'http://127.0.0.1.example:9200',
        ],
    )
    def test_password_is_never_sent_over_remote_http(self, manager, script, url):
        before = manager.snapshot()
        for args in ([], ['--indexer-insecure']):
            r = manager.run(script, '--indexer-url', url, *args, INDEXER_PASSWORD='s3cret')
            _assert_refused(manager, before, r)
            assert 'refusing to send the indexer password' in r.stderr
        assert not manager.calls('curl')

    @pytest.mark.parametrize(
        'url, password',
        [('http://indexer.example:9200', ''), ('http://LocalHost:9200', 'x'), ('http://[::1]:9200', 'x')],
    )
    def test_http_without_a_password_or_on_loopback_still_works(self, manager, url, password):
        assert manager.install('--indexer-url', url, INDEXER_PASSWORD=password).returncode == 0

    def test_other_schemes_are_refused(self, manager):
        r = manager.install('--indexer-url', 'ftp://localhost:9200')
        assert r.returncode == 1
        assert 'must start with https:// or http://' in r.stderr


class TestIndexerPassword:
    def _config(self, manager):
        return (manager.tmp / 'curl-config').read_text()

    @pytest.mark.parametrize('script', [INSTALL, UNINSTALL], ids=lambda p: p.name)
    def test_password_file(self, manager, tmp_path, script):
        """First line only, spaces kept, and it wins over the other two ways."""
        path = tmp_path / 'password'
        path.write_bytes(b' s3 cret \r\nsecond\n')
        args = ('--indexer-pass', 'argv', '--indexer-pass-file', path)
        r = manager.run(script, *args, INDEXER_PASSWORD='environment')
        assert r.returncode == 0, r.stderr
        assert self._config(manager).rstrip('\n') == 'user = "admin: s3 cret "'
        assert 's3 cret' not in r.stdout + r.stderr + ''.join(manager.calls())

    @pytest.mark.parametrize('content', [None, '', '\nsecond line\n'])
    def test_unusable_password_file(self, manager, tmp_path, content):
        path = tmp_path / 'password'
        if content is not None:
            path.write_text(content)
        before = manager.snapshot()
        r = manager.install('--indexer-pass-file', path)
        _assert_refused(manager, before, r)
        assert '--indexer-pass-file' in r.stderr
        assert not manager.calls('curl')

    @pytest.mark.parametrize('script', [INSTALL, UNINSTALL], ids=lambda p: p.name)
    def test_password_argument_works_with_a_warning(self, manager, script):
        r = manager.run(script, '--indexer-pass', 's3cret')
        assert r.returncode == 0
        assert 'WARNING: --indexer-pass puts the password in the process list' in r.stderr
        assert '--indexer-pass-file' in r.stderr
        assert 's3cret' not in r.stdout + r.stderr
        assert self._config(manager).rstrip('\n') == 'user = "admin:s3cret"'
        assert '--indexer-pass' not in manager.run(script).stderr

    def test_a_line_break_cannot_add_a_curl_option(self, manager):
        r = manager.install(INDEXER_PASSWORD='x"\nurl = "http://elsewhere.example')
        assert r.returncode == 1
        assert 'line break' in r.stderr
        assert not manager.calls('curl')


@pytest.mark.skipif(shutil.which('curl') is None, reason='curl is not installed')
class TestIndexerWithRealCurl:
    """The installed curl against a server on 127.0.0.1."""

    @pytest.fixture()
    def indexer(self, manager):
        manager.env['REAL_CURL'] = shutil.which('curl')

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_PUT(self):
                self.rfile.read(int(self.headers['Content-Length']))
                scheme, _, value = self.headers['Authorization'].partition(' ')
                server.seen.append((self.path, scheme, base64.b64decode(value).decode()))
                self.send_response(200)
                self.send_header('Content-Length', '0')
                self.end_headers()

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        server.seen = []
        thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01})
        thread.start()
        yield server
        server.shutdown()
        thread.join()
        server.server_close()

    @pytest.mark.parametrize('password', ['plain', 'a"b', 'a\\b', '\\', '"\\n#:%s$x` é', "it's"])
    def test_credential_arrives_unchanged(self, manager, indexer, tmp_path, password):
        path = tmp_path / 'password'
        path.write_text(password + '\n', encoding='utf-8')
        url = f'http://127.0.0.1:{indexer.server_port}'
        r = manager.install('--indexer-url', url, '--indexer-user', 'us"er\\', '--indexer-pass-file', path)
        assert r.returncode == 0, r.stderr
        assert indexer.seen == [('/_template/whisper', 'Basic', f'us"er\\:{password}')]

    def test_a_proxy_never_sees_what_is_meant_for_this_host(self, manager, indexer):
        """Port 9 on loopback stands for a proxy that would have to pass the credential on."""
        proxy = 'http://127.0.0.1:9'
        env = {'http_proxy': proxy, 'https_proxy': proxy, 'ALL_PROXY': proxy, 'no_proxy': '', 'NO_PROXY': ''}
        url = f'http://127.0.0.1:{indexer.server_port}'
        r = manager.install('--indexer-url', url, INDEXER_PASSWORD='s3cret', **env)
        assert r.returncode == 0, r.stderr
        assert indexer.seen == [('/_template/whisper', 'Basic', 'admin:s3cret')]

    @pytest.fixture()
    def certificates(self, tmp_path):
        """Two private CAs, and a certificate for localhost from the first one."""
        if shutil.which('openssl') is None:
            pytest.skip('openssl is not installed')

        def openssl(*args):
            subprocess.run(['openssl', *map(str, args)], check=True, capture_output=True)

        new = ('req', '-newkey', 'rsa:2048', '-nodes')
        for name in ('right', 'wrong'):
            files = ('-keyout', tmp_path / f'{name}.key', '-out', tmp_path / f'{name}.pem')
            openssl(*new, '-x509', '-days', '2', '-subj', f'/CN={name} test CA', *files)
        key, csr, pem, ext = (tmp_path / n for n in ('s.key', 's.csr', 's.pem', 's.ext'))
        ext.write_text('subjectAltName=DNS:localhost\n')
        openssl(*new, '-keyout', key, '-out', csr, '-subj', '/CN=localhost')
        ca = ('-CA', tmp_path / 'right.pem', '-CAkey', tmp_path / 'right.key', '-CAcreateserial')
        openssl('x509', '-req', '-in', csr, *ca, '-days', '2', '-extfile', ext, '-out', pem)
        return key, pem

    def test_ca_decides_whether_the_credential_is_sent(self, manager, indexer, certificates, tmp_path):
        """With --indexer-ca an indexer on localhost is verified too, so this needs no other host."""
        key, pem = certificates
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(pem, key)
        indexer.socket = context.wrap_socket(indexer.socket, server_side=True)
        args = ('--indexer-url', f'https://localhost:{indexer.server_port}', '--indexer-ca')
        before = manager.snapshot()

        r = manager.install(*args, tmp_path / 'wrong.pem', INDEXER_PASSWORD='s3cret')
        _assert_refused(manager, before, r)
        assert 'cannot verify the certificate' in r.stderr and '--indexer-insecure' in r.stderr
        assert indexer.seen == []

        r = manager.install(*args, tmp_path / 'right.pem', INDEXER_PASSWORD='s3cret')
        assert r.returncode == 0, r.stderr
        assert indexer.seen == [('/_template/whisper', 'Basic', 'admin:s3cret')]
