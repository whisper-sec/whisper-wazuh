"""#35 — install.sh/uninstall.sh with the --logs block: POSIX-sh clean + symmetric markers."""

# ruff: noqa: F811  (a test that asks for the imported `manager` fixture names it as an argument)

import os
import stat
import subprocess
from pathlib import Path

import pytest
from test_scripts import STOCK_CONF, manager, stubs  # noqa: F401  (two of them are fixtures)

WHISPER = Path(__file__).resolve().parent.parent / 'integrations' / 'whisper'
INSTALL = WHISPER / 'install.sh'
UNINSTALL = WHISPER / 'uninstall.sh'


def _text(p):
    return p.read_text()


class TestSyntaxWithLogsBlock:
    def test_install_parses(self):
        r = subprocess.run(['sh', '-n', str(INSTALL)], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr

    def test_uninstall_parses(self):
        r = subprocess.run(['sh', '-n', str(UNINSTALL)], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr


class TestLogsFlag:
    def test_logs_flag_parsed(self):
        assert '--logs)          LOGS_MODE=1' in _text(INSTALL)

    def test_logs_required_files_gated(self):
        t = _text(INSTALL)
        assert 'whisper-logs whisper-logs.py whisper_agent_rules.xml' in t

    def test_logs_marker_block_managed(self):
        t = _text(INSTALL)
        assert 'whisper-logs:begin' in t and 'whisper-logs:end' in t
        # rendered before the FIRST standalone </ossec_config>, like the enrichment block
        assert 'localfile' in t and 'whisper-agent-activity.json' in t
        assert 'wodle name=\\"command\\"' in t and 'whisper-logs' in t

    def test_logs_block_independent_of_enrichment_block(self):
        """The two managed blocks use distinct markers so one can be removed without the other."""
        t = _text(INSTALL)
        assert 'whisper-integration:begin' in t  # enrichment block untouched
        assert 'whisper-logs:begin' in t  # separate log-source block

    def test_default_install_leaves_enrichment_identical(self):
        """LOGS_MODE defaults to 0 — a plain install installs no log-source pieces."""
        assert 'LOGS_MODE=0' in _text(INSTALL)


class TestUninstallSymmetry:
    def test_removes_logs_marker_block(self):
        t = _text(UNINSTALL)
        assert 'whisper-logs:begin' in t and 'whisper-logs:end' in t
        assert 'marker block survived removal' in t  # verified removal, aborts if it lingers

    def test_removes_logs_files(self):
        t = _text(UNINSTALL)
        assert 'integrations/whisper-logs' in t
        assert 'etc/rules/whisper_agent_rules.xml' in t

    def test_purge_removes_spool_and_cursor(self):
        t = _text(UNINSTALL)
        assert 'logs-cursor' in t
        assert 'whisper-agent-activity.json' in t

    def test_ossec_write_in_place_for_logs_block(self):
        # in-place write preserves the inode (a root:root ossec.conf breaks the manager)
        assert 'cat "$TMP_CONF" > "$OSSEC_CONF"' in _text(UNINSTALL)


class TestNoSecretsOnCmdline:
    def test_no_api_key_literal(self):
        for p in (INSTALL, UNINSTALL):
            t = _text(p)
            assert 'whisper_live_' not in t
            # the key is only ever referenced via the key file / env, never inlined
            assert 'X-API-Key' not in t


STATE_FILES = (
    'var/whisper/dedup.db',
    'var/whisper/dedup.db-wal',
    'var/whisper/dedup.db-shm',
    'var/whisper/logs-cursor',
    'logs/whisper-logs.log',
)


class TestRunWithLogs:
    """Both scripts, run against the fake manager of test_scripts.py."""

    @staticmethod
    def _install(manager, *args):
        r = manager.install('--skip-template', '--logs', *args)
        assert r.returncode == 0, r.stderr
        return r

    @staticmethod
    def _owner(manager):
        """What the scripts see as the owner of logs/: the user who runs the tests."""
        return f'{(manager.root / "logs").owner()}:{(manager.root / "logs").group()}'

    def test_install_and_uninstall(self, manager):
        self._install(manager)
        for name, mode in (
            ('integrations/whisper-logs', 0o750),
            ('integrations/whisper-logs.py', 0o750),
            ('etc/rules/whisper_agent_rules.xml', 0o660),
            ('logs/whisper-agent-activity.json', 0o660),
        ):
            assert stat.S_IMODE((manager.root / name).stat().st_mode) == mode, name
        conf = manager.conf.read_text()
        assert conf.count('whisper-logs:begin') == conf.count('whisper-logs:end') == 1
        assert conf.index('whisper-integration:end') < conf.index('whisper-logs:begin')
        assert conf.index('whisper-logs:end') < conf.index('</ossec_config>')

        r = manager.uninstall('--skip-template')
        assert r.returncode == 0, r.stderr
        assert manager.conf.read_text() == STOCK_CONF
        assert list((manager.root / 'integrations').iterdir()) == []
        assert list((manager.root / 'etc' / 'rules').iterdir()) == []

    def test_second_install_renders_the_same_file(self, manager):
        self._install(manager)
        first = manager.conf.read_text()
        self._install(manager)
        assert manager.conf.read_text() == first

    def test_a_run_without_logs_keeps_the_block_and_says_so(self, manager):
        self._install(manager)
        r = manager.install('--skip-template')
        assert r.returncode == 0
        assert 'Run again with --logs' in r.stdout
        assert manager.conf.read_text().count('whisper-logs:begin') == 1

    @pytest.mark.parametrize('args', [(), ('--logs',)], ids=['plain', 'logs'])
    def test_files_of_the_root_poller_get_the_owner_of_the_logs(self, manager, args):
        """Up to 1.3.0 the poller ran as root and left these files to root."""
        (manager.root / 'var' / 'whisper').mkdir()
        for name in STATE_FILES:
            (manager.root / name).write_text('state')
        assert manager.install('--skip-template', *args).returncode == 0
        calls = manager.calls('chown')
        restart = manager.calls().index('wazuh-control restart')
        for name in STATE_FILES:
            call = f'chown -h {self._owner(manager)} {manager.root / name}'
            assert call in calls
            assert call in manager.calls()[restart:]  # an old poller may have run until then
            assert (manager.root / name).read_text() == 'state'

    def test_owner_repair_skips_links_and_missing_files(self, manager):
        (manager.root / 'var' / 'whisper').mkdir()
        outside = manager.tmp / 'outside'
        outside.write_text('not ours')
        for name in STATE_FILES[:2]:
            (manager.root / name).symlink_to(outside)
        assert manager.install('--skip-template').returncode == 0
        chowned = {call.split()[-1] for call in manager.calls('chown')}
        assert not chowned & {str(manager.root / name) for name in STATE_FILES}

    def test_owner_is_that_of_the_directory_behind_a_link(self, manager):
        """logs/ on a bigger disk: the link itself belongs to the admin who made it."""
        logs = manager.root / 'logs'
        others = [1] if os.geteuid() == 0 else [g for g in os.getgroups() if g != logs.stat().st_gid]
        if not others:
            pytest.skip('needs a user with a second group')
        logs.rename(manager.tmp / 'disk')
        logs.symlink_to(manager.tmp / 'disk')
        os.lchown(logs, -1, others[0])
        self._install(manager)
        spool = logs / 'whisper-agent-activity.json'
        assert f'chown -h {self._owner(manager)} {spool}' in manager.calls('chown')

    def test_existing_spool_is_kept(self, manager):
        """logcollector follows the inode, and the events in it may not be read yet."""
        spool = manager.root / 'logs' / 'whisper-agent-activity.json'
        spool.write_text('{"event": 1}\n')
        inode = spool.stat().st_ino
        self._install(manager)
        assert (spool.stat().st_ino, spool.read_text()) == (inode, '{"event": 1}\n')

    @pytest.mark.parametrize(
        'name',
        [
            'logs/whisper-agent-activity.json',
            'etc/rules/whisper_agent_rules.xml',
            'integrations/whisper-logs',
            'integrations/whisper-logs.py',
        ],
    )
    def test_links_are_refused(self, manager, name):
        outside = manager.tmp / 'outside'
        outside.write_text('not ours')
        outside.chmod(0o600)
        (manager.root / name).symlink_to(outside)
        before = manager.snapshot()
        r = manager.install('--logs')
        assert r.returncode == 1
        assert f'{manager.root / name} is a symbolic link' in r.stderr
        assert manager.snapshot() == before and manager.calls() == []
        assert (outside.read_text(), stat.S_IMODE(outside.stat().st_mode)) == ('not ours', 0o600)

    def test_purge_removes_state_and_rotated_copies(self, manager):
        self._install(manager)
        names = [*STATE_FILES, 'logs/whisper-agent-activity.json.1', 'logs/whisper-logs.log.1']
        for name in names:
            (manager.root / name).write_text('state')
        names += ['etc/whisper.key', 'logs/whisper-agent-activity.json']

        assert manager.uninstall('--skip-template').returncode == 0
        assert all((manager.root / name).exists() for name in names)  # kept for a reinstall

        assert manager.uninstall('--skip-template', '--purge').returncode == 0
        assert [name for name in names if (manager.root / name).exists()] == []
        assert not (manager.root / 'var' / 'whisper').exists()
        assert (manager.root / 'logs' / 'ossec.log').exists()

    def test_uninstall_removes_the_bytecode_of_the_poller(self, manager):
        self._install(manager)
        cache = manager.root / 'integrations' / '__pycache__'
        cache.mkdir()
        for name in ('custom-whisper', 'whisper_client'):
            (cache / f'{name}.cpython-310.pyc').write_text('')
        assert manager.uninstall('--skip-template').returncode == 0
        assert not cache.exists()
