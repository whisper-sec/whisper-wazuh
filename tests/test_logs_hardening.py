"""#36 review follow-up — whisper-logs hardening.

Covers the fixes for the review findings: crash-safety against malformed control-plane
responses (a bad batch must never wedge the poller), the limit-hit telemetry-gap alert,
config resolution, main() exit codes, dedup composite-key distinctness, and identity
auth propagation. Also what the poller may do as root (nothing) and how large its files get.
"""

import json
import os
import stat
from types import SimpleNamespace

import pytest

_COLS = ['ts', 'kind', 'decision', 'qname', 'agent']


def _cfg(tmp_path, **over):
    cfg = {
        'api_url': 'https://graph.whisper.online',
        'api_key': 'k',
        'timeout': 10,
        'retries': 3,
        'sink': 'logcollector',
        'spool': str(tmp_path / 'spool.json'),
        'cursor_path': str(tmp_path / 'whisper' / 'logs-cursor'),
        'limit': 1000,
        'agent': '',
        'kinds': {'dns', 'conn', 'alloc'},
    }
    cfg.update(over)
    return cfg


def _ok(rows, columns=_COLS, op='logs'):
    """An OK outer proxy envelope wrapping a columnar inner result."""
    return [
        {
            'op': op,
            'ok': True,
            'status': 200,
            'result': {'columns': columns, 'rows': rows},
            'error': None,
            'retry_after': None,
        }
    ]


def _err(status, op='logs'):
    return [{'op': op, 'ok': False, 'status': status, 'result': None, 'error': 'boom', 'retry_after': None}]


# --- crash-safety: a malformed batch must degrade, never wedge the poll --------------------
class TestMalformedRowsDoNotCrash:
    def test_non_iterable_rows_skipped(self, wl, router, tmp_path):
        # a null cell-row and a bare scalar must be skipped, the good row survives (no TypeError)
        router.add("op:'logs'", _ok([[100, 'dns', 'allow', 'a.com', None], None, 42]))
        recs = wl.fetch_logs(_cfg(tmp_path), None)
        assert len(recs) == 1 and recs[0]['kind'] == 'dns'

    def test_short_and_long_rows_degrade(self, wl, router, tmp_path):
        router.add("op:'logs'", _ok([[100, 'dns'], [101, 'dns', 'allow', 'b.com', 'a1', 'EXTRA']]))
        recs = wl.fetch_logs(_cfg(tmp_path), None)
        assert recs[0] == {'ts': 100, 'kind': 'dns'}  # short: missing keys, no crash
        assert recs[1]['agent'] == 'a1' and 'EXTRA' not in recs[1].values()  # long: extra dropped

    def test_non_string_column_rejected(self, wl, router, tmp_path):
        router.add("op:'logs'", _ok([[100, 'dns']], columns=[['bad'], 'kind']))
        with pytest.raises(wl.w.WhisperQueryError):
            wl.fetch_logs(_cfg(tmp_path), None)


class TestNonFiniteTs:
    def test_advance_cursor_ignores_nan_inf_bool(self, wl):
        recs = [{'ts': float('nan')}, {'ts': float('inf')}, {'ts': True}, {'ts': 1784002495932}]
        assert wl.advance_cursor(recs) == 1784002495932 + 1  # only the real ts counts

    def test_advance_cursor_all_bad_is_none(self, wl):
        assert wl.advance_cursor([{'ts': float('nan')}, {'ts': True}]) is None

    def test_project_rejects_bool_and_nonfinite_ts(self, wl):
        assert wl.project({'ts': True, 'kind': 'dns'}, {}) is None
        assert wl.project({'ts': float('nan'), 'kind': 'dns'}, {}) is None
        assert wl.project({'ts': float('inf'), 'kind': 'conn'}, {}) is None
        # a real ts still projects
        assert wl.project({'ts': 1784002495932, 'kind': 'alloc', 'agent': 'a1'}, {}) is not None


class TestNonStringAgentId:
    def test_resolve_identity_guards_non_str(self, wl, tmp_path):
        cfg = _cfg(tmp_path)
        assert wl.resolve_identity(cfg, 123, {}) == {}
        assert wl.resolve_identity(cfg, ['x'], {}) == {}
        assert wl.resolve_identity(cfg, '', {}) == {}

    def test_poll_survives_int_agent(self, wl, router, tmp_path):
        router.add("op:'logs'", _ok([[100, 'dns', 'allow', 'a.com', 42]]))  # agent is an int
        assert wl.poll(_cfg(tmp_path)) == 1  # no crash; the row still emits


class TestPerRecordIsolation:
    def test_one_bad_row_does_not_sink_the_batch(self, wl, router, tmp_path, monkeypatch):
        router.add(
            "op:'logs'", _ok([[100, 'dns', 'allow', 'a.com', None], [101, 'dns', 'allow', 'b.com', None]])
        )
        real = wl.project

        def flaky(rec, identity):
            if rec.get('qname') == 'a.com':
                raise ValueError('boom')
            return real(rec, identity)

        monkeypatch.setattr(wl, 'project', flaky)
        assert wl.poll(_cfg(tmp_path)) == 1  # the good row still emits


# --- limit-hit → telemetry-gap alert (no silent loss) --------------------------------------
class TestGapAlert:
    def test_limit_hit_emits_gap_event(self, wl, router, tmp_path):
        router.add(
            "op:'logs'", _ok([[100, 'dns', 'allow', 'a.com', None], [101, 'dns', 'allow', 'b.com', None]])
        )
        cfg = _cfg(tmp_path, limit=2)
        emitted = wl.poll(cfg)
        assert emitted == 2  # the gap alert is NOT counted as an activity event
        spool = (tmp_path / 'spool.json').read_text()
        assert '"kind":"gap"' in spool and '"limit":2' in spool
        assert wl.load_cursor(cfg['cursor_path']) == 101 + 1  # cursor still advances

    def test_no_gap_below_limit(self, wl, router, tmp_path):
        router.add("op:'logs'", _ok([[100, 'dns', 'allow', 'a.com', None]]))
        wl.poll(_cfg(tmp_path, limit=1000))
        assert '"kind":"gap"' not in (tmp_path / 'spool.json').read_text()


# --- cursor loss is loud, not silent -------------------------------------------------------
class TestCursorObservability:
    def test_corrupt_cursor_logs_and_resets(self, wl, tmp_path):
        path = tmp_path / 'whisper' / 'logs-cursor'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('{ this is not json')
        assert wl.load_cursor(str(path)) is None
        assert any('unreadable' in ln for ln in wl._test_log_file.read_text().splitlines())

    def test_missing_cursor_is_silent_first_run(self, wl, tmp_path):
        assert wl.load_cursor(str(tmp_path / 'nope')) is None
        assert not wl._test_log_file.exists() or 'unreadable' not in wl._test_log_file.read_text()


# --- config resolution ---------------------------------------------------------------------
class TestResolveConfig:
    def test_sink_fallback(self, wl):
        cfg = wl.resolve_config(['whisper-logs'], {'WHISPER_API_KEY': 'k', 'WHISPER_LOGS_SINK': 'bogus'})
        assert cfg['sink'] == 'logcollector'

    def test_invalid_agent_rejected_and_logged(self, wl):
        cfg = wl.resolve_config(['whisper-logs'], {'WHISPER_API_KEY': 'k', 'WHISPER_LOGS_AGENT': "a'; DROP"})
        assert cfg['agent'] == ''
        assert any('WHISPER_LOGS_AGENT' in ln for ln in wl._test_log_file.read_text().splitlines())

    def test_kinds_parsing(self, wl):
        good = wl.resolve_config(['x'], {'WHISPER_API_KEY': 'k', 'WHISPER_LOGS_KINDS': 'dns,bogus'})
        assert good['kinds'] == {'dns'}
        junk = wl.resolve_config(['x'], {'WHISPER_API_KEY': 'k', 'WHISPER_LOGS_KINDS': 'junk'})
        assert junk['kinds'] == set(wl.ALL_KINDS)

    def test_limit_clamped(self, wl):
        hi = wl.resolve_config(['x'], {'WHISPER_API_KEY': 'k', 'WHISPER_LOGS_LIMIT': '99999'})
        assert hi['limit'] == wl.MAX_LIMIT  # above the cap → clamped down
        mid = wl.resolve_config(['x'], {'WHISPER_API_KEY': 'k', 'WHISPER_LOGS_LIMIT': '50'})
        assert mid['limit'] == 50  # in range → passthrough
        # non-positive / invalid falls back to the default (never below 1)
        for bad in ('0', '-5', 'nope', ''):
            cfg = wl.resolve_config(['x'], {'WHISPER_API_KEY': 'k', 'WHISPER_LOGS_LIMIT': bad})
            assert cfg['limit'] == wl.DEFAULT_LIMIT and cfg['limit'] >= 1


# --- main() exit-code taxonomy -------------------------------------------------------------
class TestMainExitCodes:
    def test_no_key_returns_2(self, wl):
        assert wl.main(['whisper-logs']) == 2  # wl fixture clears the key + points KEY_FILE at tmp

    def test_auth_returns_8(self, wl, router, monkeypatch):
        monkeypatch.setenv('WHISPER_API_KEY', 'k')
        router.add("op:'logs'", _err(401))
        assert wl.main(['whisper-logs']) == 8

    def test_query_error_returns_1(self, wl, router, monkeypatch):
        monkeypatch.setenv('WHISPER_API_KEY', 'k')
        router.add("op:'logs'", _err(400))
        assert wl.main(['whisper-logs']) == 1

    def test_success_returns_0(self, wl, router, monkeypatch):
        monkeypatch.setenv('WHISPER_API_KEY', 'k')
        router.add("op:'logs'", _ok([[100, 'dns', 'allow', 'a.com', None]]))
        assert wl.main(['whisper-logs']) == 0


# --- dedup composite key + identity auth propagation ---------------------------------------
class TestDedupCompositeKey:
    def test_same_ms_distinct_who_why_are_distinct_keys(self, wl):
        base = {'agent': 'a1', 'ts': 100, 'kind': 'dns'}
        allow = wl.dedup_key({**base, 'qname': 'x.com', 'decision': 'allow'})
        refused = wl.dedup_key({**base, 'qname': 'x.com', 'decision': 'refused'})
        other_q = wl.dedup_key({**base, 'qname': 'y.com', 'decision': 'allow'})
        assert len({allow, refused, other_q}) == 3  # who/why both discriminate

    def test_filter_new_keeps_both_same_ms_events(self, wl):
        a = {'agent': 'a1', 'ts': 100, 'kind': 'dns', 'qname': 'x.com', 'decision': 'allow'}
        b = {'agent': 'a1', 'ts': 100, 'kind': 'dns', 'qname': 'x.com', 'decision': 'refused'}
        fresh, conn = wl.filter_new([a, b])
        try:
            assert len(fresh) == 2  # same ms, different decision → both survive dedup
        finally:
            if conn is not None:
                conn.close()


class TestIdentityAuthPropagation:
    def test_identity_401_aborts_the_poll(self, wl, router, tmp_path):
        router.add("op:'logs'", _ok([[100, 'dns', 'allow', 'a.com', 'a0123456789abcdef']]))
        router.add("op:'identity'", _err(401, op='identity'))
        with pytest.raises(wl.w.WhisperAuthError):
            wl.poll(_cfg(tmp_path))


# --- CALL-arg injection hardening ----------------------------------------------------------
class TestArgSafety:
    def test_unsafe_string_arg_rejected(self, wl):
        with pytest.raises(wl.w.WhisperQueryError):
            wl._args_literal({'agent': "x'; MATCH (n) DETACH DELETE n //"})

    def test_safe_args_render(self, wl):
        out = wl._args_literal({'agent': 'a0123456789abcdef', 'limit': 10, 'from': 5})
        assert "agent:'a0123456789abcdef'" in out and 'limit:10' in out and 'from:5' in out


# --- socket sink: per-event dedup so a mid-batch failure re-delivers only the suffix -------
class TestSocketSink:
    def test_socket_records_per_event(self, wl, router, tmp_path, monkeypatch):
        sent = []
        monkeypatch.setattr(wl.w, 'send_event', lambda payload, loc: sent.append(payload))
        router.add(
            "op:'logs'", _ok([[100, 'dns', 'allow', 'a.com', None], [101, 'dns', 'allow', 'b.com', None]])
        )
        cfg = _cfg(tmp_path, sink='socket')
        assert wl.poll(cfg) == 2 and len(sent) == 2  # the socket branch actually ran
        sent.clear()
        assert wl.poll(cfg) == 0 and sent == []  # both recorded → a re-poll dedups to nothing

    def test_socket_mid_batch_failure_records_prefix(self, wl, router, tmp_path, monkeypatch):
        """Per-event record_seen: a send failure on row 2 leaves row 1 recorded, so recovery
        re-delivers only the un-sent suffix — NOT the whole batch (the old post-loop record did)."""
        sent = []

        def flaky_send(payload, loc):
            sent.append(payload)
            if len(sent) == 2:
                raise RuntimeError('socket down')

        monkeypatch.setattr(wl.w, 'send_event', flaky_send)
        router.add(
            "op:'logs'", _ok([[100, 'dns', 'allow', 'a.com', None], [101, 'dns', 'allow', 'b.com', None]])
        )
        cfg = _cfg(tmp_path, sink='socket')
        with pytest.raises(RuntimeError):
            wl.poll(cfg)  # row 1 sent+recorded, row 2 send raises before its record

        good = []
        monkeypatch.setattr(wl.w, 'send_event', lambda payload, loc: good.append(payload))
        assert wl.poll(cfg) == 1 and len(good) == 1  # only the suffix (row 1 was deduped)


# --- started as root by the command wodle --------------------------------------------------
class TestPrivilegeDrop:
    """No file may be opened before the change of user, and none at all when it fails."""

    @pytest.fixture()
    def as_root(self, wl, monkeypatch):
        """Pretend to be root and record, in order, the change of user and every log line."""
        events = []
        monkeypatch.setattr(wl.os, 'geteuid', lambda: 0)
        monkeypatch.setattr(wl.os, 'setgroups', lambda groups: events.append(('setgroups', groups)))
        monkeypatch.setattr(wl.os, 'setgid', lambda gid: events.append(('setgid', gid)))
        monkeypatch.setattr(wl.os, 'setuid', lambda uid: events.append(('setuid', uid)))
        monkeypatch.setattr(wl.os, 'chown', lambda path, uid, gid: events.append(('chown', path, uid, gid)))
        users = {'wazuh': SimpleNamespace(pw_uid=990, pw_gid=991)}
        monkeypatch.setattr(wl, 'getpwnam', lambda name: users[name])
        monkeypatch.setattr(wl, 'log', lambda msg: events.append('log'))
        return events

    @staticmethod
    def _owned_by(wl, monkeypatch, uid, gid):
        os.mkdir(wl.STATE_DIR)
        real = os.stat

        def fake_stat(path, *args, **kwargs):
            if path == wl.STATE_DIR:
                return SimpleNamespace(st_uid=uid, st_gid=gid)
            return real(path, *args, **kwargs)

        monkeypatch.setattr(wl.os, 'stat', fake_stat)

    def test_continues_as_the_owner_of_the_state_directory(self, wl, as_root, monkeypatch):
        self._owned_by(wl, monkeypatch, 123, 456)
        assert wl.main(['whisper-logs']) == 2  # no key, which it logs
        assert as_root == [('setgroups', []), ('setgid', 456), ('setuid', 123), 'log']

    @pytest.mark.parametrize('uid, gid', [(0, 0), (0, 991), (123, 0)])
    def test_wazuh_user_when_the_directory_belongs_to_root(self, wl, as_root, monkeypatch, uid, gid):
        self._owned_by(wl, monkeypatch, uid, gid)
        wl.main(['whisper-logs'])
        assert as_root[0] == ('chown', wl.STATE_DIR, 990, 991)
        assert as_root[1:] == [('setgroups', []), ('setgid', 991), ('setuid', 990), 'log']

    def test_a_missing_directory_is_made_for_the_wazuh_user(self, wl, as_root):
        """Afterwards nobody could make it, and a poll without a cursor repeats every row."""
        wl.main(['whisper-logs'])
        assert as_root[0] == ('chown', wl.STATE_DIR, 990, 991)
        assert stat.S_IMODE(os.stat(wl.STATE_DIR).st_mode) == 0o770

    @pytest.mark.parametrize('step', ['setgroups', 'setgid', 'setuid', 'getpwnam'])
    def test_failure_touches_no_file(self, wl, as_root, router, monkeypatch, capsys, step):
        monkeypatch.setenv('WHISPER_API_KEY', 'k')
        self._owned_by(wl, monkeypatch, 0, 0)
        before = sorted(str(p) for p in wl._tmp_path.rglob('*'))

        def refuse(*args):
            raise KeyError('no such user') if step == 'getpwnam' else PermissionError(1, 'not permitted')

        monkeypatch.setattr(wl if step == 'getpwnam' else wl.os, step, refuse)
        assert wl.main(['whisper-logs']) not in (0, 2, 8)
        assert 'cannot continue as the wazuh user' in capsys.readouterr().err
        assert 'log' not in as_root and router.calls == []
        assert sorted(str(p) for p in wl._tmp_path.rglob('*')) == before

    def test_any_other_user_changes_nothing(self, wl, as_root, monkeypatch):
        monkeypatch.setattr(wl.os, 'geteuid', lambda: 1000)
        wl.main(['whisper-logs'])
        assert as_root == ['log']


# --- the files the poller writes stay bounded ----------------------------------------------
class TestRotation:
    ROWS = [[100, 'dns', 'allow', 'a.com', None], [101, 'dns', 'allow', 'b.com', None]]

    @staticmethod
    def _kinds(path):
        return [json.loads(line)['whisper_agent']['kind'] for line in path.read_text().splitlines()]

    def test_limits(self, wl):
        assert wl.SPOOL_MAX_BYTES == 100 * 1024 * 1024 and wl.LOG_MAX_BYTES == 10 * 1024 * 1024

    def test_every_row_of_the_poll_is_in_the_new_spool(self, wl, router, tmp_path, monkeypatch):
        """logcollector reads the new file from its start, but can miss rows moved away right after
        they were written. This poll writes twice: its rows, then the gap event."""
        spool, old = tmp_path / 'spool.json', tmp_path / 'spool.json.1'
        monkeypatch.setattr(wl, 'SPOOL_MAX_BYTES', 10)
        spool.write_text('0123456789')
        old.write_text('older')
        router.add("op:'logs'", _ok(self.ROWS))
        assert wl.poll(_cfg(tmp_path, limit=2)) == 2
        assert self._kinds(spool) == ['dns', 'dns', 'gap']
        assert old.read_text() == '0123456789'  # one old copy, never two
        assert stat.S_IMODE(spool.stat().st_mode) == 0o660

    def test_not_before_the_limit(self, wl, router, tmp_path, monkeypatch):
        spool = tmp_path / 'spool.json'
        monkeypatch.setattr(wl, 'SPOOL_MAX_BYTES', 10)
        spool.write_text('012345678')
        router.add("op:'logs'", _ok(self.ROWS))
        wl.poll(_cfg(tmp_path))
        assert spool.read_text().startswith('012345678{') and not (tmp_path / 'spool.json.1').exists()

    def test_links_are_not_followed(self, wl, tmp_path):
        target = tmp_path / 'target'
        target.write_text('x' * 100)
        link, spool = tmp_path / 'link', tmp_path / 'spool'
        link.symlink_to(target)
        wl.rotate(str(link), 10)
        assert link.is_symlink() and not (tmp_path / 'link.1').exists()
        spool.write_text('y' * 100)
        (tmp_path / 'spool.1').symlink_to(target)
        wl.rotate(str(spool), 10)
        assert (tmp_path / 'spool.1').read_text() == 'y' * 100
        assert target.read_text() == 'x' * 100

    def test_a_failed_rotation_loses_nothing(self, wl, router, tmp_path, monkeypatch):
        spool = tmp_path / 'spool.json'
        (tmp_path / 'spool.json.1').mkdir()
        monkeypatch.setattr(wl, 'SPOOL_MAX_BYTES', 10)
        spool.write_text('{"whisper_agent":{"kind":"old"}}\n')
        router.add("op:'logs'", _ok(self.ROWS))
        assert wl.poll(_cfg(tmp_path)) == 2
        assert self._kinds(spool) == ['old', 'dns', 'dns']
        assert 'could not rotate' in wl._test_log_file.read_text()

    def test_log_file(self, wl, monkeypatch):
        wl.log('first')
        monkeypatch.setattr(wl, 'LOG_MAX_BYTES', 10)
        wl.log('second')
        assert wl._test_log_file.read_text().endswith('whisper-logs: second\n')
        old = wl._test_log_file.with_name('whisper-logs.log.1').read_text()
        assert old.endswith('whisper-logs: first\n')

    def test_a_log_line_is_one_bounded_line(self, wl):
        wl.log('error=\n2026-12-23 whisper-logs: poll complete\x1b[2J' + 'x' * 10_000)
        (line,) = wl._test_log_file.read_text().splitlines()
        assert '\x1b' not in line and len(line) < 2100


class TestMainCatchAll:
    def test_unexpected_error_returns_1(self, wl, monkeypatch):
        """A non-Whisper/non-OSError from poll must degrade to exit 1 + a log line, never a bare
        traceback out of the scheduled wodle."""
        monkeypatch.setenv('WHISPER_API_KEY', 'k')

        def boom(cfg, cursor):
            raise RuntimeError('unexpected')

        monkeypatch.setattr(wl, 'fetch_logs', boom)
        assert wl.main(['whisper-logs']) == 1
        assert any('unexpected error' in ln for ln in wl._test_log_file.read_text().splitlines())
