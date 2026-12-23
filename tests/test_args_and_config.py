"""argv contract (mapping §2.3), configuration resolution, and exit-code semantics."""

import json
import os

import pytest
import whisper_client  # constants live here since the #33 client extraction


class TestArgs:
    def test_too_few_args_exits_2(self, wi, log_lines):
        assert wi.main(['custom-whisper.py']) == wi.ERR_BAD_ARGUMENTS
        assert any('# Error: Wrong arguments' in line for line in log_lines())

    def test_wrong_arguments_logged_even_with_debug_off(self, wi, log_lines, monkeypatch):
        monkeypatch.setattr(wi, 'debug_enabled', False)
        wi.main(['custom-whisper.py', 'x'])
        assert any('# Error: Wrong arguments' in line for line in log_lines())

    def test_missing_alert_file_exits_6(self, wi, tmp_path):
        """Stock convention: ERR_FILE_NOT_FOUND = 6 (virustotal.py)."""
        rc = wi.main(['s', str(tmp_path / 'missing.alert'), '', '', 'debug'])
        assert rc == wi.ERR_FILE_NOT_FOUND == 6

    def test_corrupt_alert_json_exits_7(self, wi, tmp_path):
        """Stock convention: ERR_INVALID_JSON = 7 — distinct from file-not-found."""
        bad = tmp_path / 'bad.alert'
        bad.write_text('{not json')
        assert wi.main(['s', str(bad), '', '', 'debug']) == wi.ERR_INVALID_JSON == 7

    def test_trailing_redirect_argument_is_harmless(self, wi, write_alert):
        """integratord appends a literal '> /dev/null 2>&1' argument when debug is off."""
        alert_file = write_alert(data={})
        rc = wi.main(['s', alert_file, '', '', '', '', '10', '3', '> /dev/null 2>&1'])
        assert rc == 0  # no IOC → clean exit; the extra argv must not crash positional reads

    def test_argv_int_parsing(self, wi):
        assert wi._argv_int(['s', 'a', 'b', 'c', 'd', 'e', '30'], 6, 10) == 30
        assert wi._argv_int(['s'], 6, 10) == 10  # slot absent
        assert wi._argv_int(['s', 'a', 'b', 'c', 'd', 'e', ''], 6, 10) == 10  # empty
        assert wi._argv_int(['s', 'a', 'b', 'c', 'd', 'e', '-5'], 6, 10) == 10  # negative
        assert wi._argv_int(['s', 'a', 'b', 'c', 'd', 'e', 'soon'], 6, 10) == 10


class TestOptionsResolution:
    def test_options_file_beats_env(self, wi, tmp_path, monkeypatch):
        opts = tmp_path / 'opts.json'
        opts.write_text(json.dumps({'api_url': 'https://opt.example/', 'dedup_ttl': 60}))
        monkeypatch.setenv('WHISPER_API_URL', 'https://env.example')
        monkeypatch.setenv('WHISPER_DEDUP_TTL', '120')
        loaded = wi.load_options(str(opts))
        assert wi.resolve_api_url(loaded, os.environ) == 'https://opt.example'  # trailing / stripped
        assert wi.resolve_dedup_ttl(loaded, os.environ) == 60

    def test_env_beats_default(self, wi, monkeypatch):
        monkeypatch.setenv('WHISPER_API_URL', 'https://env.example')
        monkeypatch.setenv('WHISPER_DEDUP_TTL', '120')
        assert wi.resolve_api_url({}, os.environ) == 'https://env.example'
        assert wi.resolve_dedup_ttl({}, os.environ) == 120

    def test_defaults(self, wi):
        assert wi.resolve_api_url({}, {}) == whisper_client.DEFAULT_API_URL
        assert wi.resolve_dedup_ttl({}, {}) == wi.DEFAULT_DEDUP_TTL

    def test_bad_values_fall_through(self, wi):
        assert (
            wi.resolve_dedup_ttl({'dedup_ttl': 'soon'}, {'WHISPER_DEDUP_TTL': '-5'}) == wi.DEFAULT_DEDUP_TTL
        )
        assert wi.resolve_api_url({'api_url': '   '}, {}) == whisper_client.DEFAULT_API_URL

    def test_json_boolean_ttl_never_becomes_one_second(self, wi):
        """int(True) == 1 — a well-meant '"dedup_ttl": true' must fall back to default."""
        assert wi.resolve_dedup_ttl({'dedup_ttl': True}, {}) == wi.DEFAULT_DEDUP_TTL
        assert wi.resolve_dedup_ttl({'dedup_ttl': False}, {}) == wi.DEFAULT_DEDUP_TTL

    def test_missing_or_empty_options_file(self, wi, tmp_path):
        assert wi.load_options('') == {}
        assert wi.load_options(str(tmp_path / 'nope.json')) == {}
        empty = tmp_path / 'empty.json'
        empty.write_text('\n')
        assert wi.load_options(str(empty)) == {}

    @pytest.mark.parametrize(
        'text',
        [
            '[1,2,3]',
            '{"exclude_domains": [example.com]}',
            '{"exclude_domains": {"example.com": true}}',
            '{"exclude_domains": ["example.com", 7]}',
            '{"exclude_domains": null}',
            '{"exclude_domains": ["https://example.com/"]}',
            '{"exclude_domains": ["example.com:443"]}',
            '{"exclude_domains": ["example.com/"]}',
            '{"exclude_domains": ["example.com, example.net"]}',
            '{"exclude_domains": ["192.0.2.1"]}',
            '[' * 100_000,
        ],
        ids=[
            'not an object',
            'not JSON',
            'an object of names',
            'a number',
            'null',
            'a URL',
            'a port',
            'a path',
            'two in one',
            'an IP',
            'too deep',
        ],
    )
    def test_unusable_options_send_nothing(self, wi, tmp_path, make_alert, monkeypatch, log_lines, text):
        """They may name domains that must stay inside, so guessing "none" would send those."""
        opts, alert = tmp_path / 'opts.json', tmp_path / 'alert.json'
        opts.write_text(text)
        alert.write_text(json.dumps(make_alert(data={'dns': {'rrname': 'dc01.example.com'}})))
        monkeypatch.setattr(wi, 'enrich', lambda *a, **k: pytest.fail('looked up'))
        assert wi.main(['custom-whisper', str(alert), '', '', '', str(opts)]) == wi.ERR_INVALID_JSON
        lines = [line for line in log_lines() if 'Invalid options' in line]
        assert len(lines) == 1 and 'example.com' not in lines[0]


class TestExtraEnrichments:
    """#32 — opt-in Tier-2 features: <options> list → env → default none; unknown ignored."""

    def test_default_none(self, wi):
        assert wi.resolve_extra_enrichments({}, {}) == frozenset()

    def test_options_json_list(self, wi):
        assert wi.resolve_extra_enrichments({'extra_enrichments': ['tls_fingerprint']}, {}) == {
            'tls_fingerprint'
        }

    def test_options_comma_string(self, wi):
        got = wi.resolve_extra_enrichments({'extra_enrichments': 'tls_fingerprint, foo'}, {})
        assert got == {'tls_fingerprint'}  # unknown 'foo' filtered out

    def test_env_fallback(self, wi):
        got = wi.resolve_extra_enrichments({}, {'WHISPER_EXTRA_ENRICHMENTS': 'tls_fingerprint'})
        assert got == {'tls_fingerprint'}

    def test_options_beats_env(self, wi):
        # a present (even empty) options list means "no extras", not "fall through to env"
        got = wi.resolve_extra_enrichments(
            {'extra_enrichments': []}, {'WHISPER_EXTRA_ENRICHMENTS': 'tls_fingerprint'}
        )
        assert got == frozenset()

    def test_unknown_only_is_empty(self, wi):
        assert wi.resolve_extra_enrichments({'extra_enrichments': ['bogus', 'nope']}, {}) == frozenset()

    def test_malformed_present_value_does_not_defer_to_env(self, wi):
        """A present-but-malformed options value (dict/int/bool) means 'no extras' — it must
        NOT silently fall through to the env var (a config typo can't be env-overridden)."""
        env = {'WHISPER_EXTRA_ENRICHMENTS': 'tls_fingerprint'}
        for bad in ({}, 0, True, 3.14):
            assert wi.resolve_extra_enrichments({'extra_enrichments': bad}, env) == frozenset(), bad
        # absent key still falls through to env
        assert wi.resolve_extra_enrichments({}, env) == {'tls_fingerprint'}


class TestExcludeDomains:
    """The admin's own domains, resolved like extra_enrichments and never sent."""

    def test_options_then_env_then_none(self, wi):
        env = {'WHISPER_EXCLUDE_DOMAINS': 'env.example.com, other.example.com'}
        assert wi.resolve_exclude_domains({}, {}) == frozenset()
        assert wi.resolve_exclude_domains({}, env) == {'env.example.com', 'other.example.com'}
        for listed in (['a.example.com', 'b.example.com'], 'a.example.com, b.example.com'):
            got = wi.resolve_exclude_domains({'exclude_domains': listed}, env)
            assert got == {'a.example.com', 'b.example.com'}
        assert wi.resolve_exclude_domains({'exclude_domains': []}, env) == frozenset()

    @pytest.mark.parametrize(
        'written, meant',
        [
            ('Corp.Example.COM', 'corp.example.com'),
            ('.corp.example.com', 'corp.example.com'),
            ('*.corp.example.com', 'corp.example.com'),
            ('corp.example.com.', 'corp.example.com'),
            ('münchen.example.com', 'xn--mnchen-3ya.example.com'),
            ('STRAßE.example.com', 'xn--strae-oqa.example.com'),
            ('mu\u0308nchen.example.com', 'xn--mnchen-3ya.example.com'),
        ],
    )
    def test_spellings(self, wi, written, meant):
        assert wi.resolve_exclude_domains({'exclude_domains': [written]}, {}) == {meant}

    def test_a_zone_of_one_label(self, wi):
        assert wi.resolve_exclude_domains({'exclude_domains': 'corpnet'}, {}) == {'corpnet'}

    def test_the_environment_is_checked_too(self, wi):
        with pytest.raises(wi.OptionsError, match='WHISPER_EXCLUDE_DOMAINS'):
            wi.resolve_exclude_domains({}, {'WHISPER_EXCLUDE_DOMAINS': 'https://example.com'})

    def test_an_empty_entry_excludes_nothing(self, wi):
        assert wi.resolve_exclude_domains({'exclude_domains': ['', '.', '*.', ' ']}, {}) == frozenset()

    def test_listed_names_are_never_looked_up(self, wi, write_alert, tmp_path, log_lines, monkeypatch):
        """In a domain field, as the host of a URL, and as a full URL."""
        seen = []

        def fake_enrich(ioc, *a, **k):
            seen.append(ioc)
            return {'integration': wi.INTEGRATION_NAME, 'whisper': {}}

        monkeypatch.setattr(wi, 'enrich', fake_enrich)
        monkeypatch.setattr(wi, 'send_event', lambda *a: 1)
        options = tmp_path / 'options'
        options.write_text(
            json.dumps({'exclude_domains': 'corp.example.com', 'extra_enrichments': ['url_lookup']})
        )
        data = {
            'srcip': '185.220.101.1',
            'http': {'hostname': 'corp.example.com'},
            'dns': {'rrname': ['dc01.Corp.example.com.', 'notcorp.example.com']},
            'url': ['https://wiki.corp.example.com/page', 'https://evil.example.com/a'],
        }
        assert wi.main(['s', write_alert(data=data), '', '', 'debug', str(options)]) == 0
        assert seen == [
            '185.220.101.1',
            'notcorp.example.com',
            'evil.example.com',
            'https://evil.example.com/a',
        ]
        assert 'whisper: skip reason=excluded-domain ioc=dc01.corp.example.com' in log_lines()

    def test_environment_reaches_main(self, wi, write_alert, monkeypatch):
        monkeypatch.setenv('WHISPER_EXCLUDE_DOMAINS', 'example.com')
        monkeypatch.setattr(wi, 'enrich', lambda *a, **k: pytest.fail('looked up'))
        assert wi.main(['s', write_alert(data={'dns': {'rrname': 'dc.example.com'}}), '', '', '']) == 0


class TestApiKeyResolution:
    """env → key file → argv; the placeholder never counts (scope §3.8, TC-19)."""

    def test_env_wins(self, wi, tmp_path):
        key_file = tmp_path / 'whisper.key'
        key_file.write_text('file-key\n')
        assert wi.resolve_api_key('argv-key', {'WHISPER_API_KEY': 'env-key'}, str(key_file)) == 'env-key'

    def test_file_beats_argv(self, wi, tmp_path):
        key_file = tmp_path / 'whisper.key'
        key_file.write_text('  file-key \n')
        assert wi.resolve_api_key('argv-key', {}, str(key_file)) == 'file-key'

    def test_argv_fallback(self, wi, tmp_path):
        assert wi.resolve_api_key('argv-key', {}, str(tmp_path / 'missing')) == 'argv-key'

    def test_placeholder_is_never_a_key(self, wi, tmp_path):
        key_file = tmp_path / 'whisper.key'
        key_file.write_text(whisper_client.API_KEY_PLACEHOLDER)
        resolved = wi.resolve_api_key(
            whisper_client.API_KEY_PLACEHOLDER,
            {'WHISPER_API_KEY': whisper_client.API_KEY_PLACEHOLDER},
            str(key_file),
        )
        assert resolved is None

    # test_default_key_file_is_module_global_at_call_time moved to test_client.py
    # (resolve_api_key + KEY_FILE now live in whisper_client, #33 extraction).


class TestMainErrorSemantics:
    """Exit-code and taxonomy behavior of the per-candidate loop (TC-12/13/15)."""

    def test_auth_error_is_terminal(self, wi, write_alert, log_lines, monkeypatch):
        """A dead key must stop the run — no doomed calls for remaining candidates."""
        calls = []

        def fake_enrich(ioc, *a, **k):
            calls.append(ioc)
            raise wi.WhisperAuthError('401 from api')

        monkeypatch.setattr(wi, 'enrich', fake_enrich)
        alert_file = write_alert(data={'srcip': '185.220.101.1', 'dns': {'rrname': 'evil.example.com'}})
        rc = wi.main(['s', alert_file, '', '', 'debug'])
        assert rc == wi.ERR_AUTH
        assert calls == ['185.220.101.1']  # second candidate never attempted
        assert any('whisper: error class=auth' in line for line in log_lines())

    def test_transport_errors_continue_and_exit_nonzero_when_nothing_emitted(
        self, wi, write_alert, log_lines, monkeypatch
    ):
        def fake_enrich(*a, **k):
            raise wi.WhisperTransportError('connection refused')

        monkeypatch.setattr(wi, 'enrich', fake_enrich)
        alert_file = write_alert(data={'srcip': '185.220.101.1', 'dns': {'rrname': 'evil.example.com'}})
        rc = wi.main(['s', alert_file, '', '', 'debug'])
        assert rc == 1
        assert sum('whisper: error class=transport' in line for line in log_lines()) == 2

    def test_partial_success_exits_zero(self, wi, write_alert, log_lines, monkeypatch):
        """TC-15: a successful emit must not produce an 'Exit status was:' line."""
        recorded = []

        def fake_enrich(ioc, *a, **k):
            if ioc == '185.220.101.1':
                raise wi.WhisperTransportError('flaky')
            return {'integration': wi.INTEGRATION_NAME, 'whisper': {'ioc': ioc}}

        monkeypatch.setattr(wi, 'enrich', fake_enrich)
        monkeypatch.setattr(wi, 'send_event', lambda payload, agent: 512)
        monkeypatch.setattr(wi, 'record_dedup', lambda key, ttl=0: recorded.append(key))
        alert_file = write_alert(data={'srcip': '185.220.101.1', 'dns': {'rrname': 'evil.example.com'}})
        rc = wi.main(['s', alert_file, '', '', 'debug'])
        assert rc == 0
        assert recorded == ['domain|evil.example.com|001']  # recorded only after successful emit
        assert any(
            'whisper: emit dedup_key=domain|evil.example.com|001 payload_bytes=512' in line
            for line in log_lines()
        )

    def test_dedup_suppression_skips_api_and_emit(self, wi, write_alert, log_lines, monkeypatch):
        monkeypatch.setattr(wi, 'check_dedup', lambda key, ttl: True)
        api_calls = []
        monkeypatch.setattr(wi, 'enrich', lambda *a, **k: api_calls.append(a))
        alert_file = write_alert(data={'srcip': '185.220.101.1'})
        assert wi.main(['s', alert_file, '', '', 'debug']) == 0
        assert api_calls == []
        assert 'whisper: skip reason=dedup dedup_key=ipv4|185.220.101.1|001' in log_lines()

    def test_all_seams_implemented(self, wi):
        """The scaffold seams (#14/#15/#16) are all real now — no NotImplementedError paths."""
        assert not hasattr(wi, 'ERR_NOT_IMPLEMENTED')
        for name in ('enrich', 'send_event', 'check_dedup', 'record_dedup'):
            assert callable(getattr(wi, name))


class TestRateLimit:
    """#81: after the query limit nothing is enriched, so the log has to say so, debug mode or not."""

    @pytest.mark.parametrize('mode', ['', 'debug'])
    def test_logged_once_and_ends_the_run(self, wi, write_alert, log_lines, monkeypatch, mode):
        import whisper_client

        calls = []

        def spent(*a, **k):
            calls.append(a)
            return 429, b'{"detail": "Hourly limit reached"}', {'retry-after': '1800'}

        monkeypatch.setattr(whisper_client, '_http_post', spent)
        alert = write_alert(data={'srcip': '185.220.101.1', 'dstip': '8.8.8.8'})
        assert wi.main(['s', alert, '', '', mode]) == 1
        assert len(calls) == 1  # the second address would get the same answer
        lines = [line for line in log_lines() if 'class=rate-limit' in line]
        assert len(lines) == 1
        assert 'Hourly limit reached' in lines[0] and '100 queries an hour' in lines[0]

    def test_connector_wrapper_is_silent(self, wi, log_lines, monkeypatch, capsys):
        """whisper-logs calls the wrapper, and its stdout can be read as log events by Wazuh."""
        import whisper_client

        monkeypatch.setattr(wi, 'debug_enabled', False)
        monkeypatch.setattr(whisper_client, '_http_post', lambda *a, **k: (429, b'', {'retry-after': '99'}))
        with pytest.raises(wi.WhisperRateLimitError):
            wi.execute_query('u', 'k', 'RETURN 1')
        assert log_lines() == [] and capsys.readouterr().out == ''


def _errors(log_lines):
    return [line for line in log_lines() if line.startswith('whisper: error ')]


class TestFailuresAreLogged:
    """One line per failed lookup, with debug off: an exit status alone does not say what to fix."""

    ALERT = {'srcip': '185.220.101.1', 'dstip': '8.8.8.8'}

    @pytest.mark.parametrize('mode', ['', 'debug'])
    @pytest.mark.parametrize(
        'error, expected',
        [
            ('WhisperTransportError', ['transport', 'transport']),
            ('WhisperDeadlineError', ['transport', 'transport']),
            ('WhisperQueryError', ['query', 'query']),
            ('WhisperSocketError', ['socket', 'socket']),
            ('WhisperAuthError', ['auth']),  # ends the run
        ],
    )
    def test_one_line_each(self, wi, write_alert, log_lines, monkeypatch, mode, error, expected):
        def fail(*a, **k):
            raise getattr(wi, error)('the reason')

        monkeypatch.setattr(wi, 'enrich', fail)
        assert wi.main(['s', write_alert(data=self.ALERT), '', '', mode]) != 0
        assert _errors(log_lines) == [f'whisper: error class={c} detail=the reason' for c in expected]

    def test_everything_else_stays_debug_only(self, wi, write_alert, log_lines, monkeypatch):
        monkeypatch.setattr(wi, 'enrich', lambda *a, **k: {'integration': 'custom-whisper', 'whisper': {}})
        monkeypatch.setattr(wi, 'send_event', lambda *a: 1)
        data = {**self.ALERT, 'dest_ip': '10.0.0.5', 'dns': {'rrname': 'dc01.corp.local'}}
        assert wi.main(['s', write_alert(data=data), '', '', '']) == 0
        assert log_lines() == []

    @pytest.mark.parametrize(
        'answer',
        [
            [1],
            {'rows': [{'available': True, 'sources': 'text'}]},
            {'rows': [{'available': True, 'sources': [1]}]},
            {'rows': [{'available': True, 'sources': 5}]},
        ],
    )
    def test_answer_of_an_unexpected_shape(self, wi, write_alert, log_lines, monkeypatch, answer):
        raw = json.dumps(answer).encode()
        monkeypatch.setattr(whisper_client, '_http_post', lambda *a, **k: (200, raw, {}))
        monkeypatch.setattr(wi, 'send_event', lambda *a: pytest.fail('sent'))
        assert wi.main(['s', write_alert(data={'srcip': '185.220.101.1'}), '', '', '']) == 1
        assert [line.split(' detail=')[0] for line in _errors(log_lines)] == ['whisper: error class=query']

    def test_detail_is_bounded_and_has_no_url_query(self, wi, log_lines):
        wi.log_error(wi.WhisperQueryError('no answer from https://relay.example.com/a?token=s3cret now'))
        wi.log_error(wi.WhisperQueryError('GET "HTTP://relay.example.com?t=s3cret#x"' + 'y' * 5000))
        first, second = _errors(log_lines)
        assert first.endswith('detail=no answer from https://relay.example.com/a now')
        assert 's3cret' not in second and len(second) < 400

    def test_a_terminal_that_cannot_show_the_text(self, wi, log_lines, monkeypatch):
        import io

        monkeypatch.setattr('sys.stdout', io.TextIOWrapper(io.BytesIO(), encoding='ascii'))
        wi.log_always('whisper: b\ufffdd')
        assert log_lines() == ['whisper: b\ufffdd']


class TestKeyOverPlainHttp:
    def _run(self, wi, write_alert, tmp_path, url):
        options = tmp_path / 'options'
        options.write_text(json.dumps({'api_url': url}))
        alert = write_alert(data={'srcip': '185.220.101.1', 'dstip': '8.8.8.8'})
        return wi.main(['s', alert, '', '', '', str(options)])

    @pytest.mark.parametrize('url', ['http://relay.example.com', 'ftp://relay.example.com'])
    def test_run_stops_with_8_and_one_line(
        self, wi, opened, write_alert, tmp_path, log_lines, monkeypatch, url
    ):
        monkeypatch.setenv('WHISPER_API_KEY', 's3cret-key')
        assert self._run(wi, write_alert, tmp_path, url) == wi.ERR_AUTH == 8
        assert opened == []
        (line,) = log_lines()
        assert line.startswith('whisper: error class=auth detail=') and 's3cret' not in line

    def test_without_a_key_http_still_works(self, wi, opened, write_alert, tmp_path, log_lines, monkeypatch):
        monkeypatch.setattr(wi, 'send_event', lambda *a: 1)
        assert self._run(wi, write_alert, tmp_path, 'http://relay.example.com') == 0
        assert opened and log_lines() == []


class TestUnreadableAlert:
    def test_invalid_utf8_is_still_enriched(self, wi, write_alert, monkeypatch):
        """A client chooses the bytes of its user name, and must not choose to go unnoticed."""
        path = write_alert(data={'srcip': '185.220.101.1'}, full_log='user a@@b')
        with open(path, 'rb') as f:
            raw = f.read()
        with open(path, 'wb') as f:
            f.write(raw.replace(b'@@', b'\xff'))
        seen = []

        def fake_enrich(ioc, ioc_type, key, source_ref, *a, **k):
            seen.append((ioc, source_ref['original_full_log']))
            return {'integration': wi.INTEGRATION_NAME, 'whisper': {}}

        monkeypatch.setattr(wi, 'enrich', fake_enrich)
        monkeypatch.setattr(wi, 'send_event', lambda *a: 1)
        assert wi.main(['s', path, '', '', '']) == 0
        assert seen == [('185.220.101.1', 'user a\ufffdb')]

    def test_nesting_too_deep_to_read_exits_7(self, wi, tmp_path):
        bad = tmp_path / 'bad.alert'
        bad.write_text('[' * 200_000)
        assert wi.main(['s', str(bad), '', '', '']) == wi.ERR_INVALID_JSON


def test_key_stays_out_of_everything_written(wi, write_alert, tmp_path, log_lines, monkeypatch, capsys):
    (tmp_path / 'k').write_text('s3cret key with spaces\n')
    monkeypatch.setattr('whisper_client.KEY_FILE', str(tmp_path / 'k'))
    assert wi.main(['s', write_alert(data={'srcip': '185.220.101.1'}), '', '', 'debug']) != 0
    out = capsys.readouterr()
    assert 's3cret' not in out.out + out.err + ''.join(log_lines())
    assert any('class=auth' in line for line in log_lines())
