"""whisper_client — the shared stdlib HTTP/TLS client (extracted for #33).

execute_query transport behaviour + the CA-bundle-resolving SSL context, exercised via the
_http_post seam. These moved out of test_enrichment when the client was extracted so the
connector and the whisper-investigate CLI share one implementation.
"""

import json
import re
from pathlib import Path

import pytest


class TestHttpClient:
    """execute_query transport behavior via the _http_post seam."""

    def _client(self, wc, monkeypatch, responses, sleeps=None):
        seq = iter(responses)
        monkeypatch.setattr(wc, '_http_post', lambda *a, **k: next(seq))
        if sleeps is not None:
            monkeypatch.setattr(wc.time, 'sleep', lambda s: sleeps.append(s))

    def test_success_returns_rows(self, wc, monkeypatch):
        body = json.dumps({'columns': ['x'], 'rows': [{'x': 1}]}).encode()
        self._client(wc, monkeypatch, [(200, body, {})])
        assert wc.execute_query('u', 'k', 'RETURN 1') == [{'x': 1}]

    def test_auth_error_never_retried(self, wc, monkeypatch):
        sleeps = []
        self._client(wc, monkeypatch, [(401, b'', {})], sleeps)
        with pytest.raises(wc.WhisperAuthError):
            wc.execute_query('u', 'k', 'RETURN 1')
        assert sleeps == []

    def test_5xx_retried_then_transport_error(self, wc, monkeypatch):
        sleeps = []
        self._client(wc, monkeypatch, [(500, b'', {})] * 4, sleeps)
        with pytest.raises(wc.WhisperTransportError):
            wc.execute_query('u', 'k', 'RETURN 1', retries=3)
        assert len(sleeps) == 3  # backoff between each retry

    def test_429_honours_retry_after(self, wc, monkeypatch):
        sleeps = []
        ok = json.dumps({'rows': []}).encode()
        self._client(wc, monkeypatch, [(429, b'', {'retry-after': '3'}), (200, ok, {})], sleeps)
        assert wc.execute_query('u', 'k', 'RETURN 1') == []
        assert sleeps == [3.0]  # under the cap → honoured as-is

    def test_long_5xx_retry_after_is_capped_for_a_synchronous_callout(self, wc, monkeypatch):
        """A server asking for a 60s pause must not stall integratord for 60s: clamp to BACKOFF_CAP."""
        sleeps = []
        ok = json.dumps({'rows': []}).encode()
        self._client(wc, monkeypatch, [(503, b'', {'retry-after': '60'}), (200, ok, {})], sleeps)
        assert wc.execute_query('u', 'k', 'RETURN 1') == []
        assert sleeps == [wc.BACKOFF_CAP] and wc.BACKOFF_CAP <= 5.0

    def test_spent_quota_is_not_retried(self, wc, monkeypatch):
        """#81: an hourly limit comes back in minutes. Sleeping and asking again cannot clear it."""
        sleeps = []
        body = json.dumps({'type': 'https://x/errors/query-quota-exceeded', 'detail': 'Hourly limit reached'})
        self._client(wc, monkeypatch, [(429, body.encode(), {'retry-after': '1800'})], sleeps)
        with pytest.raises(wc.WhisperRateLimitError) as err:
            wc.execute_query('u', None, 'RETURN 1')
        assert sleeps == []
        assert err.value.log_class == 'rate-limit'
        for part in (
            'Hourly limit reached',
            '1800s',
            '100 queries an hour',
            'console.whisper.security/api-keys',
        ):
            assert part in str(err.value)

    @pytest.mark.parametrize('body', [b'', b'<html>', b'[1]', b'{"type": null}'])
    def test_short_429_is_retried_then_named(self, wc, monkeypatch, body):
        sleeps = []
        self._client(wc, monkeypatch, [(429, body, {'retry-after': '1'})] * 3, sleeps)
        with pytest.raises(wc.WhisperRateLimitError) as err:
            wc.execute_query('u', 'the-key', 'RETURN 1', retries=2)
        assert sleeps == [1.0, 1.0]
        assert 'the-key' not in str(err.value) and 'without an API key' not in str(err.value)

    def test_limit_is_named_when_there_is_no_time_to_wait(self, wc, monkeypatch):
        self._client(wc, monkeypatch, [(429, b'', {'retry-after': '4'})], [])
        with pytest.raises(wc.WhisperRateLimitError):
            wc.execute_query('u', 'k', 'RETURN 1', deadline=wc.time.monotonic() + 3)

    @pytest.mark.parametrize('value', ['inf', 'nan', '-inf', 'Wed, 21 Oct 2026 07:28:00 GMT', None])
    def test_odd_retry_after_is_ignored(self, wc, value):
        assert wc._retry_after_seconds({'retry-after': value}) is None

    def test_advisories_are_handed_to_a_caller_that_asks(self, wc, monkeypatch):
        body = json.dumps(
            {'rows': [], 'advisories': [{'kind': 'contact-data-not-entitled'}, 'junk']}
        ).encode()
        self._client(wc, monkeypatch, [(200, body, {}), (200, body, {}), (200, b'{"rows": []}', {})])
        got = []
        assert wc.execute_query('u', 'k', 'RETURN 1', advisories=got) == []
        assert got == [{'kind': 'contact-data-not-entitled'}]
        assert wc.execute_query('u', 'k', 'RETURN 1') == []  # optional
        wc.execute_query('u', 'k', 'RETURN 1', advisories=got)
        assert len(got) == 1

    def test_deadline_already_passed_makes_no_request(self, wc, monkeypatch):
        calls = []
        monkeypatch.setattr(wc, '_http_post', lambda *a, **k: calls.append(a) or (200, b'{}', {}))
        with pytest.raises(wc.WhisperTransportError, match='deadline'):
            wc.execute_query('u', 'k', 'RETURN 1', deadline=wc.time.monotonic() - 1)
        assert calls == []  # never starts a request it cannot finish in budget

    def test_backoff_never_sleeps_past_the_deadline(self, wc, monkeypatch):
        """Retry #1 backs off 0.5s (fits the 0.8s budget); retry #2 would sleep 1.0s past it → fail now."""
        sleeps = []
        self._client(wc, monkeypatch, [(500, b'', {})] * 4, sleeps)
        with pytest.raises(wc.WhisperTransportError, match='deadline'):
            wc.execute_query('u', 'k', 'RETURN 1', retries=3, deadline=wc.time.monotonic() + 0.8)
        assert sleeps == [0.5]  # slept once, then refused to overrun instead of sleeping again

    def test_request_timeout_shrinks_to_remaining_budget(self, wc, monkeypatch):
        seen = []

        def post(url, body, headers, timeout):
            seen.append(timeout)
            return 200, json.dumps({'rows': []}).encode(), {}

        monkeypatch.setattr(wc, '_http_post', post)
        wc.execute_query('u', 'k', 'RETURN 1', timeout=10, deadline=wc.time.monotonic() + 2.0)
        assert 0 < seen[0] <= 2.0  # a 10s socket timeout shrunk to what is left of the deadline

    def test_other_4xx_is_query_error(self, wc, monkeypatch):
        self._client(wc, monkeypatch, [(400, b'bad cypher', {})])
        with pytest.raises(wc.WhisperQueryError):
            wc.execute_query('u', 'k', 'RETURN 1')

    def test_success_false_body_is_query_error(self, wc, monkeypatch):
        body = json.dumps({'success': False, 'error': 'nope'}).encode()
        self._client(wc, monkeypatch, [(200, body, {})])
        with pytest.raises(wc.WhisperQueryError):
            wc.execute_query('u', 'k', 'RETURN 1')

    def test_bound_parameters_sent(self, wc, monkeypatch):
        captured = {}

        def fake_post(url, body, headers, timeout):
            captured.update(body)
            return 200, json.dumps({'rows': []}).encode(), {}

        monkeypatch.setattr(wc, '_http_post', fake_post)
        wc.execute_query('u', 'k', 'MATCH (n {name: $v}) RETURN n', {'v': 'x'})
        assert captured['parameters'] == {'v': 'x'}

    def test_explicit_user_agent_sent(self, wc, monkeypatch):
        """The Whisper WAF 403s urllib's default 'Python-urllib' UA — we must send our own."""
        captured = {}

        def fake_post(url, body, headers, timeout):
            captured.update(headers)
            return 200, json.dumps({'rows': []}).encode(), {}

        monkeypatch.setattr(wc, '_http_post', fake_post)
        wc.execute_query('u', 'k', 'RETURN 1')
        assert captured.get('User-Agent') == wc.USER_AGENT
        assert not captured['User-Agent'].lower().startswith('python-urllib')

    def test_ssl_context_uses_interpreter_default_when_populated(self, wc, monkeypatch):
        class FakeCtx:
            def get_ca_certs(self):
                return [{'x': 1}]  # non-empty → default is fine, no fallback

        monkeypatch.setattr(wc.ssl, 'create_default_context', lambda: FakeCtx())
        assert isinstance(wc._ssl_context(), FakeCtx)

    def test_ssl_context_loads_bundle_when_default_empty(self, wc, tmp_path, monkeypatch):
        """Wazuh framework Python: default context has zero CAs → load a real bundle,
        keeping verification ON (scope §3.8)."""
        bundle = tmp_path / 'ca.crt'
        bundle.write_text('-----BEGIN CERTIFICATE-----')
        loaded = []

        class FakeCtx:
            def get_ca_certs(self):
                return loaded  # empty until a bundle is loaded, then non-empty (real behavior)

            def load_verify_locations(self, path):
                loaded.append(path)

        monkeypatch.setattr(wc.ssl, 'create_default_context', lambda: FakeCtx())
        monkeypatch.setattr(wc, '_CA_BUNDLE_CANDIDATES', (str(bundle),))
        monkeypatch.delenv('SSL_CERT_FILE', raising=False)
        wc._ssl_context()
        assert loaded == [str(bundle)]  # located and loaded the bundle

    def test_ssl_context_prefers_ssl_cert_file_env(self, wc, tmp_path, monkeypatch):
        env_bundle = tmp_path / 'env-ca.crt'
        env_bundle.write_text('x')
        loaded = []

        class FakeCtx:
            def get_ca_certs(self):
                return loaded

            def load_verify_locations(self, path):
                loaded.append(path)

        monkeypatch.setattr(wc.ssl, 'create_default_context', lambda: FakeCtx())
        monkeypatch.setattr(wc, '_CA_BUNDLE_CANDIDATES', ('/nonexistent/ca.crt',))
        monkeypatch.setenv('SSL_CERT_FILE', str(env_bundle))
        wc._ssl_context()
        assert loaded == [str(env_bundle)]  # SSL_CERT_FILE wins over the well-known paths

    def test_http_exception_stays_in_taxonomy(self, wc, monkeypatch):
        """BadStatusLine/IncompleteRead are not OSError — must not escape as a raw crash."""
        import http.client

        sleeps = []

        def boom(*a, **k):
            raise http.client.BadStatusLine('garbage')

        monkeypatch.setattr(wc, '_http_post', boom)
        monkeypatch.setattr(wc.time, 'sleep', lambda s: sleeps.append(s))
        with pytest.raises(wc.WhisperTransportError):
            wc.execute_query('u', 'k', 'RETURN 1', retries=2)
        assert len(sleeps) == 2  # retried within budget, not crashed

    def test_first_backoff_is_base(self, wc, monkeypatch):
        sleeps = []
        seq = iter([(500, b'', {}), (200, json.dumps({'rows': []}).encode(), {})])
        monkeypatch.setattr(wc, '_http_post', lambda *a, **k: next(seq))
        monkeypatch.setattr(wc.time, 'sleep', lambda s: sleeps.append(s))
        wc.execute_query('u', 'k', 'RETURN 1')
        assert sleeps == [wc.BACKOFF_BASE]  # 0.5s, not 1.0s


class TestWhereTheKeyMayGo:
    """The key goes to an https URL or to this host, whatever path sends it (_http_post)."""

    @pytest.mark.parametrize(
        'url',
        [
            'http://relay.example.com',
            'HTTP://relay.example.com:8080/whisper',
            'http://10.0.0.5',
            'http://0.0.0.0',
            'http://localhost.example.com',
            'http://127.0.0.1.example.com',
            'http://localhost@relay.example.com',
        ],
    )
    def test_plain_http_is_refused_with_a_key_only(self, wc, opened, url):
        with pytest.raises(wc.WhisperAuthError):
            wc.execute_query(url, 'the-key', 'RETURN 1')
        assert opened == []
        if '@' not in url:
            assert wc.execute_query(url, None, 'RETURN 1') == [] and len(opened) == 1

    @pytest.mark.parametrize(
        'url',
        [
            'ftp://relay.example.com',
            'file:///etc/passwd',
            'relay.example.com',
            'https://',
            'https://[',
            'https://user:s3cret@relay.example.com',
            'https://relay.example.com/x?token=s3cret and more',
        ],
    )
    @pytest.mark.parametrize('key', ['the-key', None])
    def test_unusable_url_is_refused_and_not_quoted(self, wc, opened, url, key):
        with pytest.raises(wc.WhisperAuthError) as err:
            wc.execute_query(url, key, 'RETURN 1')
        assert opened == [] and 's3cret' not in str(err.value)

    @pytest.mark.parametrize(
        'url',
        [
            'https://relay.example.com',
            'HTTPS://relay.example.com:8443/whisper',
            'http://localhost:8080',
            'http://127.0.0.1:8080',
            'http://127.9.9.9',
            'http://[::1]:8080',
        ],
    )
    def test_https_and_loopback_carry_the_key(self, wc, opened, url):
        assert wc.execute_query(url, 'the-key', 'RETURN 1') == []
        assert [request.headers['X-api-key'] for request in opened] == ['the-key']

    def test_loopback_does_not_go_through_a_proxy(self, wc, local_api, monkeypatch):
        """A proxy named in the environment would carry the key off this host in clear text."""
        monkeypatch.setenv('http_proxy', 'http://127.0.0.1:1')
        for var in ('no_proxy', 'NO_PROXY'):
            monkeypatch.delenv(var, raising=False)
        assert wc.execute_query(local_api.url, 'the-key', 'RETURN 1', retries=0) == []
        assert local_api.keys == ['the-key']


class TestResponseBody:
    def test_limit_is_16_mib(self, wc):
        assert wc.MAX_RESPONSE_BYTES == 16 * 1024 * 1024

    @pytest.mark.parametrize('status', [200, 400, 500])
    def test_too_large_is_a_query_error(self, wc, local_api, monkeypatch, status):
        monkeypatch.setattr(wc, 'MAX_RESPONSE_BYTES', 1000)
        local_api.answer = (status, b' ' * 1001)
        with pytest.raises(wc.WhisperQueryError, match='larger than'):
            wc.execute_query(local_api.url, 'k', 'RETURN 1')
        assert len(local_api.keys) == 1  # asking again would only read it again

    def test_a_body_at_the_limit_is_read(self, wc, local_api, monkeypatch):
        body = b'{"rows": []}'
        monkeypatch.setattr(wc, 'MAX_RESPONSE_BYTES', len(body))
        local_api.answer = (200, body)
        assert wc.execute_query(local_api.url, 'k', 'RETURN 1') == []

    @pytest.mark.parametrize('body', [b'{"rows": [', b''])
    def test_dropped_connection_is_retried_as_transport(self, wc, local_api, monkeypatch, body):
        """Reading in pieces must not turn a cut-off body into a bad answer."""
        monkeypatch.setattr(wc.time, 'sleep', lambda s: None)
        local_api.answer, local_api.announced = (200, body), 500
        with pytest.raises(wc.WhisperTransportError, match='IncompleteRead'):
            wc.execute_query(local_api.url, 'k', 'RETURN 1', retries=1)
        assert len(local_api.keys) == 2

    @pytest.mark.parametrize(
        'body',
        [
            b'[]',
            b'null',
            b'"text"',
            b'\xff\xfe',
            b'[' * 200_000,
            b'{"rows": {}}',
            b'{"rows": [1]}',
            b'{"rows": [null]}',
        ],
        ids=['list', 'null', 'string', 'bytes', 'nested', 'rows-object', 'rows-number', 'rows-null'],
    )
    def test_odd_json_is_a_query_error(self, wc, monkeypatch, body):
        monkeypatch.setattr(wc, '_http_post', lambda *a, **k: (200, body, {}))
        with pytest.raises(wc.WhisperQueryError):
            wc.execute_query('u', 'k', 'RETURN 1')

    def test_nested_429_body_is_still_a_rate_limit(self, wc, monkeypatch):
        answer = (429, b'[' * 200_000, {'retry-after': '1800'})
        monkeypatch.setattr(wc, '_http_post', lambda *a, **k: answer)
        with pytest.raises(wc.WhisperRateLimitError):
            wc.execute_query('u', 'k', 'RETURN 1')


class TestKeyIsNeverRepeated:
    """A key http.client cannot send used to end up in ossec.log: the ValueError quotes it, and
    integratord logs the last line a failed integration prints."""

    @pytest.mark.parametrize(
        'text, key',
        [
            ('abc123\n', 'abc123'),
            ('abc123\nnote: created for wazuh\n', 'abc123'),
            ('\n  abc123  \r\nolder-key', 'abc123'),
            ('REPLACE_WITH_YOUR_KEY\nabc123\n', 'abc123'),
            ('REPLACE_WITH_YOUR_KEY\n', None),
            ('\n \n', None),
        ],
    )
    def test_one_line_is_the_key(self, wc, tmp_path, text, key):
        text = text.replace('REPLACE_WITH_YOUR_KEY', wc.API_KEY_PLACEHOLDER)
        (tmp_path / 'k').write_text(text)
        assert wc.resolve_api_key('', {}, str(tmp_path / 'k')) == key
        assert wc.resolve_api_key('', {'WHISPER_API_KEY': text}, str(tmp_path / 'none')) == key

    @pytest.mark.parametrize('key', ['s3cret key', 's3cret\nkey', 's3cret\x00', 's3cretÿ', '\ufeffs3cret'])
    def test_unusable_key_is_refused_without_quoting_it(self, wc, monkeypatch, key):
        monkeypatch.setattr(wc, '_http_post', lambda *a, **k: pytest.fail('a request was made'))
        with pytest.raises(wc.WhisperAuthError) as err:
            wc.execute_query('u', key, 'RETURN 1')
        assert 's3cret' not in str(err.value)

    @pytest.mark.parametrize(
        'status, body',
        [
            (400, 'no plan for s3cret-key'),
            (429, json.dumps({'detail': 'limit of s3cret-key'})),
            (200, json.dumps({'success': False, 'error': 'refused s3cret-key'})),
        ],
    )
    def test_a_server_that_repeats_the_key(self, wc, monkeypatch, status, body):
        answer = (status, body.encode(), {'retry-after': '1800'})
        monkeypatch.setattr(wc, '_http_post', lambda *a, **k: answer)
        with pytest.raises(wc.WhisperError) as err:
            wc.execute_query('u', 's3cret-key', 'RETURN 1')
        assert 's3cret' not in str(err.value) and '[key]' in str(err.value)

    def test_unreadable_bytes_do_not_crash(self, wc, tmp_path):
        (tmp_path / 'k').write_bytes('abc123'.encode('utf-16'))
        with pytest.raises(wc.WhisperAuthError):
            wc.key_header(wc.resolve_api_key('', {}, str(tmp_path / 'k')))


class TestIpv6Zone:
    def test_zone_is_dropped(self, wc):
        ip = wc.parse_ip('2606:4700:4700::1111%user=alice secret\nwhisper: emit forged')
        assert str(ip) == '2606:4700:4700::1111' and ip.is_global
        assert not wc.parse_ip('fe80::1%eth0').is_global


class TestNat64:
    def test_the_ipv4_address_is_the_indicator(self, wc):
        """Behind NAT64 a public IPv4 peer is logged as IPv6, and nobody knows it by that name."""
        assert str(wc.parse_ip('64:ff9b::185.220.101.1')) == '185.220.101.1'
        assert not wc.parse_ip('64:ff9b::10.0.0.5').is_global
        assert str(wc.parse_ip('64:ff9c::1')) == '64:ff9c::1'


class TestReleaseVersion:
    def test_user_agent_carries_the_newest_changelog_release(self, wc):
        """#86: one version constant, so a request can be tied to the release that sent it."""
        changelog = (Path(__file__).resolve().parent.parent / 'CHANGELOG.md').read_text()
        newest = re.search(r'^## \[(\d+\.\d+\.\d+)\]', changelog, re.M).group(1)
        assert wc.CONNECTOR_VERSION == newest
        assert wc.USER_AGENT == f'whisper-wazuh-connector/{newest}'


class TestNoRedirect:
    def test_redirects_never_followed(self, wc):
        """urllib's default handler re-sends X-API-Key across a redirect (incl. https->http);
        _NoRedirect must refuse to follow so the key can never travel to a redirect target."""
        assert wc._NoRedirect().redirect_request(None, None, 302, 'Found', {}, 'http://evil/') is None


class TestConfigResolution:
    """resolve_api_key / resolve_api_url live in whisper_client now."""

    def test_default_key_file_is_module_global_at_call_time(self, wc, tmp_path, monkeypatch):
        """Monkeypatching whisper_client.KEY_FILE must take effect (no def-time binding)."""
        key_file = tmp_path / 'patched.key'
        key_file.write_text('patched-key')
        monkeypatch.setattr(wc, 'KEY_FILE', str(key_file))
        assert wc.resolve_api_key('', {}) == 'patched-key'
