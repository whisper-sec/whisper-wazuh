"""whisper-investigate, the on-demand investigation CLI (#33, #79): MCP client, renderer, main().

The two fixtures are real tools/call responses recorded from the production MCP server on
2026-12-23 (investigate_indicator for github.com, get_threat_context for coachandcook.at). Only
steps (and their query text), report sections, tags and techniques were cut, so the coverage counts
exceed the steps listed.
"""

import copy
import json
from pathlib import Path

import pytest

_FIXTURES = Path(__file__).resolve().parent / 'fixtures'
RECORDED = json.loads((_FIXTURES / 'mcp_investigate_indicator.json').read_text())
RECORDED_CONTEXT = json.loads((_FIXTURES / 'mcp_get_threat_context.json').read_text())
RESULT = RECORDED['result']['structuredContent']['results'][0]
CONTEXT_ROW = RECORDED_CONTEXT['result']['structuredContent']['rows'][0]


def _sse(obj):
    return ('event: message\ndata: ' + json.dumps(obj) + '\n\n').encode()


def _mcp_responses(tools_obj):
    """The 3-step handshake: initialize (session header) → 202 initialized → tools/call (SSE)."""
    return [
        (
            200,
            json.dumps({'jsonrpc': '2.0', 'id': 1, 'result': {'serverInfo': {'name': 'whisper'}}}).encode(),
            {'content-type': 'application/json', 'mcp-session-id': 'sess-1'},
        ),
        (202, b'', {}),
        (200, _sse(tools_obj), {'content-type': 'text/event-stream'}),
    ]


class TestDetectIoc:
    def test_ipv4(self, cli):
        assert cli.detect_ioc_type('8.8.8.8') == ('8.8.8.8', 'ipv4')

    def test_ipv4_strips_port(self, cli):
        assert cli.detect_ioc_type('8.8.8.8:443') == ('8.8.8.8', 'ipv4')

    def test_ipv6(self, cli):
        got = cli.detect_ioc_type('2001:4860:4860::8888')
        assert got is not None and got[1] == 'ipv6'

    def test_domain_normalized(self, cli):
        assert cli.detect_ioc_type('Evil.Example.COM.') == ('evil.example.com', 'domain')

    def test_private_ip_accepted(self, cli):
        """Analyst may deliberately investigate a private IP — NOT rejected (unlike the
        connector's is_global extraction guard)."""
        assert cli.detect_ioc_type('10.0.0.5') == ('10.0.0.5', 'ipv4')

    @pytest.mark.parametrize('value', ['dc01.corp.local', 'evil.example', '1.0.168.192.in-addr.arpa'])
    def test_internal_names_accepted(self, cli, value):
        """The connector never sends these on its own, but here an analyst typed one."""
        assert cli.detect_ioc_type(value) == (value, 'domain')

    @pytest.mark.parametrize('value', ['AS15169', 'as15169', '15169', ' AS15169 '])
    def test_asn(self, cli, value):
        assert cli.detect_ioc_type(value) == ('AS15169', 'asn')

    @pytest.mark.parametrize('value', ['AS0', '4294967296', 'AS'])
    def test_not_an_asn(self, cli, value):
        assert cli.detect_ioc_type(value) is None

    def test_prefix(self, cli):
        assert cli.detect_ioc_type('1.1.1.0/24') == ('1.1.1.0/24', 'prefix')
        assert cli.detect_ioc_type('1.1.1.0/33') is None

    @pytest.mark.parametrize('value', ['not an ioc!!', '', 'a/b'])
    def test_garbage_is_none(self, cli, value):
        assert cli.detect_ioc_type(value) is None


# slug -> (tool, arguments, a value the tool takes). Every name is in the live tools/list.
CALLS = {
    'indicator': ('investigate_indicator', 'indicator', 'github.com'),
    'indicator-enrichment': ('get_threat_context', 'indicator', '185.220.101.1'),
    'attack-surface': ('map_attack_surface', 'domain', 'github.com'),
    'typosquat': ('find_typosquats', 'domain', 'github.com'),
    'subdomain-takeover': ('find_subdomain_takeovers', 'domain', 'github.com'),
    'bgp-hijack-exposure': ('check_bgp_hijack_exposure', 'asn', 'AS15169'),
    'build-takedown-evidence-package': ('build_takedown_package', 'domain', 'evil.example'),
    'infrastructure-mapping': ('map_infrastructure', 'target', '1.1.1.1'),
    'supply-chain': ('map_supply_chain', 'domain', 'github.com'),
    'nameserver-hijack-dns-consistency': ('audit_dns_delegation', 'domain', 'github.com'),
    'route-health': ('check_route_health', 'target', '1.1.1.0/24'),
}


class TestMcpClient:
    def _wire(self, cli, monkeypatch, responses):
        """Answer _http_post from `responses`; return the list of (body, headers) it was sent."""
        seq, sent = iter(responses), []

        def fake(url, body, headers, timeout):
            sent.append((body, dict(headers)))
            return next(seq)

        monkeypatch.setattr(cli, '_http_post', fake)
        return sent

    def _run(self, cli, url='https://mcp/', slug='indicator'):
        return cli.run_tool(url, 'k', slug, 'github.com', 90)

    def test_recorded_response(self, cli, monkeypatch):
        self._wire(cli, monkeypatch, _mcp_responses(RECORDED))
        assert self._run(cli) == RESULT

    def test_recorded_threat_context(self, cli, monkeypatch):
        self._wire(cli, monkeypatch, _mcp_responses(RECORDED_CONTEXT))
        assert self._run(cli, slug='indicator-enrichment') == CONTEXT_ROW

    def test_every_slug_is_covered(self, cli):
        assert set(CALLS) == set(cli.TOOLS)

    @pytest.mark.parametrize('slug', sorted(CALLS))
    def test_calls_the_named_tool(self, cli, monkeypatch, capsys, slug):
        name, argument, value = CALLS[slug]
        recorded = RECORDED_CONTEXT if slug == 'indicator-enrichment' else RECORDED
        sent = self._wire(cli, monkeypatch, _mcp_responses(recorded))
        assert cli.main([value, '--workflow', slug, '--api-key', 'k']) == 0
        assert sent[2][0]['method'] == 'tools/call'
        assert sent[2][0]['params'] == {'name': name, 'arguments': {argument: value}}

    def test_session_id_and_headers(self, cli, monkeypatch):
        import whisper_client

        sent = self._wire(cli, monkeypatch, _mcp_responses(RECORDED))
        self._run(cli)
        headers = [h for _, h in sent]
        assert headers[0].get('Mcp-Session-Id') is None  # none until initialize returns one
        assert headers[1]['Mcp-Session-Id'] == 'sess-1' and headers[2]['Mcp-Session-Id'] == 'sess-1'
        assert all(h['X-API-Key'] == 'k' for h in headers)
        release = whisper_client.CONNECTOR_VERSION
        assert all(h['User-Agent'] == f'whisper-investigate/{release}' for h in headers)

    def test_auth_401(self, cli, monkeypatch):
        self._wire(cli, monkeypatch, [(401, b'{}', {})])
        with pytest.raises(cli.WhisperAuthError):
            self._run(cli)

    def test_content_text_fallback(self, cli, monkeypatch):
        """No structuredContent: parse the same envelope from content[0].text."""
        recorded = copy.deepcopy(RECORDED)
        del recorded['result']['structuredContent']
        self._wire(cli, monkeypatch, _mcp_responses(recorded))
        assert self._run(cli) == RESULT

    def test_jsonrpc_error(self, cli, monkeypatch):
        """What the server answered for the removed run_workflow tool."""
        error = {'code': -32602, 'message': 'Unknown tool: invalid_tool_name'}
        self._wire(cli, monkeypatch, _mcp_responses({'jsonrpc': '2.0', 'id': 2, 'error': error}))
        with pytest.raises(cli.WhisperQueryError, match='Unknown tool'):
            self._run(cli)

    @pytest.mark.parametrize(
        'result',
        [
            {'isError': True, 'content': [{'type': 'text', 'text': 'nope'}]},
            {'structuredContent': {'results': []}},
            {'structuredContent': {'results': ['a string']}},
            {'structuredContent': {'results': None}},
            {'structuredContent': {'results': [{'markdown': None, 'complete': True}]}},
            {'structuredContent': {'results': [{'markdown': ' '}]}},
            {'content': [{'type': 'text', 'text': '[1,2,3]'}]},
            {'content': [{'type': 'text', 'text': 'not json'}]},
            {},
        ],
    )
    def test_unusable_result_is_query_error(self, cli, monkeypatch, result):
        """Each shape is a clean WhisperQueryError: no traceback and no empty report."""
        self._wire(cli, monkeypatch, _mcp_responses({'jsonrpc': '2.0', 'id': 2, 'result': result}))
        with pytest.raises(cli.WhisperQueryError):
            self._run(cli)

    def test_network_error_is_transport(self, cli, monkeypatch):
        import urllib.error

        def boom(*a, **k):
            raise urllib.error.URLError('down')

        monkeypatch.setattr(cli, '_http_post', boom)
        with pytest.raises(cli.WhisperTransportError):
            self._run(cli)

    @pytest.mark.parametrize('status, exc', [(500, 'WhisperTransportError'), (404, 'WhisperQueryError')])
    def test_http_error_on_toolscall(self, cli, monkeypatch, status, exc):
        """run_tool has its own status taxonomy, independent of execute_query: 5xx is transport,
        a non-auth 4xx is a query error (the handshake succeeds, tools/call fails)."""
        self._wire(cli, monkeypatch, _mcp_responses({})[:2] + [(status, b'upstream', {})])
        with pytest.raises(getattr(cli, exc)):
            self._run(cli)

    def test_non_https_mcp_url_refused(self, cli):
        """The API key must never be sent over plain HTTP: refuse before any network call."""
        with pytest.raises(cli.WhisperError):
            self._run(cli, url='http://mcp.example/')

    def test_plain_http_to_this_host_is_allowed(self, cli, monkeypatch):
        """The same rule as the connector's, from the same function (check_url)."""
        self._wire(cli, monkeypatch, _mcp_responses(RECORDED))
        assert self._run(cli, url='http://127.0.0.1:8080/') == RESULT

    @pytest.mark.parametrize('result', ['text', ['text'], 5])
    def test_result_that_is_no_object(self, cli, monkeypatch, result):
        self._wire(cli, monkeypatch, _mcp_responses({'jsonrpc': '2.0', 'id': 2, 'result': result}))
        with pytest.raises(cli.WhisperQueryError):
            self._run(cli)


class TestParseJsonRpc:
    def test_json_body(self, cli):
        obj = cli._parse_jsonrpc(b'{"id":1,"x":2}', {'content-type': 'application/json'}, 1)
        assert obj['x'] == 2

    def test_sse_picks_matching_id(self, cli):
        body = _sse({'id': 1, 'a': 1}) + _sse({'id': 2, 'a': 2})
        assert cli._parse_jsonrpc(body, {'content-type': 'text/event-stream'}, 2)['a'] == 2

    def test_sse_picks_matching_id_not_last(self, cli):
        """The match is NOT the last frame — pins the id-match loop against the objs[-1]
        fallback (a trailing notification frame must not shadow the real result)."""
        body = _sse({'id': 2, 'a': 2}) + _sse({'id': 1, 'a': 1})  # match first, noise last
        assert cli._parse_jsonrpc(body, {'content-type': 'text/event-stream'}, 2)['a'] == 2

    def test_sse_no_match_falls_back_to_last(self, cli):
        """No frame matches want_id → the last frame is the best-effort fallback."""
        body = _sse({'id': 1, 'a': 1}) + _sse({'id': 9, 'a': 9})
        assert cli._parse_jsonrpc(body, {'content-type': 'text/event-stream'}, 2)['a'] == 9

    def test_empty_body(self, cli):
        assert cli._parse_jsonrpc(b'', {}, None) == {}

    def test_json_body_with_data_substring_not_misrouted(self, cli):
        """A JSON (not event-stream) body containing the substring 'data:' must parse as JSON,
        not be misrouted to the SSE parser and discarded (regression: substring dispatch)."""
        body = json.dumps({'id': 2, 'result': {'summary': 'Metadata: present, no data: gap'}}).encode()
        obj = cli._parse_jsonrpc(body, {'content-type': 'application/json'}, 2)
        assert obj['result']['summary'] == 'Metadata: present, no data: gap'

    def test_sse_without_header_still_parsed(self, cli):
        """If a server sends SSE but not the event-stream content-type, the JSON parse fails and
        we fall back to SSE framing (belt-and-braces)."""
        body = _sse({'id': 2, 'a': 2})
        assert cli._parse_jsonrpc(body, {'content-type': ''}, 2)['a'] == 2

    @pytest.mark.parametrize('body', [b'[1]', b'null', b'"data: x"', b'[' * 200_000, b'not json'])
    @pytest.mark.parametrize('sse', [False, True])
    def test_body_that_holds_no_object(self, cli, body, sse):
        headers = {'content-type': 'text/event-stream' if sse else 'application/json'}
        with pytest.raises(cli.WhisperQueryError):
            cli._parse_jsonrpc(b'data: ' + body + b'\n\n' if sse else body, headers, 2)


class TestRender:
    def test_markdown_is_the_servers_report(self, cli):
        md = cli.render_markdown(RESULT, 'github.com', 'indicator')
        assert md.startswith('# Whisper Investigation: github.com\n\n**Threat Investigation**\n')
        assert RESULT['markdown'].strip() in md

    def test_markdown_ends_with_coverage_and_truncations(self, cli):
        md = cli.render_markdown(RESULT, 'github.com', 'indicator')
        tail = md[md.index('## Coverage') :]
        assert '19 of 23 steps returned data (4 empty). No data is not proof of benign.' in tail
        assert '- whois-history:history: 10 of 30 rows not shown' in tail
        assert 'INCOMPLETE' not in tail

    def test_incomplete_run_names_the_steps(self, cli):
        """Coverage counters as live find_typosquats returned them. The skip reasons break down
        stepsSkipped, so they are not counted twice."""
        result = {
            'markdown': 'report',
            'complete': False,
            'coverage': {'stepsTotal': 20, 'stepsWithData': 17, 'stepsEmpty': 1, 'stepsSkipped': 2}
            | {'stepsNotRequested': 1},
            'incompleteSteps': [{'stepId': 'first-observed', 'status': 'skipped', 'reason': 'Not enabled.'}],
        }
        md = cli.render_markdown(result, 'x', 'typosquat')
        assert '17 of 20 steps returned data (1 empty, 2 skipped: 1 not requested).' in md
        assert 'INCOMPLETE' in md and '- first-observed: skipped (Not enabled.)' in md

    @pytest.mark.parametrize('value', [None, 'text', ['text'], {}])
    def test_odd_optional_fields_do_not_crash(self, cli, value):
        result = {'markdown': 'report', 'complete': False}
        result |= {'coverage': value, 'truncations': value, 'incompleteSteps': value}
        assert 'report' in cli.render_markdown(result, 'x', 'indicator')
        row = dict.fromkeys(
            ('feeds', 'actors', 'techniques', 'tags', 'signals', 'coverage', 'truncated'), value
        )
        assert '## Threat feeds' in cli.render_markdown(row, 'x', 'indicator-enrichment')

    def test_threat_context(self, cli):
        md = cli.render_markdown(CONTEXT_ROW, 'coachandcook.at', 'indicator-enrichment')
        assert '- Hagezi TIF Full (malware-distribution, threat, last seen 2026-11-22)' in md
        assert '- APT29 (G0016)' in md
        assert '- Security Account Manager (T1003.002)' in md
        assert '- not the full list: techniques' in md

    def test_json_is_the_result_object(self, cli):
        out = json.loads(cli.render_json(RESULT, 'github.com', 'indicator'))
        assert (out['ioc'], out['workflow'], out['tool']) == (
            'github.com',
            'indicator',
            'investigate_indicator',
        )
        assert {k: out[k] for k in RESULT} == RESULT


CONTROL = 'a\r\nb\x1b[2J\x1b]52;c;aGk=\x07 \x9b31m\x7f\rc\td'
CLEANED = 'a\nb\ufffd[2J\ufffd]52;c;aGk=\ufffd \ufffd31m\ufffd\ufffdc\td'


class TestTerminalSafety:
    """Reports quote text that the owner of a domain wrote, and a terminal obeys control characters."""

    def _main(self, cli, monkeypatch, *args, result=None):
        monkeypatch.setattr(cli, 'run_tool', lambda *a, **k: result or {'markdown': CONTROL})
        return cli.main(['evil.example', '--api-key', 'k', *args])

    def test_markdown_report(self, cli, monkeypatch, capsys):
        assert self._main(cli, monkeypatch) == 0
        assert CLEANED in capsys.readouterr().out

    def test_json_report_stays_valid(self, cli, monkeypatch, capsys):
        assert self._main(cli, monkeypatch, '--format', 'json') == 0
        out = capsys.readouterr().out
        assert not set(out) & set('\x1b\x07\x7f\x9b\r')
        assert json.loads(out)['markdown'].startswith('a\r\nb\x1b[2J')  # escaped, so a parser gets it

    @pytest.mark.parametrize('fmt', ['md', 'json'])
    def test_out_file(self, cli, monkeypatch, tmp_path, fmt):
        path = tmp_path / 'report'
        assert self._main(cli, monkeypatch, '--format', fmt, '--out', str(path)) == 0
        assert not set(path.read_bytes().decode()) & set('\x1b\x07\x7f\x9b\r')

    @pytest.mark.parametrize('error', ['WhisperAuthError', 'WhisperQueryError'])
    def test_error_text(self, cli, monkeypatch, capsys, error):
        def fail(*args):
            raise getattr(cli, error)(CONTROL)

        monkeypatch.setattr(cli, 'run_tool', fail)
        assert cli.main(['evil.example', '--api-key', 'k']) != 0
        assert CLEANED in capsys.readouterr().err

    @pytest.mark.parametrize(
        'args', [['x\x1b[2Jy'], ['a.example', 'x\x1b[2Jy'], ['a.example', '--workflow', '\x9b']]
    )
    def test_pasted_arguments(self, cli, capsys, args):
        try:
            assert cli.main(args) != 0
        except SystemExit as stop:  # argparse
            assert stop.code == 2
        assert not set(capsys.readouterr().err) & set('\x1b\x9b')

    def test_nesting_too_deep_to_print(self, cli, monkeypatch, capsys):
        nested = []
        for _ in range(100_000):
            nested = [nested]
        result = {'markdown': 'report', 'extra': nested}
        assert self._main(cli, monkeypatch, '--format', 'json', result=result) == cli.ERR_GENERAL
        assert 'nested too deeply' in capsys.readouterr().err


class TestKeyResolution:
    def test_flag_wins(self, cli):
        assert cli.resolve_cli_key('flag-key', {'WHISPER_API_KEY': 'env-key'}) == 'flag-key'

    def test_env_when_no_flag(self, cli):
        assert cli.resolve_cli_key(None, {'WHISPER_API_KEY': 'env-key'}) == 'env-key'

    def test_placeholder_flag_ignored(self, cli):
        assert cli.resolve_cli_key(cli.API_KEY_PLACEHOLDER, {}) is None


class TestMain:
    def _wire_run(self, cli, monkeypatch, exc=None):
        def fake(*a, **k):
            if exc:
                raise exc
            return RESULT

        monkeypatch.setattr(cli, 'run_tool', fake)

    def test_bad_ioc(self, cli):
        assert cli.main(['not!!an!!ioc']) == cli.ERR_BAD_IOC == 3

    def test_unknown_workflow_refused_locally(self, cli, capsys):
        """The fixture forbids network use, so this also proves that nothing was sent."""
        assert cli.main(['github.com', '--workflow', 'nope', '--api-key', 'k']) == 2
        err = capsys.readouterr().err
        assert "'nope'" in err and all(slug in err for slug in cli.TOOLS)

    @pytest.mark.parametrize(
        'slug, ioc',
        [
            ('attack-surface', '185.220.101.1'),
            ('bgp-hijack-exposure', 'github.com'),
            ('route-health', '1.1.1.1'),
            ('typosquat', 'AS15169'),
            ('indicator-enrichment', '1.1.1.0/24'),
        ],
    )
    def test_kind_the_tool_does_not_take(self, cli, capsys, slug, ioc):
        assert cli.main([ioc, '--workflow', slug, '--api-key', 'k']) == cli.ERR_BAD_IOC
        assert f'{slug} does not take' in capsys.readouterr().err

    def test_no_key(self, cli):
        """Valid IOC but no key anywhere → ERR_AUTH before any network call."""
        assert cli.main(['8.8.8.8']) == cli.ERR_AUTH

    def test_happy_path_stdout(self, cli, monkeypatch, capsys):
        self._wire_run(cli, monkeypatch)
        rc = cli.main(['evil.example', '--api-key', 'k'])
        assert rc == 0 and '# Whisper Investigation: evil.example' in capsys.readouterr().out

    def test_json_out_file(self, cli, monkeypatch, tmp_path):
        self._wire_run(cli, monkeypatch)
        f = tmp_path / 'r.json'
        rc = cli.main(['evil.example', '--api-key', 'k', '--format', 'json', '--out', str(f)])
        assert rc == 0 and json.loads(f.read_text())['workflow'] == 'indicator'

    def test_auth_error_exit(self, cli, monkeypatch):
        self._wire_run(cli, monkeypatch, exc=cli.WhisperAuthError('401'))
        assert cli.main(['evil.example', '--api-key', 'k']) == cli.ERR_AUTH

    def test_transport_error_exit(self, cli, monkeypatch):
        self._wire_run(cli, monkeypatch, exc=cli.WhisperTransportError('down'))
        assert cli.main(['evil.example', '--api-key', 'k']) == cli.ERR_GENERAL
