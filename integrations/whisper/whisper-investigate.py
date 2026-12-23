#!/usr/bin/env python3
"""whisper-investigate: run one Whisper investigation against an indicator, on demand.

Unlike the per-alert connector (custom-whisper.py), this is started by an ANALYST and not by
integratord, so it takes flags and prints a Markdown or JSON report instead of injecting an alert.

Transport: the investigations are named tools on the MCP server (mcp.whisper.security), not on the
REST /api/query surface. This module speaks MCP Streamable-HTTP JSON-RPC (initialize, then
notifications/initialized, then tools/call) with the stdlib, and reuses whisper_client for the TLS
context, the WAF-safe transport and the auth / error taxonomy. TOOLS maps each --workflow slug to
its tool; names and arguments were checked against the live tools/list on 2026-12-23.

Runtime: the manager's bundled Python (3.10), stdlib only. Installs alongside the connector
in /var/ossec/integrations/ (whisper_client.py is its sibling on sys.path[0]).

Usage:
  whisper-investigate <indicator> [--workflow SLUG] [--format md|json] [--out FILE]
                                  [--api-key KEY] [--mcp-url URL] [--timeout SECONDS] [--verbose]
"""

import argparse
import http.client
import ipaddress
import json
import os
import re
import sys
import time
import unicodedata
import urllib.error
from typing import NamedTuple

from whisper_client import (
    API_KEY_PLACEHOLDER,
    CONNECTOR_VERSION,
    WhisperAuthError,
    WhisperError,
    WhisperQueryError,
    WhisperTransportError,
    _http_post,
    check_url,
    classify_domain,
    key_header,
    parse_ip,
    parse_object,
    resolve_api_key,
)

# The WAF blocks urllib's default UA on both hosts; use our own (whisper_client's rule).
USER_AGENT = f'whisper-investigate/{CONNECTOR_VERSION}'
DEFAULT_MCP_URL = 'https://mcp.whisper.security/'
MCP_PROTOCOL_VERSION = '2025-06-18'
DEFAULT_WORKFLOW = 'indicator'
# The call blocks until the whole investigation is done, so allow far more than a graph query.
DEFAULT_TIMEOUT = 90

# Exit codes: 2 usage (argparse, unknown --workflow), 3 bad indicator, 8 terminal auth (mirrors the
# connector's ERR_AUTH), 1 other.
ERR_USAGE = 2
ERR_BAD_IOC = 3
ERR_AUTH = 8
ERR_GENERAL = 1

DOMAIN = frozenset({'domain'})
ANY_KIND = frozenset({'domain', 'ipv4', 'ipv6', 'asn', 'prefix'})


class Tool(NamedTuple):
    name: str  # the MCP tool
    argument: str  # the tool argument that takes the indicator
    kinds: 'frozenset[str]'  # the indicator kinds the tool accepts
    title: str  # the report heading


# slug -> tool. A slug outside this table is refused before any call: the server would only
# answer "unknown tool", which does not tell the analyst what to type instead.
TOOLS = {
    'indicator': Tool('investigate_indicator', 'indicator', ANY_KIND, 'Threat Investigation'),
    'indicator-enrichment': Tool(
        'get_threat_context', 'indicator', frozenset({'domain', 'ipv4', 'ipv6'}), 'Threat Context'
    ),
    'attack-surface': Tool('map_attack_surface', 'domain', DOMAIN, 'Attack-Surface Mapper'),
    'typosquat': Tool('find_typosquats', 'domain', DOMAIN, 'Typosquat & Brand-Impersonation Scan'),
    'subdomain-takeover': Tool('find_subdomain_takeovers', 'domain', DOMAIN, 'Subdomain Takeover Detection'),
    'bgp-hijack-exposure': Tool(
        'check_bgp_hijack_exposure', 'asn', frozenset({'asn'}), 'BGP Hijack & Routing-Hygiene Audit'
    ),
    'build-takedown-evidence-package': Tool(
        'build_takedown_package', 'domain', DOMAIN, 'Takedown Evidence Package'
    ),
    'infrastructure-mapping': Tool(
        'map_infrastructure', 'target', ANY_KIND, 'Digital Infrastructure Mapping'
    ),
    'supply-chain': Tool('map_supply_chain', 'domain', DOMAIN, 'Supply-Chain Dependency Mapping'),
    'nameserver-hijack-dns-consistency': Tool(
        'audit_dns_delegation', 'domain', DOMAIN, 'Nameserver & DNS Delegation Audit'
    ),
    'route-health': Tool(
        'check_route_health', 'target', frozenset({'asn', 'prefix'}), 'Network & Routing Report'
    ),
}

_KIND_NAMES = {
    'domain': 'domain',
    'ipv4': 'IPv4 address',
    'ipv6': 'IPv6 address',
    'asn': 'ASN',
    'prefix': 'network prefix',
}

_ASN_RE = re.compile(r'(?:AS)?([0-9]{1,10})', re.IGNORECASE)


# --- output -------------------------------------------------------------------------------
def printable(text: str) -> str:
    """`text` with every control character except newline and tab replaced. A report quotes records
    their owners wrote (WHOIS, DNS, web pages), and a terminal obeys control characters."""
    text = text.replace('\r\n', '\n')
    return ''.join(c if c in '\n\t' or unicodedata.category(c) != 'Cc' else '\ufffd' for c in text)


def say(msg: str) -> None:
    print(printable(f'whisper-investigate: {msg}'), file=sys.stderr)


def log_verbose(enabled: bool, msg: str) -> None:
    if enabled:
        say(msg)


# --- IOC detection ------------------------------------------------------------------------
def detect_ioc_type(ioc: str) -> 'tuple[str, str] | None':
    """(normalized value, 'ipv4'|'ipv6'|'asn'|'prefix'|'domain'), or None when it is none of them.

    Reuses the connector's IOC primitives but NOT its is_global guard: an analyst may
    deliberately investigate a private/reserved address, so we don't reject those here.
    """
    ioc = ioc.strip()
    ip = parse_ip(ioc)
    if ip is not None:
        return str(ip), ('ipv4' if ip.version == 4 else 'ipv6')
    asn = _ASN_RE.fullmatch(ioc)
    if asn is not None:
        number = int(asn.group(1))
        return (f'AS{number}', 'asn') if 0 < number < 2**32 else None
    if '/' in ioc:
        try:
            return str(ipaddress.ip_network(ioc, strict=False)), 'prefix'
        except ValueError:
            return None
    domain = classify_domain(ioc)
    if domain is not None:
        return domain, 'domain'
    return None


# --- MCP Streamable-HTTP JSON-RPC client --------------------------------------------------
def _parse_jsonrpc(raw: bytes, resp_headers: dict, want_id: 'int | None') -> dict:
    """One JSON-RPC object from an MCP response — the body is EITHER application/json (one
    object) OR text/event-stream (SSE frames `data: {...}`), so handle both and pick the
    frame whose id matches the request."""
    text = raw.decode('utf-8', 'replace')
    ct = resp_headers.get('content-type', '')
    # Dispatch on the content-type ONLY — a JSON body can legitimately contain the substring
    # "data:" (e.g. "Metadata: ..." or a data: URI), and scanning for it would misroute a valid
    # JSON response to the SSE parser and silently drop it. JSON is the default; SSE is used only
    # when the header says so (or as a last-resort fallback if a JSON parse fails but data: frames
    # are present — a server that sent SSE without the header).
    if 'text/event-stream' not in ct:
        stripped = text.strip()
        if not stripped:
            return {}  # e.g. a 202 for the initialized notification
        try:
            return parse_object(stripped)
        except WhisperQueryError:
            if not any(line.startswith('data:') for line in text.splitlines()):
                raise
            # else: fall through and try SSE framing
    objs = []
    unusable = None
    for line in text.splitlines():
        if line.startswith('data:'):
            chunk = line[5:].strip()
            if chunk:
                try:
                    objs.append(parse_object(chunk))
                except WhisperQueryError as exc:
                    unusable = exc
    for obj in objs:
        if obj.get('id') == want_id:
            return obj
    if unusable and not objs:
        raise unusable
    return objs[-1] if objs else {}


def _result_text(result: dict) -> str:
    content = result.get('content')
    if isinstance(content, list) and content and isinstance(content[0], dict):
        return str(content[0].get('text', ''))
    return ''


def run_tool(mcp_url: str, api_key: str, slug: str, ioc: str, timeout: int, verbose: bool = False) -> dict:
    """Run the tool behind `slug` via MCP and return its result object.

    The investigation tools answer {results: [{markdown, summary, coverage, ...}]};
    get_threat_context answers {rows: [{feeds, actors, ...}]}. Either way that is one object.

    Raises WhisperAuthError (401/403), WhisperTransportError (network / 5xx), or
    WhisperQueryError (JSON-RPC error, tool error, malformed body).
    """
    # The X-API-Key is sent to whatever --mcp-url names, so refuse a bad one before the handshake.
    check_url(mcp_url, sends_key=True)
    tool = TOOLS[slug]
    session = {'id': None}

    def call(payload: dict, want_id: 'int | None') -> dict:
        headers = {
            'Content-Type': 'application/json',
            'Accept': 'application/json, text/event-stream',
            **key_header(api_key),
            'User-Agent': USER_AGENT,
            'MCP-Protocol-Version': MCP_PROTOCOL_VERSION,
        }
        if session['id']:
            headers['Mcp-Session-Id'] = session['id']
        started = time.monotonic()
        try:
            status, raw, resp_headers = _http_post(mcp_url, payload, headers, timeout)
        except (urllib.error.URLError, OSError, http.client.HTTPException) as exc:
            raise WhisperTransportError(f'MCP transport error: {exc}') from exc
        log_verbose(
            verbose,
            f'{payload.get("method")} -> HTTP {status} ({int((time.monotonic() - started) * 1000)}ms)',
        )
        if resp_headers.get('mcp-session-id'):
            session['id'] = resp_headers['mcp-session-id']
        if status in (401, 403):
            raise WhisperAuthError(f'HTTP {status} from MCP server (check --api-key)')
        if status >= 500:
            raise WhisperTransportError(f'HTTP {status} from MCP server')
        if status >= 400:
            raise WhisperQueryError(f'HTTP {status} from MCP server: {raw[:300].decode("utf-8", "replace")}')
        return _parse_jsonrpc(raw, resp_headers, want_id)

    def check_rpc(obj: dict) -> None:
        if isinstance(obj.get('error'), dict):
            err = obj['error']
            raise WhisperQueryError(f'MCP error {err.get("code")}: {err.get("message")}')

    # 1) initialize — capture the session id from the response header
    check_rpc(
        call(
            {
                'jsonrpc': '2.0',
                'id': 1,
                'method': 'initialize',
                'params': {
                    'protocolVersion': MCP_PROTOCOL_VERSION,
                    'capabilities': {},
                    'clientInfo': {'name': 'whisper-investigate', 'version': CONNECTOR_VERSION},
                },
            },
            1,
        )
    )
    # 2) initialized notification (no id / no result body expected)
    call({'jsonrpc': '2.0', 'method': 'notifications/initialized'}, None)
    # 3) tools/call: the blocking run
    resp = call(
        {
            'jsonrpc': '2.0',
            'id': 2,
            'method': 'tools/call',
            'params': {'name': tool.name, 'arguments': {tool.argument: ioc}},
        },
        2,
    )
    check_rpc(resp)
    result = resp.get('result') or {}
    if not isinstance(result, dict):
        raise WhisperQueryError(f'{tool.name} returned no result object')
    if result.get('isError'):
        raise WhisperQueryError(f'{tool.name} returned an error: {_result_text(result)[:300]}')
    # The envelope is structuredContent, or the same object as a string in content[0].text.
    # Guard EVERY server-supplied shape with isinstance: a non-dict (array/scalar) must raise a
    # clean WhisperQueryError, never an AttributeError that escapes main() as a traceback.
    envelope = result.get('structuredContent')
    if not isinstance(envelope, dict):
        try:
            envelope = parse_object(_result_text(result))
        except WhisperQueryError as exc:
            raise WhisperQueryError(f'{tool.name} returned no result object') from exc
    items = envelope.get('results', envelope.get('rows'))
    if not isinstance(items, list) or not items or not isinstance(items[0], dict):
        raise WhisperQueryError(f'{tool.name} returned no results')
    found = items[0]
    # An empty report must not look like a clean one, so a missing report is an error.
    if 'results' in envelope and not (isinstance(found.get('markdown'), str) and found['markdown'].strip()):
        raise WhisperQueryError(f'{tool.name} returned no report')
    return found


# --- report rendering ---------------------------------------------------------------------
def _dicts(value: object) -> 'list[dict]':
    """The dict items of a server-supplied list; [] for a JSON null or any other shape."""
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


# coverage counter -> how the report words it.
_COVERAGE_GAPS = (
    ('stepsEmpty', 'empty'),
    ('stepsNoCoverage', 'not covered'),
    ('stepsTruncated', 'truncated'),
    ('stepsError', 'failed'),
    ('stepsUnreported', 'not reported'),
    ('stepsSkipped', 'skipped'),  # last, because the reasons below follow it
)
# These count the skipped steps again, by reason, so they must not be added to the gaps.
_SKIP_REASONS = (
    ('stepsOutOfDepth', 'out of depth'),
    ('stepsNotApplicable', 'not applicable'),
    ('stepsNotRequested', 'not requested'),
)


def _coverage_lines(result: dict) -> 'list[str]':
    cov = result.get('coverage')
    if not isinstance(cov, dict):
        return []
    line = f'{cov.get("stepsWithData", 0)} of {cov.get("stepsTotal", 0)} steps returned data'
    gaps = ', '.join(f'{cov[key]} {label}' for key, label in _COVERAGE_GAPS if cov.get(key))
    reasons = ', '.join(f'{cov[key]} {label}' for key, label in _SKIP_REASONS if cov.get(key))
    if gaps:
        line += f' ({gaps}: {reasons})' if reasons else f' ({gaps})'
    out = ['', '## Coverage', '', f'{line}. No data is not proof of benign.']
    if result.get('complete') is False:
        out += ['', 'This investigation is INCOMPLETE. Steps without an answer:', '']
        for step in _dicts(result.get('incompleteSteps')):
            reason = f' ({step["reason"]})' if step.get('reason') else ''
            out.append(f'- {step.get("stepId")}: {step.get("status")}{reason}')
    return out


def _truncation_lines(result: dict) -> 'list[str]':
    cuts = _dicts(result.get('truncations'))
    if not cuts:
        return []
    out = ['', '## Truncations', '']
    for cut in cuts:
        where = cut.get('target') or cut.get('layer') or 'report'
        what = cut.get('kind') or 'items'
        if cut.get('of') is not None:
            out.append(f'- {where}: {cut.get("dropped", "?")} of {cut["of"]} {what} not shown')
        else:
            out.append(f'- {where}: {cut.get("dropped", "some")} {what} not shown')
    return out


def _day(epoch_ms: object) -> str:
    if not isinstance(epoch_ms, (int, float)):
        return 'unknown'
    return time.strftime('%Y-%m-%d', time.gmtime(epoch_ms / 1000))


def _context_lines(row: dict) -> 'list[str]':
    """get_threat_context answers with one row and no server-side report, so list it here."""
    out = ['## Threat feeds', '']
    feeds = _dicts(row.get('feeds'))
    for feed in feeds:
        kind = 'threat' if feed.get('isThreat') else 'not a threat list'
        seen = _day(feed.get('lastSeen'))  # a feed that stopped listing it long ago is still here
        out.append(
            f'- {feed.get("name") or feed.get("feedId")} ({feed.get("category")}, {kind}, last seen {seen})'
        )
    if not feeds:
        out.append('- none')
    for key, title in (
        ('actors', 'Threat actors'),
        ('techniques', 'ATT&CK techniques'),
        ('tags', 'Tags'),
        ('signals', 'Signals'),
    ):
        items = row.get(key) if isinstance(row.get(key), list) else []
        out += ['', f'## {title}', '']
        out += [f'- {_context_item(item)}' for item in items] or ['- none']
    cov = row.get('coverage')
    if isinstance(cov, dict):
        out += ['', '## Coverage', '', ', '.join(f'{k}: {v}' for k, v in cov.items())]
        out.append('Attribution data is sparse: an empty actor list does not mean "no actor".')
    cut = row.get('truncated')
    if isinstance(cut, list) and cut:
        out += ['', '## Truncations', '', f'- not the full list: {", ".join(str(t) for t in cut)}']
    return out


def _context_item(item: object) -> str:
    if not isinstance(item, dict):
        return str(item)
    name = item.get('name') or item.get('id')
    if name is None:
        return json.dumps(item, ensure_ascii=False)
    ident = item.get('id')
    return f'{name} ({ident})' if ident and ident != name else str(name)


def render_markdown(result: dict, ioc: str, slug: str) -> str:
    """The server's own report, then what it covered and what it left out."""
    out = [f'# Whisper Investigation: {ioc}', '', f'**{TOOLS[slug].title}**', '']
    if 'markdown' in result:
        out += [result['markdown'].strip(), *_coverage_lines(result), *_truncation_lines(result)]
    else:
        out += _context_lines(result)
    out.append('')
    return '\n'.join(out)


def render_json(result: dict, ioc: str, slug: str) -> str:
    """The server's result object, plus what was asked and which tool answered."""
    asked = {'ioc': ioc, 'workflow': slug, 'tool': TOOLS[slug].name}
    return json.dumps({**asked, **result, **asked}, indent=2, ensure_ascii=False)


def render(result: dict, ioc: str, slug: str, fmt: str) -> str:
    try:
        return (render_json if fmt == 'json' else render_markdown)(result, ioc, slug)
    except RecursionError as exc:
        raise WhisperQueryError('the report is nested too deeply to print') from exc


# --- CLI ----------------------------------------------------------------------------------
def resolve_cli_key(flag_key: 'str | None', environ: dict) -> 'str | None':
    """Flag-first for a CLI (an explicit --api-key must win), then env → key file."""
    if flag_key:
        flag_key = flag_key.strip()
        if flag_key and flag_key != API_KEY_PLACEHOLDER:
            return flag_key
    return resolve_api_key('', environ)  # env → key file


class _Parser(argparse.ArgumentParser):
    def error(self, message: str):
        super().error(printable(message))  # it quotes the arguments, which can be pasted text


def build_parser() -> argparse.ArgumentParser:
    p = _Parser(
        prog='whisper-investigate',
        description='Run a Whisper investigation against one indicator and print a report.',
    )
    p.add_argument('ioc', help='the indicator: domain, IP, ASN (AS15169 or 15169) or network prefix')
    p.add_argument(
        '--workflow',
        default=DEFAULT_WORKFLOW,
        help=f'investigation to run (default: {DEFAULT_WORKFLOW}). One of: {", ".join(sorted(TOOLS))}',
    )
    p.add_argument('--format', choices=('md', 'json'), default='md', help='report format (default: md)')
    p.add_argument('--out', help='write the report to FILE instead of stdout')
    p.add_argument('--api-key', help='Whisper API key (else $WHISPER_API_KEY, else the key file)')
    p.add_argument(
        '--mcp-url',
        default=os.environ.get('WHISPER_MCP_URL', DEFAULT_MCP_URL),
        help=f'MCP server URL (default: {DEFAULT_MCP_URL})',
    )
    p.add_argument(
        '--timeout',
        type=int,
        default=DEFAULT_TIMEOUT,
        help=f'per-call HTTP timeout, seconds (default: {DEFAULT_TIMEOUT})',
    )
    p.add_argument('--verbose', action='store_true', help='log request timing to stderr')
    return p


def main(argv: 'list[str]') -> int:
    args = build_parser().parse_args(argv)

    tool = TOOLS.get(args.workflow)
    if tool is None:
        say(f'unknown workflow {args.workflow!r}. Valid: {", ".join(sorted(TOOLS))}')
        return ERR_USAGE

    detected = detect_ioc_type(args.ioc)
    if detected is None:
        say(f'not a recognizable indicator (domain, IP, ASN or prefix): {args.ioc}')
        return ERR_BAD_IOC
    ioc, kind = detected
    if kind not in tool.kinds:
        takes = ', '.join(name for k, name in _KIND_NAMES.items() if k in tool.kinds)
        say(
            f'{args.workflow} does not take an indicator of type {_KIND_NAMES[kind]} ({ioc}). '
            f'It takes: {takes}'
        )
        return ERR_BAD_IOC

    api_key = resolve_cli_key(args.api_key, os.environ)
    if not api_key:
        say('no API key (pass --api-key, set $WHISPER_API_KEY, or the key file)')
        return ERR_AUTH

    try:
        result = run_tool(args.mcp_url, api_key, args.workflow, ioc, args.timeout, args.verbose)
        report = printable(render(result, ioc, args.workflow, args.format))
    except WhisperAuthError as exc:
        say(f'authentication failed — {exc}')
        return ERR_AUTH
    except WhisperError as exc:
        say(str(exc))
        return ERR_GENERAL

    if args.out:
        try:
            with open(args.out, 'w', encoding='utf-8') as f:
                f.write(report + ('\n' if not report.endswith('\n') else ''))
        except OSError as exc:
            say(f'cannot write {args.out}: {exc}')
            return ERR_GENERAL
        say(f'report written to {args.out}')
    else:
        print(report)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
