"""Load one copy of the shipped bundle and record what it sends to the live Whisper API.

The checks drive the bundle's own enrich() and watch its transport seam (whisper_client._http_post),
so they see every real query and answer without knowing how the connector builds them. Nothing here
may depend on connector internals that a release can change: WHISPER_BUNDLE_DIR can point the suite
at an older bundle.
"""

import importlib
import importlib.util
import json
import re
import sys
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_BUNDLE_DIR = Path(__file__).resolve().parents[2] / 'integrations' / 'whisper'

# Without a key the API allows 100 queries an hour from one address, one at a time. The suite stays
# well under that, and stops sending when it reaches this number, so a bug here cannot spend it all.
KEYLESS_BUDGET = 60
# Pause between two requests. The keyless slot is released shortly after the answer, so back-to-back
# requests can still get a 429.
KEYLESS_PAUSE = 1.0
KEYED_PAUSE = 0.2
TIMEOUT = 20
RETRIES = 2

# One indicator per type, as the alert field that carries it to the connector.
ALERTS = {
    'ipv4': {'data': {'srcip': '8.8.8.8'}},
    'ipv6': {'data': {'srcip': '2606:4700:4700::1111'}},
    'domain': {'data': {'dns': {'rrname': 'github.com'}}},
    # the EICAR test file
    'hash': {
        'syscheck': {'sha256_after': '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f'}
    },
    'cve': {'data': {'vulnerability': {'cve': 'CVE-2021-44228', 'status': 'Active'}}},
    'ja3': {'data': {'tls': {'ja3': {'hash': '51c64c77e60f3980eea90869b68c58a8'}}}},
    'url': {'data': {'url': 'https://github.com/whisper-sec/whisper-wazuh'}},
}


class StopRun(Exception):
    """Send nothing more: the query budget is used up or the API says the quota is spent. Not a
    Whisper error on purpose, so the connector's own error handling lets it through."""


@dataclass
class Call:
    query: str
    params: str
    status: int
    body: object  # the parsed JSON answer, or the raw text when it is not JSON

    @property
    def accepted(self) -> bool:
        refused = isinstance(self.body, dict) and self.body.get('success') is False
        return 200 <= self.status < 300 and not refused

    @property
    def rows(self) -> 'list[dict]':
        rows = self.body.get('rows') if isinstance(self.body, dict) else None
        return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []

    def describe(self) -> str:
        reason = self.body
        if isinstance(reason, dict):
            reason = reason.get('detail') or reason.get('error') or reason.get('title') or reason
        return f'HTTP {self.status}: {" ".join(str(reason).split())[:300]}\n    {self.query[:200]}'


@dataclass
class Run:
    """One enrich() call: what it sent, and the envelope it built (None when it raised)."""

    kind: str
    keyed: bool
    calls: 'list[Call]' = field(default_factory=list)
    envelope: 'dict | None' = None
    error: str = ''

    @property
    def label(self) -> str:
        return f'{self.kind} {"with a key" if self.keyed else "without a key"}'

    def refused(self) -> 'list[Call]':
        """The queries whose LAST answer is not a success: a retried 429 or 503 is not a refusal."""
        last = {(c.query, c.params): c for c in self.calls}
        return [c for c in last.values() if not c.accepted]


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class LiveBundle:
    def __init__(self, directory: Path, api_key: 'str | None', scratch: Path):
        self.directory = directory.resolve()
        self.api_key = api_key
        sys.path.insert(0, str(self.directory))
        sys.modules.pop('whisper_client', None)
        self.client = importlib.import_module('whisper_client')
        loaded_from = Path(self.client.__file__).resolve().parent
        if loaded_from != self.directory:
            raise RuntimeError(f'whisper_client came from {loaded_from}, not from {self.directory}')
        self.connector = _load('contract_connector', self.directory / 'custom-whisper.py')
        self.connector.LOG_FILE = str(scratch / 'integrations.log')
        self.cli = _load('contract_cli', self.directory / 'whisper-investigate.py')

        self.keyless_sent = 0
        self._send = self.client._http_post
        self.client._http_post = self._record
        self._calls: list[Call] = []
        self._last_answer = 0.0
        self._quota_spent = {True: '', False: ''}
        self._runs: dict[tuple[str, bool], Run] = {}
        self._supported: dict[str, str | None] = {}

    def _record(self, url, body, headers, timeout):
        keyed = bool(headers.get('X-API-Key'))
        if self._quota_spent[keyed]:
            raise StopRun(self._quota_spent[keyed])
        if not keyed and self.keyless_sent >= KEYLESS_BUDGET:
            raise StopRun(f'the keyless budget of {KEYLESS_BUDGET} queries is used up')
        wait = self._last_answer + (KEYED_PAUSE if keyed else KEYLESS_PAUSE) - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        if not keyed:
            self.keyless_sent += 1
        query, params = str(body.get('query')), json.dumps(body.get('parameters'), sort_keys=True)
        try:
            status, raw, answer_headers = self._send(url, body, headers, timeout)
        except Exception as exc:
            # Recorded, because the connector turns a lost context query into a note and goes on.
            self._calls.append(Call(query, params, 0, f'no answer ({exc})'))
            raise
        finally:
            self._last_answer = time.monotonic()
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = raw.decode('utf-8', 'replace')
        call = Call(query, params, status, parsed)
        self._calls.append(call)
        # A long Retry-After is a spent hourly or daily quota. Every later query would get the same.
        retry_after = str(answer_headers.get('retry-after') or '')
        if status == 429 and retry_after.isdigit() and int(retry_after) > 30:
            self._quota_spent[keyed] = f'query quota spent, {call.describe()}'
        return status, raw, answer_headers

    def indicator(self, kind: str) -> 'str | None':
        """The indicator of this type as the bundle extracts it, None when it does not support it."""
        if kind not in self._supported:
            found = self.connector.extract_iocs(ALERTS[kind])
            # Whole URLs are an opt-in with an extractor of their own; older bundles have neither.
            if kind == 'url' and hasattr(self.connector, 'extract_urls'):
                found = self.connector.extract_urls(ALERTS[kind])
            self._supported[kind] = next((row[0] for row in found if row[1] == kind), None)
        return self._supported[kind]

    def run(self, kind: str, keyed: bool) -> Run:
        """enrich() for one indicator with every opt-in on, sent once per session."""
        if (kind, keyed) in self._runs:
            return self._runs[kind, keyed]
        run = self._runs[kind, keyed] = Run(kind, keyed)
        self._calls = run.calls
        source_ref = {
            'rule_id': '0',
            'alert_id': '0',
            'agent_id': '000',
            'field_path': '',
            'original_full_log': '',
        }
        try:
            payload = self.connector.enrich(
                self.indicator(kind),
                kind,
                f'{kind}|contract',
                source_ref,
                self.client.DEFAULT_API_URL,
                self.api_key if keyed else None,
                TIMEOUT,
                RETRIES,
                frozenset(self.connector.KNOWN_EXTRA_ENRICHMENTS),
            )
            run.envelope = payload['whisper']
        except Exception as exc:  # noqa: BLE001 - any failure is a finding, reported by the check
            run.error = f'{type(exc).__name__}: {exc}'
        return run

    def runs(self) -> 'list[Run]':
        """Every enrichment this session can do: without a key, then with one when it is set."""
        plans = (False, True) if self.api_key else (False,)
        return [self.run(kind, keyed) for keyed in plans for kind in ALERTS if self.indicator(kind)]

    def query(self, cypher: str, keyed: bool = False) -> 'list[dict]':
        """One query of the suite's own, through the shipped client."""
        self._calls = []
        key = self.api_key if keyed else None
        return self.client.execute_query(self.client.DEFAULT_API_URL, key, cypher, None, TIMEOUT, RETRIES)

    def mcp_tools(self) -> 'dict[str, dict]':
        """tools/list of the MCP server: tool name -> its input schema's properties."""
        headers = {
            'Content-Type': 'application/json',
            'Accept': 'application/json, text/event-stream',
            'X-API-Key': self.api_key,
            'User-Agent': self.cli.USER_AGENT,
            'MCP-Protocol-Version': self.cli.MCP_PROTOCOL_VERSION,
        }

        def rpc(method: str, params: dict, want_id: 'int | None') -> dict:
            body = {'jsonrpc': '2.0', 'method': method, 'params': params}
            if want_id is not None:
                body['id'] = want_id
            status, raw, answer_headers = self._send(self.cli.DEFAULT_MCP_URL, body, headers, TIMEOUT)
            if not 200 <= status < 300:
                raise AssertionError(f'MCP {method} answered HTTP {status}: {raw[:300]!r}')
            if answer_headers.get('mcp-session-id'):
                headers['Mcp-Session-Id'] = answer_headers['mcp-session-id']
            text = raw.decode('utf-8', 'replace')
            # The server answers as plain JSON or as one server-sent event per message.
            if 'text/event-stream' in answer_headers.get('content-type', ''):
                events = [json.loads(line[5:]) for line in text.splitlines() if line.startswith('data:')]
                return next((e for e in events if e.get('id') == want_id), {})
            return json.loads(text) if text.strip() else {}

        client_info = {'name': 'whisper-wazuh-contract', 'version': '1'}
        hello = {
            'protocolVersion': self.cli.MCP_PROTOCOL_VERSION,
            'capabilities': {},
            'clientInfo': client_info,
        }
        rpc('initialize', hello, 1)
        rpc('notifications/initialized', {}, None)
        tools: dict[str, dict] = {}
        cursor = None
        for page in range(2, 20):
            answer = rpc('tools/list', {'cursor': cursor} if cursor else {}, page)
            result = answer.get('result') or {}
            for tool in result.get('tools') or []:
                tools[tool['name']] = (tool.get('inputSchema') or {}).get('properties') or {}
            cursor = result.get('nextCursor')
            if not cursor:
                break
        return tools

    def rule_fields(self, rule_id: str, name: str) -> 'list[tuple[str, bool]]':
        """(pattern, negated) for each <field name=...> of one rule in whisper_rules.xml."""
        text = (self.directory / 'whisper_rules.xml').read_text()
        # A Wazuh rules file may hold several top-level groups, which is not one XML document.
        root = ET.fromstring(f'<rules>{text}</rules>')
        fields = root.findall(f".//rule[@id='{rule_id}']/field[@name='{name}']")
        return [((f.text or '').strip(), f.get('negate') == 'yes') for f in fields]


def matches_all(value: str, fields: 'list[tuple[str, bool]]') -> bool:
    return all(bool(re.search(pattern, value)) != negated for pattern, negated in fields)
