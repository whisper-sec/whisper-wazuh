"""Shared fixtures: load custom-whisper.py (hyphenated filename) as a module.

The shipped script keeps Wazuh's `<name>.py` naming convention, which is not
importable directly — load it via importlib once per session.
"""

import http.server
import importlib.util
import json
import sys
import threading
from pathlib import Path

import pytest

_WHISPER_DIR = Path(__file__).resolve().parent.parent / 'integrations' / 'whisper'
_SCRIPT = _WHISPER_DIR / 'custom-whisper.py'
_LOGS_SCRIPT = _WHISPER_DIR / 'whisper-logs.py'
# The connector does `import whisper_client` (its sibling in integrations/); put that dir on
# sys.path so the importlib-loaded connector resolves it — at runtime it is sys.path[0].
if str(_WHISPER_DIR) not in sys.path:
    sys.path.insert(0, str(_WHISPER_DIR))


def _load_module():
    spec = importlib.util.spec_from_file_location('whisper_integration', _SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules['whisper_integration'] = module
    spec.loader.exec_module(module)
    return module


def _load_logs_module():
    spec = importlib.util.spec_from_file_location('whisper_logs', _LOGS_SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules['whisper_logs'] = module
    spec.loader.exec_module(module)  # reuses sys.modules['whisper_integration'] as its `w`
    return module


@pytest.fixture(scope='session')
def whisper_module():
    return _load_module()


@pytest.fixture()
def wi(whisper_module, tmp_path, monkeypatch):
    """The module isolated for a test: logging to tmp, debug on, no real key/env leakage.

    KEY_FILE points into tmp (resolve_api_key reads the module global at call time) and
    the WHISPER_* env vars are cleared so main()-driving tests never read a developer's
    real credentials or config.
    """
    import whisper_client

    log_file = tmp_path / 'integrations.log'
    monkeypatch.setattr(whisper_module, 'LOG_FILE', str(log_file))
    monkeypatch.setattr(whisper_module, 'DEDUP_DB', str(tmp_path / 'whisper' / 'dedup.db'))
    monkeypatch.setattr(whisper_module, 'debug_enabled', True)
    # resolve_api_key reads whisper_client.KEY_FILE at call time — isolate it into tmp so a
    # main()-driven test never reads a developer's real /var/ossec/etc/whisper.key.
    monkeypatch.setattr(whisper_client, 'KEY_FILE', str(tmp_path / 'whisper.key'))
    for var in (
        'WHISPER_API_KEY',
        'WHISPER_API_URL',
        'WHISPER_DEDUP_TTL',
        'WHISPER_DEDUP_SCOPE',
        'WHISPER_DEADLINE',
        'WHISPER_MAX_IOCS',
        'WHISPER_EXTRA_ENRICHMENTS',
        'WHISPER_EXCLUDE_DOMAINS',
    ):
        monkeypatch.delenv(var, raising=False)

    # Hard no-network guard: the unit tier must never reach the live API. execute_query lives
    # in whisper_client and calls whisper_client._http_post, so the guard MUST land there.
    # Tests that exercise transport behavior monkeypatch it themselves (see the wc fixture).
    def _no_network(*args, **kwargs):
        raise AssertionError('unit tests must not reach the network — mock execute_query/_http_post')

    monkeypatch.setattr(whisper_client, '_http_post', _no_network)
    whisper_module._test_log_file = log_file  # convenience handle for assertions
    return whisper_module


_CLI_SCRIPT = _WHISPER_DIR / 'whisper-investigate.py'


@pytest.fixture(scope='session')
def cli_module():
    spec = importlib.util.spec_from_file_location('whisper_investigate', _CLI_SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules['whisper_investigate'] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def cli(cli_module, tmp_path, monkeypatch):
    """The whisper-investigate CLI isolated: no network (its _http_post binding is guarded),
    no key/env leakage, KEY_FILE in tmp. Tests that call the server override cli._http_post."""
    import whisper_client

    def _no_network(*args, **kwargs):
        raise AssertionError('mock cli._http_post in the test')

    monkeypatch.setattr(cli_module, '_http_post', _no_network)
    monkeypatch.setattr(whisper_client, 'KEY_FILE', str(tmp_path / 'whisper.key'))
    for var in ('WHISPER_API_KEY', 'WHISPER_MCP_URL'):
        monkeypatch.delenv(var, raising=False)
    return cli_module


@pytest.fixture()
def wc(tmp_path, monkeypatch):
    """The shared whisper_client module isolated for a transport/config test: no network,
    KEY_FILE in tmp. Transport tests override wc._http_post with their own sequence mock."""
    import whisper_client

    monkeypatch.setattr(whisper_client, 'KEY_FILE', str(tmp_path / 'whisper.key'))

    def _no_network(*args, **kwargs):
        raise AssertionError('mock whisper_client._http_post in the test')

    monkeypatch.setattr(whisper_client, '_http_post', _no_network)
    monkeypatch.setattr(whisper_client, 'log_api', lambda url, ms: None)
    return whisper_client


@pytest.fixture(scope='session')
def _shipped_http_post():
    """whisper_client._http_post itself, taken before any fixture puts a guard in its place."""
    import whisper_client

    return whisper_client._http_post


@pytest.fixture()
def opened(_shipped_http_post, monkeypatch):
    """The shipped _http_post with urllib's last step replaced: the list of requests that would have
    left this process. Every one is answered with zero rows. Ask for it after `wi` or `wc`."""
    import io
    import urllib.request
    from types import SimpleNamespace

    import whisper_client

    class Answer(io.BytesIO):
        status, headers, length = 200, {}, 0

    requests = []

    def fake_open(self, request, timeout=None):
        requests.append(SimpleNamespace(url=request.full_url, headers=dict(request.header_items())))
        return Answer(b'{"rows": []}')

    monkeypatch.setattr(urllib.request.OpenerDirector, 'open', fake_open)
    monkeypatch.setattr(whisper_client, '_http_post', _shipped_http_post)
    return requests


@pytest.fixture()
def local_api(_shipped_http_post, monkeypatch):
    """The shipped _http_post against a server on 127.0.0.1, for what only real sockets show. Set
    `answer` to (status, body) and, for a connection that drops early, `announced` to a larger size."""
    import whisper_client

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers['content-length']))
            server.keys.append(self.headers.get('X-API-Key'))
            status, body = server.answer
            self.send_response(status)
            self.send_header('content-length', str(server.announced or len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:
                pass  # the client stopped reading, which is what the size limit is for

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    server.answer, server.announced, server.keys = (200, b'{"rows": []}'), None, []
    server.url = f'http://127.0.0.1:{server.server_port}'
    monkeypatch.setattr(whisper_client, '_http_post', _shipped_http_post)
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01})
    thread.start()
    yield server
    server.shutdown()
    thread.join()
    server.server_close()


@pytest.fixture()
def router(wi, monkeypatch):
    """Route execute_query calls to canned rows; records every (cypher, params) call."""

    class Router:
        def __init__(self):
            self.routes = []  # (substring, ioc_filter, rows)
            self.calls = []
            self.advisories = []  # (substring, [kind, ...]) added to a matching response

        def advise(self, substring, *kinds):
            self.advisories.append((substring, kinds))

        def add(self, substring, rows, ioc=None):
            self.routes.append((substring, ioc, rows))

        def __call__(self, api_url, api_key, cypher, params=None, timeout=10, retries=3, advisories=None):
            self.calls.append((cypher, params))
            if advisories is not None:
                for substring, kinds in self.advisories:
                    if substring in cypher:
                        advisories.extend({'kind': k} for k in kinds)
            for substring, ioc, rows in self.routes:
                if substring in cypher and (
                    ioc is None or (params or {}).get('ioc', (params or {}).get('v')) == ioc
                ):
                    return rows if not callable(rows) else rows()
            return []

    r = Router()
    monkeypatch.setattr(wi, 'execute_query', r)
    return r


@pytest.fixture()
def replay(wi, monkeypatch, load_fixture):
    """replay('ipv4') answers every query of one recorded live run (tests/fixtures/graph_runs.json) with
    the response production gave it. A query that was not recorded fails the test, so a changed query
    has to be recorded again and cannot pass on a made-up answer."""

    def _start(run):
        recorded = load_fixture('graph_runs.json')['runs'][run]
        calls = []

        def execute(api_url, api_key, cypher, params=None, timeout=10, retries=3, advisories=None):
            calls.append((cypher, params))
            for entry in recorded:
                if entry['query'] == cypher and entry['params'] == params:
                    if advisories is not None:
                        advisories.extend(entry['advisories'])
                    return entry['rows']
            raise AssertionError(f'query not in the recording {run!r}: {cypher}')

        monkeypatch.setattr(wi, 'execute_query', execute)
        return calls

    return _start


@pytest.fixture()
def log_lines(wi):
    """Callable returning the vocabulary lines written so far."""

    def _read():
        path = wi._test_log_file
        return path.read_text().splitlines() if path.exists() else []

    return _read


@pytest.fixture()
def wl(wi, tmp_path, monkeypatch):
    """The whisper-logs poller isolated for a test.

    Depends on `wi` so the SAME enrichment module (`whisper_integration`) is loaded, isolated
    (KEY_FILE/DEDUP_DB in tmp, no network) FIRST — the logs module reuses it as its `w`, so the
    existing `router` fixture (which patches `wi.execute_query`) also routes the poller's calls.
    All logs paths point into tmp; WHISPER_LOGS_* env is cleared.
    """
    module = _load_logs_module()
    monkeypatch.setattr(module, 'LOG_FILE', str(tmp_path / 'whisper-logs.log'))
    monkeypatch.setattr(module, 'SPOOL_DEFAULT', str(tmp_path / 'whisper-agent-activity.json'))
    monkeypatch.setattr(module, 'STATE_DIR', str(tmp_path / 'whisper'))
    monkeypatch.setattr(module, 'CURSOR_DEFAULT', str(tmp_path / 'whisper' / 'logs-cursor'))
    # main() gives up root for good, which must not happen to a pytest process that runs as root.
    monkeypatch.setattr(module.os, 'geteuid', lambda: 1000)
    for var in (
        'WHISPER_LOGS_SINK',
        'WHISPER_LOGS_SPOOL',
        'WHISPER_LOGS_CURSOR',
        'WHISPER_LOGS_LIMIT',
        'WHISPER_LOGS_AGENT',
        'WHISPER_LOGS_KINDS',
    ):
        monkeypatch.delenv(var, raising=False)
    module._test_log_file = tmp_path / 'whisper-logs.log'
    module._tmp_path = tmp_path
    return module


@pytest.fixture()
def load_fixture():
    """Load a tests/fixtures/<name> JSON file."""
    fixtures = Path(__file__).resolve().parent / 'fixtures'

    def _load(name):
        return json.loads((fixtures / name).read_text())

    return _load


def _make_alert(**overrides):
    """A minimal realistic 4.14.5 alert; override nested parts per test."""
    alert = {
        'timestamp': '2026-07-05T10:00:00.000+0000',
        'id': '1751709600.123456',
        'rule': {'id': '5710', 'level': 5, 'groups': ['syslog', 'sshd', 'authentication_failed']},
        'agent': {'id': '001', 'name': 'dev-agent', 'ip': '172.19.0.5'},
        'manager': {'name': 'wazuh.manager'},
        'location': '/var/log/wazuh-demo.log',
        'full_log': 'Jul  5 10:00:00 server sshd[1234]: Failed password ...',
        'data': {},
    }
    alert.update(overrides)
    return alert


@pytest.fixture()
def make_alert():
    """Factory fixture — avoids importing conftest as a module (fragile across
    pytest import modes)."""
    return _make_alert


@pytest.fixture()
def write_alert(tmp_path):
    """Write a make_alert(...) dict to disk and return the path (for main()-driving tests)."""

    def _write(**overrides):
        path = tmp_path / 'test.alert'
        path.write_text(json.dumps(_make_alert(**overrides)))
        return str(path)

    return _write


@pytest.fixture(autouse=True)
def _reset_invocation_deadline():
    """custom-whisper's per-invocation deadline is a module global that main() stamps. main()
    resets it in a finally, but a test that sets it directly (or a crash mid-test) must never
    leak a stale stamp into the next test as a spurious 'deadline exceeded before request'."""
    yield
    module = sys.modules.get('whisper_integration')
    if module is not None and hasattr(module, '_INVOCATION_DEADLINE'):
        module._INVOCATION_DEADLINE = None
