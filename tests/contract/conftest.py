"""Fixtures for the live contract suite, and the report the workflow puts in the issue."""

import os
import sys
from pathlib import Path

import pytest
from live_bundle import DEFAULT_BUNDLE_DIR, LiveBundle

# The bundle directory is packaged as it is, so do not leave __pycache__ in it.
sys.dont_write_bytecode = True

_MAX_FAILURE_CHARS = 3000  # keeps the whole report under GitHub's 65,536 characters for one issue


def _api_key() -> 'str | None':
    return os.environ.get('WHISPER_API_KEY', '').strip() or None


@pytest.fixture(scope='session')
def bundle(tmp_path_factory):
    directory = Path(os.environ.get('WHISPER_BUNDLE_DIR') or DEFAULT_BUNDLE_DIR)
    return LiveBundle(directory, _api_key(), tmp_path_factory.mktemp('contract'))


@pytest.fixture(scope='session')
def needs_key():
    if not _api_key():
        pytest.skip('WHISPER_API_KEY is not set')


def _clean(text: str) -> str:
    """Text for a public issue: no key, and nothing that closes the code block early."""
    key = _api_key()
    if key:
        text = text.replace(key, '[key]')
    return text.replace('```', "'''")[:_MAX_FAILURE_CHARS]


def pytest_terminal_summary(terminalreporter):
    """Write the outcome as Markdown to $WHISPER_CONTRACT_REPORT."""
    path = os.environ.get('WHISPER_CONTRACT_REPORT')
    if not path:
        return
    stats = terminalreporter.stats
    lines = []
    failed = stats.get('failed', []) + stats.get('error', [])
    lines.append(f'{len(failed)} failed, {len(stats.get("passed", []))} passed.')
    for report in failed:
        name = report.nodeid.split('::')[-1]
        lines += ['', f'### {name}', '', '```text', _clean(report.longreprtext), '```']
    skipped = stats.get('skipped', [])
    if skipped:
        lines += ['', '### Not checked', '']
        for report in skipped:
            reason = report.longrepr[2] if isinstance(report.longrepr, tuple) else str(report.longrepr)
            lines.append(f'- `{report.nodeid.split("::")[-1]}`: {_clean(reason.removeprefix("Skipped: "))}')
    Path(path).write_text('\n'.join(lines) + '\n')
