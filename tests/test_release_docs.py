"""The documents a release ships: links that resolve, and versions that are safe to install."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DOCS = sorted(
    p
    for p in (
        *ROOT.glob('*.md'),
        *ROOT.glob('docs/**/*.md'),
        *ROOT.glob('dev/*.md'),
        *ROOT.glob('contrib/**/*.md'),
    )
    if p.is_file()
)
# The first release that never writes the API key to ossec.log.
OLDEST_SAFE_PIN = (1, 3, 0)


def _prose(path):
    """The text without fenced code, where `#` starts a comment and not a heading."""
    return re.sub(r'^(```|~~~).*?^\1', '', path.read_text(), flags=re.M | re.S)


def _anchors(path):
    """The anchors GitHub gives to the headings of a file."""
    seen, anchors = {}, set()
    for heading in re.findall(r'^#{1,6} +(.+?)\s*$', _prose(path), re.M):
        text = re.sub(r'!?\[([^]]*)]\([^)]*\)', r'\1', heading).lower()
        slug = re.sub(r'[^\w\- ]', '', text).replace(' ', '-')
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        anchors.add(f'{slug}-{count}' if count else slug)
    return anchors


def _broken_links(path):
    broken = []
    for target in re.findall(r'\]\(([^)\s]+)\)', _prose(path)):
        if re.match(r'[a-z]+:', target):
            continue
        name, _, anchor = target.partition('#')
        file = (path.parent / name).resolve() if name else path
        if not file.exists() or (anchor and file.suffix == '.md' and anchor not in _anchors(file)):
            broken.append(target)
    return broken


@pytest.mark.parametrize('path', DOCS, ids=lambda p: str(p.relative_to(ROOT)))
def test_relative_links_and_anchors_resolve(path):
    assert _broken_links(path) == []


def test_the_link_check_sees_what_is_broken(tmp_path):
    (tmp_path / 'b.md').write_text('# Two words, `code`\n## Twice\n## Twice\n```\n# comment\n```\n')
    good = ['b.md', 'b.md#two-words-code', 'b.md#twice', 'b.md#twice-1', 'https://example.com/x']
    bad = ['c.md', 'b.md#comment', 'b.md#twice-2', '#here']
    page = tmp_path / 'a.md'
    page.write_text('\n'.join(f'[x]({target})' for target in good + bad))
    assert _broken_links(page) == bad


def test_no_document_shows_a_version_that_is_unsafe_to_pin():
    pins = {}
    for path in (*DOCS, ROOT / 'bootstrap.sh'):
        for version in re.findall(r'WHISPER_WAZUH_VERSION=v?(\d+\.\d+\.\d+)', path.read_text()):
            pins[f'{path.name}: {version}'] = tuple(int(n) for n in version.split('.'))
    assert pins
    assert [p for p, version in pins.items() if version < OLDEST_SAFE_PIN] == []


def test_readme_names_the_release_that_is_in_the_changelog():
    newest = re.search(r'^## \[(\d+\.\d+\.\d+)\]', (ROOT / 'CHANGELOG.md').read_text(), re.M)[1]
    assert f'releases/tag/v{newest})' in (ROOT / 'README.md').read_text()


def test_every_installer_flag_is_in_the_guide():
    guide = (ROOT / 'docs' / 'installation.md').read_text()
    for script in ('install.sh', 'uninstall.sh'):
        text = (ROOT / 'integrations' / 'whisper' / script).read_text()
        flags = set(re.findall(r'^ +(--[a-z-]+)\) ', text, re.M))
        assert len(flags) > 5
        assert {f for f in flags if f'`{f}' not in guide} == set(), script


def test_the_guide_verifies_against_the_workflow_that_signs():
    guide = (ROOT / 'docs' / 'installation.md').read_text()
    workflow = re.search(r'--signer-workflow whisper-sec/whisper-wazuh/(\S+)', guide)[1]
    assert 'actions/attest@' in (ROOT / workflow).read_text()
