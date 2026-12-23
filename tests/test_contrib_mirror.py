"""contrib/ holds a copy of the bundle for the upstream integrations repository."""

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SHIPPED = ROOT / 'integrations' / 'whisper'
MIRROR = ROOT / 'contrib' / 'wazuh-integrations' / 'whisper'


@pytest.mark.parametrize('path', sorted(p.name for p in MIRROR.iterdir() if p.name != 'README.md'))
def test_mirror_is_identical(path):
    """A fix that reaches only one copy leaves the other one shipping the fault (#82)."""
    assert (MIRROR / path).read_bytes() == (SHIPPED / path).read_bytes()
