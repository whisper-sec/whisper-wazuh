"""#16 — whisper_rules.xml / whisper_test_rules.xml: well-formed + correct structure."""

import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

RULES = Path(__file__).resolve().parent.parent / 'integrations' / 'whisper'


def _rules(filename):
    """Parse a Wazuh rules file → {rule_id: element}. (Each ships a single <group> root,
    so it is also well-formed XML — a leading comment is allowed.)"""
    root = ET.parse(RULES / filename).getroot()
    assert root.tag == 'group'
    return {r.get('id'): r for r in root.findall('rule')}


class TestWhisperRules:
    def test_well_formed_and_ids(self):
        rules = _rules('whisper_rules.xml')
        assert set(rules) == {str(i) for i in range(100500, 100510)} | {'100550', '100551'}

    @staticmethod
    def _refines(rule_id):
        r = _rules('whisper_rules.xml')[rule_id]
        field = r.find('field')
        assert field.get('type') == 'pcre2'
        parents = {p.strip() for p in r.find('if_sid').text.split(',')}
        return r, parents, field.get('name'), field.text

    def test_tls_family_rule(self):
        """#83: any named family, never `unknown`, at level 7: a shared TLS setup is a lead."""
        r, parents, name, pattern = self._refines('100506')
        assert r.get('level') == '7' and name == 'whisper.tls.family'
        assert parents == {'100502', '100503', '100504'}  # known_bad keeps its own, higher alert
        assert re.search(pattern, 'win.formbook') and re.search(pattern, 'unknown.variant')
        assert not re.search(pattern, 'unknown') and not re.search(pattern, '')
        assert '$(whisper.tls.family)' in r.find('description').text

    def test_new_domain_rule(self):
        """#85: registered in the last 30 days."""
        r, parents, name, pattern = self._refines('100507')
        assert name == 'whisper.whois.age_days' and parents == {'100502', '100503', '100504'}
        assert [d for d in range(400) if re.search(pattern, str(d))] == list(range(30))
        assert int(r.get('level')) > 7  # at least as severe as every verdict it replaces

    def test_threat_actor_rule(self):
        r, parents, name, _ = self._refines('100508')
        assert name == 'whisper.threat_context.actors' and parents == {'100501', '100502'}
        assert r.get('level') == '12'

    def test_cve_branch(self):
        """#84: a level 0 rule takes every CVE event before the verdict rules can call one KNOWN BAD."""
        r, parents, name, pattern = self._refines('100509')
        assert (r.get('level'), parents, name, pattern) == ('0', {'100500'}, 'whisper.type', '^cve$')
        r, parents, name, pattern = self._refines('100550')
        assert (r.get('level'), parents, pattern) == ('12', {'100509'}, '^true$')
        r, parents, name, pattern = self._refines('100551')
        assert (r.get('level'), parents, name) == ('3', {'100509'}, 'whisper.level')

    def test_unknown_text_is_true_for_every_unknown(self):
        """#80: `unknown` also covers indicators the graph knows well and has not judged."""
        text = _rules('whisper_rules.xml')['100504'].find('description').text
        assert 'no graph data' not in text and 'no threat verdict' in text

    def test_base_classifier(self):
        base = _rules('whisper_rules.xml')['100500']
        assert base.get('level') == '0'
        assert base.find('decoded_as').text == 'json'
        field = base.find('field')
        assert field.get('name') == 'integration'  # NOT data.-prefixed
        assert field.text == '^custom-whisper$' and field.get('type') == 'pcre2'

    def test_verdict_to_level_mapping(self):
        rules = _rules('whisper_rules.xml')
        expected = {  # rule id -> (level, verdict-or-level match)
            '100501': ('12', '^known_bad$'),
            '100502': ('7', '^suspicious$'),
            '100503': ('3', '^known_good$'),
            '100504': ('3', '^unknown$'),
        }
        for rid, (level, match) in expected.items():
            r = rules[rid]
            assert r.get('level') == level
            assert r.find('if_sid').text == '100500'
            field = r.find('field')
            assert field.get('type') == 'pcre2' and field.text == match

    def test_critical_escalation(self):
        r = _rules('whisper_rules.xml')['100505']
        assert r.get('level') == '14'
        assert r.find('if_sid').text == '100501'  # chains off known_bad
        assert r.find('field').get('name') == 'whisper.level'
        assert r.find('field').text == '^CRITICAL$'

    def test_all_fields_unprefixed(self):
        """Rules XML never uses the data. prefix (mapping §2.2)."""
        for r in _rules('whisper_rules.xml').values():
            for field in r.findall('field'):
                assert not field.get('name').startswith('data.')

    def test_loop_guard_group(self):
        """Emitted alerts sit in whisper_enrichment — the group the trigger filter must
        never watch (mapping §8)."""
        root = ET.parse(RULES / 'whisper_rules.xml').getroot()
        assert 'whisper_enrichment' in root.get('name')

    def test_custom_id_range(self):
        for rid in _rules('whisper_rules.xml'):
            assert 100000 <= int(rid) <= 109999  # above the built-in ceiling


def _location_in(frame):
    """The location of a queue message as analysisd reads it: up to the first unescaped colon."""
    location = re.match(r'1:((?:[^|:]|\|.)*):', frame).group(1)
    return re.sub(r'\|(.)', r'\1', location)


class TestLocation:
    """Rule 100500 takes events from the connector's own location. Any JSON log can carry the field."""

    @staticmethod
    def _matches(location):
        element = _rules('whisper_rules.xml')['100500'].find('location')
        assert element.get('type') == 'pcre2'
        return bool(re.search(element.text, location))

    @pytest.mark.parametrize(
        'agent',
        [
            None,
            {'id': '000', 'name': 'manager.example.com'},
            {'id': '001', 'name': 'web01', 'ip': '10.0.0.5'},
            {'id': '002', 'name': 'web01', 'ip': '10.0.0.0/24'},
            {'id': '003', 'name': 'db-01_a.b', 'ip': 'any'},
            {'id': '004', 'name': '01', 'ip': '2001:0DB8:0000:0000:0000:0000:0000:0001'},
            {'id': '1005', 'name': 'no-ip'},
        ],
    )
    def test_every_form_the_connector_sends(self, wi, agent):
        location = _location_in(wi.frame_event({'integration': 'custom-whisper'}, agent))
        assert self._matches(location)
        assert self._matches(re.sub(r'^\[\d+\] ', '', location))  # analysisd drops the agent id

    @pytest.mark.parametrize(
        'location',
        [
            '/var/log/app.json',
            '/var/log/app/x->custom-whisper',
            '/var/log/app/(web01) any->custom-whisper',
            '(web01) any->/var/log/app.json',
            '(web01) any->/var/log/app/x->custom-whisper',
            '(web01) any->C:\\logs\\custom-whisper',
            '/var/log/custom-whisper',
            'custom-whisper.json',
            'xcustom-whisper',
            '10.0.0.5',
        ],
    )
    def test_no_monitored_file_matches(self, location):
        assert not self._matches(location)


class TestTestRules:
    def test_dev_rule_matches_sentinel(self):
        rules = _rules('whisper_test_rules.xml')
        assert set(rules) == {'100290'}
        r = rules['100290']
        assert r.find('decoded_as').text == 'json'
        # matches a whisper_test sentinel, NOT dns.rrname directly, so it can never fire on
        # real DNS logs — only on our injected {"whisper_test":"1", ...} test event
        assert r.find('field').get('name') == 'whisper_test'
        assert r.find('field').text == '^1$'

    def test_dev_group_is_whisper_test(self):
        root = ET.parse(RULES / 'whisper_test_rules.xml').getroot()
        # the group the install.sh --dev step adds to the <integration> filter
        assert 'whisper_test' in root.get('name')
        # and it must NOT be whisper_enrichment (that would create a loop)
        assert 'whisper_enrichment' not in root.get('name')
