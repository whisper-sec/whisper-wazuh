"""#14 — Whisper client, builders, verdict derivation, envelope, payload guard (mocked HTTP)."""

import re
from datetime import date

import pytest

IPV6 = '2606:4700:4700::1111'


class TestCallExplain:
    def test_genuine_400_raises_original_not_fallback(self, wi, monkeypatch):
        """Both shapes fail → surface the RICH query's error, not the fallback's."""
        calls = []

        def fake_eq(api_url, api_key, cypher, params=None, timeout=10, retries=3):
            calls.append(cypher)
            raise wi.WhisperQueryError('rich-shape error' if 'sources' in cypher else 'fallback error')

        monkeypatch.setattr(wi, 'execute_query', fake_eq)
        with pytest.raises(wi.WhisperQueryError, match='rich-shape error'):
            wi.call_explain({'api_url': 'u', 'api_key': 'k', 'timeout': 10, 'retries': 3}, 'x')
        assert len(calls) == 2  # tried both shapes

    def test_degraded_shape_returns_retry_after(self, wi, monkeypatch):
        def fake_eq(api_url, api_key, cypher, params=None, timeout=10, retries=3):
            if 'sources' in cypher:
                raise wi.WhisperQueryError('no such column sources')
            return [{'available': False, 'retryAfter': 60}]

        monkeypatch.setattr(wi, 'execute_query', fake_eq)
        row = wi.call_explain({'api_url': 'u', 'api_key': 'k', 'timeout': 10, 'retries': 3}, 'x')
        assert row['available'] is False and row['retryAfter'] == 60

    def test_rich_shape_yields_coverage(self, wi, monkeypatch):
        """#64: the rich YIELD asks for `coverage` and the row comes back with it."""
        calls = []

        def fake_eq(api_url, api_key, cypher, params=None, timeout=10, retries=3):
            calls.append(cypher)
            return [{'available': True, 'coverage': 'no-data'}]

        monkeypatch.setattr(wi, 'execute_query', fake_eq)
        row = wi.call_explain({'api_url': 'u', 'api_key': 'k', 'timeout': 10, 'retries': 3}, 'x')
        assert 'coverage' in calls[0].split('RETURN')[0]
        assert row['coverage'] == 'no-data'


def _source(category, **extra):
    """One explain() source as the engine sends it (tests/fixtures/graph_verdicts.json)."""
    return {
        'feedId': f'a-{category}-feed',
        'category': category,
        'isThreat': True,
        'attributionOnly': False,
        'liveness': 'LIVE',
        **extra,
    }


POPULAR = _source('popularity', isThreat=False)
NETWORK_ROW = {
    'prefix': '185.220.101.0/24',
    'asn': 'AS60729',
    'asn_name': 'TORSERVERS-NET',
    'asn_org': 'Stiftung Erneuerbare Freiheit',
    'asn_country': 'DE',
    'asn_reputation_score': 49.99999999999999,
    'asn_reputation_category': 'SUSPICIOUS',
    'prefix_threat_level': 'LOW',
    'prefix_threat_score': 2.4000000953674316,
    'prefix_is_threat': True,
    'prefix_threat_neighbors': 182,
}
RAW_ID = re.compile(r'^(geoname|iana):\d+$')


def run(wi, ioc, ioc_type, api_key='test-key', extra=()):
    args = ('https://graph.whisper.online', api_key, 10, 3)
    return wi.enrich(ioc, ioc_type, 'k', {'rule_id': '1'}, *args, frozenset(extra))['whisper']


class TestVerdictFromRecordedAnswers:
    """#80: the shipped verdict for real production answers, recorded 2026-12-23."""

    @pytest.mark.parametrize(
        'indicator, expected',
        [
            # Popular hosts with malicious pages on them: listed, and cleared by the graph.
            ('github.com', 'known_good'),
            ('gitlab.com', 'known_good'),
            ('discord.com', 'known_good'),
            ('bitbucket.org', 'known_good'),
            ('mediafire.com', 'known_good'),
            # Popular hosts with no listing at all.
            ('google.com', 'known_good'),
            ('dropbox.com', 'known_good'),
            ('linkedin.com', 'known_good'),
            # Public resolvers, named in some malware reports.
            ('8.8.8.8', 'known_good'),
            ('1.1.1.1', 'known_good'),
            # A live phishing page that used to read "no graph data".
            ('phishing-host.appspot.com', 'suspicious'),
            ('storage.googleapis.com', 'known_bad'),
            ('45.66.228.169', 'known_bad'),
            ('185.220.101.1', 'suspicious'),
            # Every listing that accused it has stopped.
            ('coachandcook.at', 'unknown'),
        ],
    )
    def test_verdict(self, wi, load_fixture, indicator, expected):
        recorded = load_fixture('graph_verdicts.json')['indicators'][indicator]
        node = recorded['node']
        assert wi.derive_verdict(recorded['explain'], node or {}, node is not None) == expected


class TestVerdictDerivation:
    """Mapping §6 ordered gates."""

    def _row(self, coverage, level='NONE', sources=(), **extra):
        return {'available': True, 'coverage': coverage, 'level': level, 'sources': list(sources), **extra}

    def test_unavailable_or_absent_is_unknown(self, wi):
        assert wi.derive_verdict({'available': False, 'coverage': 'known-clean'}, {}) == 'unknown'
        assert wi.derive_verdict(self._row('known-clean'), {}, known=False) == 'unknown'

    @pytest.mark.parametrize('coverage', ['no-data', 'unassessed', 'listing-stopped', ' No-Data ', None, 'x'])
    def test_only_known_clean_reaches_known_good(self, wi, coverage):
        """No assessment is not a clean one, whatever trust signal comes with it (#64). A value this
        version does not know counts as no assessment."""
        row = self._row(coverage, sources=[POPULAR], advisory='allowlist-vouched')
        assert wi.derive_verdict(row, {'isWhitelist': True}) == 'unknown'

    @pytest.mark.parametrize('coverage', ['malicious-evidenced', 'ambiguous'])
    @pytest.mark.parametrize('level', ['NONE', 'INFO', 'UNKNOWN'])
    def test_evidence_is_never_below_suspicious(self, wi, coverage, level):
        assert wi.derive_verdict(self._row(coverage, level), {}) == 'suspicious'

    @pytest.mark.parametrize('level', ['HIGH', 'CRITICAL', 'high'])
    def test_severe_level_with_confirmed_bad_listing_is_known_bad(self, wi, level):
        for category in ('phishing', 'c2', 'malware-distribution', 'crypto-scam'):
            row = self._row('malicious-evidenced', level, [_source(category)])
            assert wi.derive_verdict(row, {}) == 'known_bad', category

    def test_severe_level_without_confirmed_bad_listing_is_suspicious(self, wi):
        """A Tor exit on general blocklists scores high and is still not confirmed malicious."""
        row = self._row('ambiguous', 'HIGH', [_source('tor'), _source('blacklists')])
        assert wi.derive_verdict(row, {'isTor': True, 'isThreat': True}) == 'suspicious'

    def test_severe_level_blocks_known_good(self, wi):
        row = self._row('known-clean', 'HIGH', [_source('phishing')])
        assert wi.derive_verdict(row, {}) == 'known_bad'

    @pytest.mark.parametrize(
        'flag',
        [
            'isC2',
            'isMalware',
            'isPhishing',
            'isBotnet',
            'isExfilDestination',
            'isOfacSanctioned',
            'isStateActor',
        ],
    )
    @pytest.mark.parametrize('coverage', ['no-data', 'malicious-evidenced', None])
    def test_hard_bad_flag_alone_is_known_bad(self, wi, flag, coverage):
        assert wi.derive_verdict(self._row(coverage, 'UNKNOWN'), {flag: True}) == 'known_bad'

    @pytest.mark.parametrize('flag', ['isThreat', 'isBruteforce', 'isScanner', 'isSpam'])
    def test_weaker_flag_alone_is_suspicious(self, wi, flag):
        assert wi.derive_verdict(self._row('unassessed'), {flag: True}) == 'suspicious'
        # a listing that stopped leaves its flag behind
        assert wi.derive_verdict(self._row('listing-stopped'), {flag: True}) == 'unknown'

    def test_only_a_live_accusing_listing_counts(self, wi):
        for source, expected in (
            (_source('spam'), 'suspicious'),
            (_source('spam', liveness='DEAD'), 'unknown'),
            (_source('c2', attributionOnly=True), 'unknown'),
            (_source('encrypted-dns', isThreat=False), 'unknown'),
        ):
            assert wi.derive_verdict(self._row('unassessed', sources=[source]), {}) == expected, source


class TestQueryBudget:
    """#81: a caller without a key gets 100 queries an hour, at most two hops deep."""

    @pytest.mark.parametrize(
        'run_name, ioc, limit', [('ipv4', '8.8.8.8', 4), ('ipv6', IPV6, 4), ('domain', 'github.com', 6)]
    )
    def test_clean_indicator(self, wi, replay, run_name, ioc, limit):
        calls = replay(run_name)
        run(wi, ioc, run_name, api_key=None)
        assert len(calls) < limit  # the last one is whisper.context, for accused indicators only

    @pytest.mark.parametrize(
        'ioc, ioc_type, limit', [('185.220.101.1', 'ipv4', 4), ('evil.example', 'domain', 6)]
    )
    def test_accused_indicator_with_actor_lookup(self, wi, router, ioc, ioc_type, limit):
        router.add('CALL explain', [{'available': True, 'coverage': 'malicious-evidenced', 'level': 'HIGH'}])
        router.add('RETURN n.isThreat', [{'isC2': True}])
        w = run(wi, ioc, ioc_type)
        assert w['verdict'] == 'known_bad'
        assert len(router.calls) == limit
        assert 'whisper.context' in router.calls[-1][0]

    @pytest.mark.parametrize('name', ['hash_bad', 'hash_unseen', 'cve_kev', 'ja3', 'url'])
    def test_other_types_cost_one_query(self, wi, replay, load_fixture, name):
        ioc = load_fixture('graph_runs.json')['runs'][name][0]['params']['ioc']
        calls = replay(name)
        run(wi, ioc, name.split('_')[0])
        assert len(calls) == 1

    def test_no_default_query_walks_more_than_two_hops(self, wi, load_fixture):
        """Each MATCH pattern stays at two relationships: production refuses a third without a key."""
        for entries in load_fixture('graph_runs.json')['runs'].values():
            for entry in entries:
                for pattern in re.split(r'OPTIONAL MATCH|MATCH', entry['query'])[1:]:
                    hops = len(re.findall(r'-\[', pattern.split('RETURN')[0]))
                    assert hops <= 2, entry['query']


class TestDegradation:
    """A failed side query leaves a note and never costs the verdict (mapping §8)."""

    def _wire(self, router):
        router.add(
            'CALL explain',
            [{'available': True, 'coverage': 'ambiguous', 'level': 'HIGH', 'sources': [_source('tor')]}],
        )
        router.add('RETURN n.isThreat', [{'isTor': True, 'city': 'Berlin, DE', 'country': 'DE'}])
        router.add('ANNOUNCED_BY', [NETWORK_ROW])

    @pytest.mark.parametrize(
        'target, note',
        [
            ('fetch_flags', 'flags unavailable (transport)'),
            ('build_ip_fragments', 'context enrichment degraded (transport)'),
            ('build_threat_context', 'threat actors unavailable (transport)'),
            ('build_tls_fragment', 'tls fingerprint unavailable (transport)'),
        ],
    )
    def test_failure_is_noted_and_the_rest_survives(self, wi, router, monkeypatch, target, note):
        self._wire(router)

        def boom(*a, **k):
            raise wi.WhisperTransportError('flaky')

        monkeypatch.setattr(wi, target, boom)
        w = run(wi, '185.220.101.1', 'ipv4', extra=['tls_fingerprint'])
        assert w['verdict'] == 'suspicious' and w['known'] is True
        assert w['threat_feed']['feeds'] == ['a-tor-feed']
        assert note in w['unmapped_summary']
        assert ('asn' in w) == (target != 'build_ip_fragments')

    @pytest.mark.parametrize(
        'target', ['fetch_flags', 'build_ip_fragments', 'build_threat_context', 'build_tls_fragment']
    )
    def test_auth_error_ends_the_run(self, wi, router, monkeypatch, target):
        self._wire(router)

        def boom(*a, **k):
            raise wi.WhisperAuthError('403')

        monkeypatch.setattr(wi, target, boom)
        with pytest.raises(wi.WhisperAuthError):
            run(wi, '185.220.101.1', 'ipv4', extra=['tls_fingerprint'])

    def test_failed_node_lookup_is_not_reported_as_absent(self, wi, router, monkeypatch):
        """No sources and no node answer: the graph's own assessment still decides."""
        router.add(
            'CALL explain', [{'available': True, 'coverage': 'known-clean', 'level': 'NONE', 'sources': []}]
        )

        def boom(*a, **k):
            raise wi.WhisperTransportError('flaky')

        monkeypatch.setattr(wi, 'fetch_flags', boom)
        w = run(wi, 'google.com', 'domain')
        assert w['verdict'] == 'known_good' and w['known'] is True

    def test_degraded_backend_fixture(self, wi, router, load_fixture):
        """TC-14: available:false + retryAfter → unknown verdict, note recorded, no crash."""
        router.add('CALL explain', [load_fixture('explain_unavailable.json')])
        w = run(wi, '185.220.101.1', 'ipv4')
        assert w['available'] is False and w['verdict'] == 'unknown'
        assert 'risk_score' not in w  # not scored is not a score of zero
        assert 'retryAfter=60' in w['unmapped_summary']

    def test_absent_node_minimal_envelope(self, wi, router):
        """explain() answers but there is no node: nothing else is asked and nothing is implied."""
        router.add('CALL explain', [{'available': True, 'found': True, 'coverage': 'no-data', 'sources': []}])
        w = run(wi, '203.0.114.9', 'ipv4')
        assert w['verdict'] == 'unknown' and w['known'] is False
        assert not {'graph_node_id', 'threat_feed', 'asn', 'threat_context'} & set(w)
        assert len(router.calls) == 2

    @pytest.mark.parametrize('raw, note', [({'a': 1}, 'coverage unmapped (dict)'), ('  ', None)])
    def test_unusable_coverage_is_left_out(self, wi, router, raw, note):
        router.add('CALL explain', [{'available': True, 'coverage': raw, 'sources': [_source('tor')]}])
        w = run(wi, '185.220.101.1', 'ipv4')
        assert w['coverage'] == {'granularity': 'ipv4'}
        assert (note or 'coverage unmapped') in w.get('unmapped_summary', '') if note else True


class TestIpEnrichment:
    @pytest.mark.parametrize('name, ioc', [('ipv4', '8.8.8.8'), ('ipv6', IPV6)])
    def test_recorded_keyless_run(self, wi, replay, name, ioc):
        """#73/#82: without a key an IP keeps its network, and its city is a name and not an id."""
        replay(name)
        w = run(wi, ioc, name, api_key=None)
        assert w['asn']['number'] and w['asn']['name'] and w['asn']['org'] and w['prefix']
        assert w['geo']['country'] == 'US'
        assert w['geo']['city'] and not RAW_ID.match(w['geo']['city'])
        assert 'prefix_threat' not in w and 'unmapped_summary' not in w

    def test_envelope_contract(self, wi, router):
        sources = [
            _source('blacklists', firstSeen='2026-06-22T19:25:54Z', lastSeen='2026-07-02T19:35:16Z'),
            _source('tor', firstSeen='2026-06-22T19:25:52Z', lastSeen='2026-06-29T12:11:02Z'),
        ]
        explain = {
            'available': True,
            'coverage': 'ambiguous',
            'level': 'MEDIUM',
            'verdictScore': 22.5,
            'sources': sources,
        }
        router.add('CALL explain', [{**explain, 'score': 99.0, 'advisory': None}])
        router.add(
            'RETURN n.isThreat', [{'isTor': True, 'isThreat': True, 'city': 'Berlin, DE', 'country': 'DE'}]
        )
        router.add('ANNOUNCED_BY', [NETWORK_ROW])
        w = run(wi, '185.220.101.1', 'ipv4')
        assert w == {
            'schema_version': '1.1',
            'ioc': '185.220.101.1',
            'type': 'ipv4',
            'known': True,
            'available': True,
            'verdict': 'suspicious',
            'risk_score': 22.5,  # verdictScore, never the deprecated score
            'level': 'MEDIUM',
            'permalink': 'https://console.whisper.security/investigate?q=185.220.101.1',
            'graph_node_id': 'ipv4/185.220.101.1',
            'source_ref': {'rule_id': '1'},
            'coverage': {'granularity': 'ipv4', 'data_coverage': 'ambiguous'},
            'dedup_key': 'k',
            'truncated': False,
            'threat_feed': {
                'feeds': ['a-blacklists-feed', 'a-tor-feed'],
                'categories': ['blacklists', 'tor'],
                'flags': ['isThreat', 'isTor'],
                'sources_count': 2,
                'first_seen': '2026-06-22T19:25:52Z',
                'last_seen': '2026-07-02T19:35:16Z',
            },
            'tags': ['threat', 'tor'],
            'asn': {
                'number': 60729,
                'name': 'TORSERVERS-NET',
                'org': 'Stiftung Erneuerbare Freiheit',
                'country': 'DE',
                'reputation': {'score': 50.0, 'category': 'SUSPICIOUS'},
            },
            'prefix': '185.220.101.0/24',
            'prefix_threat': {'level': 'LOW', 'score': 2.4, 'is_threat': True, 'threat_neighbor_count': 182},
            'geo': {'country': 'DE', 'city': 'Berlin, DE'},
        }

    def test_unannounced_ip_keeps_its_location(self, wi, router):
        router.add('CALL explain', [{'available': True, 'coverage': 'unassessed'}])
        router.add('RETURN n.isThreat', [{'city': 'Berlin, DE', 'country': 'DE'}])
        w = run(wi, '185.220.101.1', 'ipv4')
        assert w['geo'] == {'country': 'DE', 'city': 'Berlin, DE'} and 'asn' not in w


class TestTlsFingerprint:
    def _wire(self, router, rows):
        router.add('CALL explain', [{'available': True, 'coverage': 'unassessed'}])
        router.add('RETURN n.isThreat', [{'isThreat': False}])
        router.add('EMITS_TLS_FINGERPRINT', rows)

    def test_named_family_wins_over_a_larger_unknown_cluster(self, wi, router):
        rows = [
            {
                'fingerprint': 'ja3s:1',
                'kind': 'ja3s',
                'family': 'unknown',
                'category': None,
                'cluster_size': 1357,
            },
            {
                'fingerprint': 'ja4s:2',
                'kind': 'ja4s',
                'family': 'win.remcos',
                'category': None,
                'cluster_size': 23,
            },
        ]
        self._wire(router, rows)
        w = run(wi, '45.66.228.169', 'ipv4', extra=['tls_fingerprint'])
        assert w['tls'] == {
            'fingerprint': 'ja4s:2',
            'kind': 'ja4s',
            'family': 'win.remcos',
            'cluster_size': 23,
            'count': 2,
        }

    def test_recorded_answer(self, wi, load_fixture):
        rows = load_fixture('graph_runs.json')['runs']['tls'][0]['rows']
        assert {r['kind'] for r in rows} <= {'ja3s', 'ja4s'}  # the catalogue holds no JARM (#83)
        assert any(r['family'] not in (None, 'unknown') for r in rows)

    def test_off_by_default_and_ipv4_only(self, wi, router):
        self._wire(router, [{'fingerprint': 'ja3s:1', 'family': 'win.remcos'}])
        assert 'tls' not in run(wi, '45.66.228.169', 'ipv4')
        assert 'tls' not in run(wi, IPV6, 'ipv6', extra=['tls_fingerprint'])
        assert not any('EMITS_TLS_FINGERPRINT' in c for c, _ in router.calls)

    def test_absent_when_the_graph_has_none(self, wi, router):
        self._wire(router, [])
        assert 'tls' not in run(wi, '45.66.228.169', 'ipv4', extra=['tls_fingerprint'])


def _records(*rows):
    return [
        {'rel': r[0], 'label': r[1], 'name': r[2], 'registrar': r[3] if len(r) > 3 else None} for r in rows
    ]


class TestDomainEnrichment:
    WHOIS = {'queryTime': '2026-12-20 10:00:00', 'createDate': '2026-12-01', 'registrar': 'Archive Name'}

    def _wire(self, router, whois=(WHOIS,), out=(), incoming=()):
        explain = {
            'available': True,
            'coverage': 'malicious-evidenced',
            'level': 'HIGH',
            'sources': [_source('phishing')],
        }
        router.add('CALL explain', [explain])
        router.add('RETURN n.isThreat', [{'isThreat': True, 'isPhishing': True}])
        router.add('whisper.history.whois', list(whois))
        router.add('NAMESERVER_FOR', _records(*incoming))
        router.add('RESOLVES_TO', _records(*out))

    OUT = (
        ('RESOLVES_TO', 'IPV4', '203.0.113.77'),
        ('RESOLVES_TO', 'IPV6', '2001:db8::1'),
        ('ALIAS_OF', 'HOSTNAME', 'cdn.hosting.example'),
        ('HAS_REGISTRAR', 'REGISTRAR', 'iana:1068', 'NameCheap, Inc.'),
        ('PREV_REGISTRAR', 'REGISTRAR', 'iana:1068', 'NameCheap, Inc.'),
        ('PREV_REGISTRAR', 'REGISTRAR', 'iana:146', 'GoDaddy.com, LLC'),
        ('SPF_INCLUDE', 'HOSTNAME', '_spf.cheap-dns.example'),
        ('SPF_REDIRECT', 'HOSTNAME', '_r.cheap-dns.example'),
        ('REGISTERED_BY', 'ORGANIZATION', 'WhoisGuard Protected'),
        ('REGISTERED_BY', 'ORGANIZATION', 'Second Org'),
        ('HAS_EMAIL', 'EMAIL', 'abuse@whoisguard.example'),
    )
    IN = (
        ('NAMESERVER_FOR', None, 'ns1.cheap-dns.example'),
        ('MAIL_FOR', None, 'mail.cheap-dns.example'),
    )

    def test_domain_envelope_with_an_entitled_key(self, wi, router):
        self._wire(router, out=self.OUT, incoming=self.IN)
        w = run(wi, 'evil.example', 'domain')
        assert w['verdict'] == 'known_bad' and 'phishing' in w['tags']
        assert w['dns'] == {
            'a': ['203.0.113.77'],
            'aaaa': ['2001:db8::1'],
            'cname': ['cdn.hosting.example'],
            'ns': ['ns1.cheap-dns.example'],
            'mx': ['mail.cheap-dns.example'],
        }
        whois = dict(w['whois'])
        assert whois.pop('age_days') >= 22  # 2026-12-01 to the day this was written
        assert whois == {
            'registrar': 'NameCheap, Inc.',
            'registrar_id': 'iana:1068',
            # the current registrar also sits under PREV_REGISTRAR; it is not a previous one
            'previous_registrar': 'GoDaddy.com, LLC',
            'previous_registrar_id': 'iana:146',
            'created': '2026-12-01',
            'registered_by': 'WhoisGuard Protected',
            'email': ['abuse@whoisguard.example'],
            'phone': [],
        }
        assert '1 additional registrant org(s) not mapped' in w['unmapped_summary']
        assert w['spf']['include'] == ['_spf.cheap-dns.example']
        assert w['spf']['redirect'] == '_r.cheap-dns.example'
        assert 'links' not in w and 'variants' not in w  # opt-in (#81)
        assert w['permalink'] == 'https://console.whisper.security/investigate?q=evil.example'

    def test_recorded_keyless_run(self, wi, replay):
        """#82: readable registrar. #81: contact data this plan does not include is said to be
        withheld, and never shown as an empty list."""
        calls = replay('domain')
        w = run(wi, 'github.com', 'domain', api_key=None)
        assert w['verdict'] == 'known_good' and w['tags'] == []
        assert w['whois']['registrar'] == 'MarkMonitor Inc.' and w['whois']['registrar_id'] == 'iana:292'
        assert w['whois']['created'] == '2007-10-09' and w['whois']['age_days'] > 7000
        assert not {'registered_by', 'email', 'phone'} & set(w['whois'])
        assert 'contact data withheld' in w['unmapped_summary']
        assert w['dns']['a'] and w['dns']['ns'] and w['spf']['include']
        assert not any('HAS_EMAIL' in c for c, _ in calls)

    @pytest.mark.parametrize('api_key, kind', [(None, None), ('free-plan-key', 'contact-data-withheld')])
    def test_contact_edges_are_only_asked_for_with_the_right_to_them(self, wi, router, api_key, kind):
        """The engine answers a query that names a contact edge without that right with NO rows, so
        asking would lose the DNS records too."""
        if kind:
            router.advise('whisper.history.whois', kind)
        self._wire(router, out=self.OUT[:3])
        w = run(wi, 'evil.example', 'domain', api_key=api_key)
        assert not any('HAS_EMAIL' in c or 'REGISTERED_BY' in c for c, _ in router.calls)
        assert w['dns']['a'] == ['203.0.113.77'] and 'email' not in w['whois']

    def test_withheld_records_are_not_shown_as_empty(self, wi, router):
        router.advise('HAS_EMAIL', 'contact-data-not-entitled')
        self._wire(router)
        w = run(wi, 'evil.example', 'domain')
        assert 'dns' not in w and 'spf' not in w
        assert 'dns, spf and contact data withheld' in w['unmapped_summary']

    def test_registrar_without_a_name_uses_the_whois_record_and_never_the_id(self, wi, router):
        self._wire(router, out=[('HAS_REGISTRAR', 'REGISTRAR', 'iana:9999', None)])
        w = run(wi, 'evil.example', 'domain')
        assert w['whois']['registrar'] == 'Archive Name' and w['whois']['registrar_id'] == 'iana:9999'

    def test_whois_failure_keeps_the_dns_records(self, wi, router, monkeypatch):
        def boom():
            raise wi.WhisperTransportError('flaky')

        self._wire(router, out=self.OUT[:3])
        router.routes.insert(0, ('whisper.history.whois', None, boom))
        w = run(wi, 'evil.example', 'domain')
        assert w['dns']['a'] == ['203.0.113.77'] and 'age_days' not in w['whois']
        assert 'whois history unavailable (transport)' in w['unmapped_summary']

    def test_record_lists_are_capped_and_say_so(self, wi, router):
        many = [('RESOLVES_TO', 'IPV4', f'203.0.113.{i}') for i in range(26)]
        self._wire(router, out=many)
        w = run(wi, 'evil.example', 'domain')
        assert len(w['dns']['a']) == wi.LIST_CAP and w['truncated'] is True
        # The limit is shared, so the missing IPv6 addresses may only have been crowded out.
        assert w['dns']['aaaa'] == [] and 'lists truncated: dns.a, dns.aaaa' in w['unmapped_summary']

    def test_record_directions(self, wi, router):
        """The seed's OWN NS/MX are neighbour→seed edges."""
        self._wire(router)
        run(wi, 'evil.example', 'domain')
        incoming = [c for c, _ in router.calls if 'NAMESERVER_FOR' in c]
        assert len(incoming) == 1 and '<-[r:NAMESERVER_FOR|MAIL_FOR]-' in incoming[0]

    def test_links_and_variants_opt_in(self, wi, router):
        self._wire(router)
        router.add('-[:LINKS_TO]->(o:HOSTNAME) WITH o LIMIT 26 RETURN o.name', [{'name': 'paypal.com'}])
        router.add('-[:LINKS_TO]->(o:HOSTNAME) WITH o LIMIT 500 RETURN count', [{'c': 2}])
        router.add('WHERE o.isThreat WITH o LIMIT 500 RETURN count', [{'c': 1}])
        router.add('UNWIND $cands', [{'name': '3vil.example'}])
        w = run(wi, 'evil.example', 'domain', extra=['links', 'variants'])
        assert w['links'] == {
            'outbound': ['paypal.com'],
            'outbound_total': 2,
            'inbound': [],
            'inbound_total': 0,
            'suspicious_count': 1,
        }
        assert w['variants'] == [{'variant': '3vil.example', 'method': 'homoglyph', 'confidence': 0.9}]


class TestDomainAge:
    @pytest.mark.parametrize(
        'created, expected',
        [
            ('2026-12-01', ('2026-12-01', 22)),
            ('2026-12-23 08:00:00', ('2026-12-23', 0)),
            ('2026-12-24', (None, None)),  # the future is an error, not a young domain
            ('', (None, None)),
            (None, (None, None)),
            ('01.12.2026', (None, None)),
        ],
    )
    def test_age(self, wi, created, expected):
        assert wi.domain_age(created, date(2026, 12, 23)) == expected


class TestThreatContext:
    ACTOR = {'id': 'G0016', 'name': 'APT29'}

    def _wire(self, router, level, coverage, row):
        router.add('CALL explain', [{'available': True, 'coverage': coverage, 'level': level}])
        router.add('RETURN n.isThreat', [{'isThreat': False}])
        router.add('whisper.context', [row])

    def test_actor_and_techniques(self, wi, router):
        techniques = [{'id': f'T{i}', 'name': f'Technique {i}'} for i in range(30)]
        self._wire(router, 'HIGH', 'malicious-evidenced', {'actors': [self.ACTOR], 'techniques': techniques})
        w = run(wi, 'evil.example', 'domain')
        context = w['threat_context']
        assert context['actors'] == ['APT29'] and context['actor_ids'] == ['G0016']
        assert len(context['techniques']) == len(context['technique_ids']) == wi.TECHNIQUES_CAP
        assert 'threat_context.techniques' in w['unmapped_summary']

    def test_nothing_attributed_is_left_out(self, wi, router):
        self._wire(router, 'HIGH', 'malicious-evidenced', {'actors': [], 'techniques': []})
        assert 'threat_context' not in run(wi, 'evil.example', 'domain')

    def test_not_asked_for_an_indicator_that_is_not_accused(self, wi, router):
        self._wire(router, 'NONE', 'known-clean', {'actors': [self.ACTOR], 'techniques': []})
        assert 'threat_context' not in run(wi, 'evil.example', 'domain')
        assert not any('whisper.context' in c for c, _ in router.calls)


class TestOtherIndicatorTypes:
    """#84, from recorded production answers."""

    def _run(self, wi, replay, load_fixture, name):
        ioc = load_fixture('graph_runs.json')['runs'][name][0]['params']['ioc']
        replay(name)
        w = run(wi, ioc, name.split('_')[0])
        assert w['ioc'] == ioc and not {'dns', 'whois', 'asn', 'permalink', 'graph_node_id'} & set(w)
        return w

    @pytest.mark.parametrize(
        'name, verdict, known',
        [
            ('hash_bad', 'known_bad', True),
            ('hash_good', 'known_good', True),
            ('hash_unseen', 'unknown', False),  # never seen is never known_good
            ('cve_kev', 'known_bad', True),
            ('cve_high', 'suspicious', True),
            ('cve_unknown', 'unknown', False),
            ('ja3', 'suspicious', True),
            ('url', 'unknown', False),  # a clean host does not clear one page on it
        ],
    )
    def test_verdict(self, wi, replay, load_fixture, name, verdict, known):
        w = self._run(wi, replay, load_fixture, name)
        assert (w['verdict'], w['known']) == (verdict, known)

    def test_fragments(self, wi, replay, load_fixture):
        cve = self._run(wi, replay, load_fixture, 'cve_kev')
        assert cve['cve'] == {'known_exploited': True, 'ransomware': True, 'epss': 1.0, 'cvss': 10.0}
        assert cve['tags'] == ['known-exploited', 'ransomware'] and 'risk_score' not in cve
        ja3 = self._run(wi, replay, load_fixture, 'ja3')
        assert ja3['tls']['family'] == 'Dridex' and ja3['tls']['kind'] == 'ja3'
        url = self._run(wi, replay, load_fixture, 'url')
        assert url['url']['host_coverage'] == 'known-clean' and url['url']['path_coverage'] == 'no-data'

    def test_benign_ja3_never_sets_a_family(self, wi, router):
        """Rule 100506 alerts on tls.family: a browser's name must not get there."""
        row = {
            'available': True,
            'coverage': 'known-fingerprint',
            'category': 'BENIGN',
            'family': 'Chrome',
            'label': 'Chrome',
        }
        router.add('CALL explain', [row])
        w = run(wi, 'ja3:' + 'a' * 32, 'ja3')
        assert w['verdict'] == 'unknown' and 'family' not in w['tls'] and w['tls']['label'] == 'Chrome'

    @pytest.mark.parametrize(
        'band, coverage, expected',
        [
            ('CRITICAL', 'malicious-evidenced', 'known_bad'),
            ('MEDIUM', 'malicious-evidenced', 'suspicious'),
            ('NONE', 'malicious-evidenced', 'suspicious'),
            ('NONE', 'known-clean', 'known_good'),
            ('NONE', 'no-data', 'unknown'),
        ],
    )
    def test_url_verdicts(self, wi, router, band, coverage, expected):
        router.add(
            'assessUrl', [{'band': band, 'path_band': band, 'apex_band': 'NONE', 'path_coverage': coverage}]
        )
        assert run(wi, 'https://github.com/a/b.exe', 'url')['verdict'] == expected

    @pytest.mark.parametrize('ioc_type', ['hash', 'cve', 'ja3'])
    def test_unavailable_backend_is_unknown(self, wi, router, ioc_type):
        router.add('CALL explain', [{'available': False}])
        w = run(wi, 'x', ioc_type)
        assert w['verdict'] == 'unknown' and w['known'] is False and w['available'] is False


class TestVariants:
    def test_generator_bounded_and_original_excluded(self, wi):
        variants = wi.generate_domain_variants('paypal.com')
        names = [v for v, _, _ in variants]
        assert 'paypal.com' not in names
        assert len(variants) <= wi.MAX_VARIANT_CANDIDATES
        assert any(m == 'homoglyph' for _, m, _ in variants)

    def test_single_label_yields_nothing(self, wi):
        assert wi.generate_domain_variants('localhost') == []

    def test_subdomain_reduces_to_registrable(self, wi):
        """www.evil-site.com must squat 'evil-site', never the 'www' subdomain label."""
        variants = [v for v, _, _ in wi.generate_domain_variants('www.evil-site.com')]
        assert all(v.endswith('evil-site.com') or v.split('.')[0] != 'www' for v in variants)
        assert 'www.net' not in variants and 'www.io' not in variants
        # a homoglyph of the registrable label is present
        assert any(v.startswith('3vil-site') or v.startswith('ev1l-site') for v in variants)

    def test_registrable_domain(self, wi):
        assert wi.registrable_domain('a.b.evil.com') == 'evil.com'
        assert wi.registrable_domain('evil.com') == 'evil.com'
        assert wi.registrable_domain('localhost') is None


class TestPayloadGuard:
    def test_oversized_lists_dropped_with_notes(self, wi):
        notes = []
        whisper = {
            'schema_version': '1.0',
            'ioc': 'x.example',
            'truncated': False,
            'links': {
                'outbound': ['a' * 100] * 700,
                'inbound': ['b' * 100] * 700,
                'outbound_total': 700,
                'inbound_total': 700,
            },
            'variants': [],
            'dns': {'a': []},
            'whois': {'email': [], 'phone': []},
            'threat_feed': {'feeds': []},
        }
        payload = {'integration': wi.INTEGRATION_NAME, 'whisper': whisper}
        fitted = wi.fit_payload(payload, notes)
        assert wi._payload_size(fitted) + wi.FRAMING_MARGIN <= wi.MAX_PAYLOAD_BYTES
        assert fitted['whisper']['truncated'] is True
        assert any('payload budget' in n for n in notes)
        assert fitted['whisper']['links']['outbound_total'] == 700  # totals survive the drop

    def test_last_resort_core_reduction(self, wi):
        """When list drops aren't enough, everything non-core is stripped but the verdict
        core (and unmapped_summary) survives — never a failed send."""
        notes = []
        whisper = {
            'schema_version': '1.0',
            'ioc': 'x.example',
            'verdict': 'known_bad',
            'source_ref': {'rule_id': '1'},
            'truncated': False,
            'unmapped_summary': None,
            'note_field': 'x' * 70000,  # non-core bloat, not a droppable list
        }
        payload = {'integration': wi.INTEGRATION_NAME, 'whisper': whisper}
        fitted = wi.fit_payload(payload, notes)['whisper']
        assert fitted['verdict'] == 'known_bad' and fitted['ioc'] == 'x.example'
        assert 'note_field' not in fitted  # non-core stripped
        assert fitted['truncated'] is True
        assert any('reduced to core' in n for n in notes)

    def test_small_payload_untouched(self, wi):
        notes = []
        whisper = {'ioc': 'x', 'links': {'outbound': ['a'], 'inbound': []}, 'truncated': False}
        payload = {'integration': wi.INTEGRATION_NAME, 'whisper': whisper}
        assert wi.fit_payload(payload, notes)['whisper']['links']['outbound'] == ['a']
        assert notes == []
