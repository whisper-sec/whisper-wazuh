"""IOC extraction, guards and the normative log vocabulary (acceptance §3, TC-04/05/21/22)."""

import pytest

URL_ON = '{"extra_enrichments": ["url_lookup"]}'


class TestPublicIpGuard:
    def test_public_ipv4_extracted(self, wi, make_alert):
        alert = make_alert(data={'srcip': '185.220.101.1'})
        assert wi.extract_iocs(alert) == [('185.220.101.1', 'ipv4', 'data.srcip')]

    def test_private_ip_skipped_with_line(self, wi, make_alert, log_lines):
        assert wi.extract_iocs(make_alert(data={'srcip': '10.0.0.5'})) == []
        assert 'whisper: skip reason=non-global ioc=10.0.0.5' in log_lines()

    def test_testnet_ip_skipped(self, wi, make_alert, log_lines):
        """TC-05: the stock dev-agent-demo IOC is TEST-NET-3 → not global."""
        assert wi.extract_iocs(make_alert(data={'srcip': '203.0.113.45'})) == []
        assert 'whisper: skip reason=non-global ioc=203.0.113.45' in log_lines()

    def test_global_ipv6_extracted(self, wi, make_alert):
        alert = make_alert(data={'srcip': '2001:4860:4860::8888'})
        assert wi.extract_iocs(alert) == [('2001:4860:4860::8888', 'ipv6', 'data.srcip')]

    def test_loopback_and_linklocal_skipped(self, wi, make_alert):
        assert wi.extract_iocs(make_alert(data={'srcip': '127.0.0.1'})) == []
        assert wi.extract_iocs(make_alert(data={'srcip': 'fe80::1'})) == []

    def test_ipv4_mapped_ipv6_unwrapped_to_global_ipv4(self, wi, make_alert):
        """Dual-stack listeners log peers as ::ffff:a.b.c.d — the embedded IPv4 is the IOC."""
        alert = make_alert(data={'srcip': '::ffff:185.220.101.1'})
        assert wi.extract_iocs(alert) == [('185.220.101.1', 'ipv4', 'data.srcip')]

    def test_ipv4_mapped_private_still_guarded(self, wi, make_alert, log_lines):
        assert wi.extract_iocs(make_alert(data={'srcip': '::ffff:10.0.0.5'})) == []
        assert any('skip reason=non-global' in line for line in log_lines())

    @pytest.mark.parametrize(
        'address',
        [
            '224.0.0.251',
            '239.255.255.250',
            '::10.0.0.5',
            'ff02::fb',
            'ff02::1:ff00:1234',
            'fec0::1',
            '64:ff9b::10.0.0.5',
        ],
    )
    def test_multicast_and_site_local_skipped(self, wi, make_alert, log_lines, address):
        """ipaddress calls them global. They have no verdict, and some name an internal host."""
        assert wi.extract_iocs(make_alert(data={'dest_ip': address})) == []
        assert any('skip reason=non-global' in line for line in log_lines())

    def test_ip_port_suffix_stripped(self, wi, make_alert):
        """O365-style ClientIP values arrive as ip:port."""
        alert = make_alert(data={'office365': {'ClientIP': '40.94.31.15:44916'}})
        assert wi.extract_iocs(alert) == [('40.94.31.15', 'ipv4', 'data.office365.ClientIP')]

    def test_bracketed_ipv6_port_stripped(self, wi, make_alert):
        alert = make_alert(data={'office365': {'ClientIP': '[2a00:1450:4009:80f::200e]:443'}})
        assert wi.extract_iocs(alert) == [('2a00:1450:4009:80f::200e', 'ipv6', 'data.office365.ClientIP')]

    def test_agent_ip_is_not_a_trigger(self, wi, make_alert, log_lines):
        """agent.ip is present on every agent alert — deliberately not extracted."""
        alert = make_alert(data={})  # agent.ip = 172.19.0.5 in the fixture
        assert wi.extract_iocs(alert) == []
        assert 'whisper: skip reason=non-global ioc=172.19.0.5' not in log_lines()
        assert 'whisper: skip reason=no-ioc' in log_lines()


class TestDomainExtraction:
    def test_domain_extracted_lowercased(self, wi, make_alert):
        alert = make_alert(data={'dns': {'rrname': 'Google.COM.'}})
        assert wi.extract_iocs(alert) == [('google.com', 'domain', 'data.dns.rrname')]

    def test_punycode_tld_accepted(self, wi, make_alert):
        """IDN domains render as A-labels in DNS logs — xn-- TLDs are real IOCs."""
        alert = make_alert(data={'dns': {'rrname': 'example.xn--p1ai'}})
        assert wi.extract_iocs(alert) == [('example.xn--p1ai', 'domain', 'data.dns.rrname')]

    def test_ip_in_domain_path_is_an_ip(self, wi, make_alert):
        """mapping §9: an IP arriving via a domain path is still an IP."""
        alert = make_alert(data={'dns': {'rrname': '8.8.8.8'}})
        assert wi.extract_iocs(alert) == [('8.8.8.8', 'ipv4', 'data.dns.rrname')]

    def test_private_ip_in_domain_path_guarded(self, wi, make_alert, log_lines):
        alert = make_alert(data={'dns': {'rrname': '192.168.1.10'}})
        assert wi.extract_iocs(alert) == []
        assert 'whisper: skip reason=non-global ioc=192.168.1.10' in log_lines()

    def test_garbage_domain_ignored_quietly(self, wi, make_alert, log_lines):
        alert = make_alert(data={'dns': {'rrname': 'not a domain!!'}})
        assert wi.extract_iocs(alert) == []
        lines = log_lines()
        # a value existed on a supported path → not a no-ioc case; no guard line either —
        # just the quiet debug note
        assert 'whisper: skip reason=no-ioc' not in lines
        assert not any('skip reason=non-global' in line for line in lines)
        assert any('ignoring value at data.dns.rrname' in line for line in lines)

    def test_single_label_not_a_domain(self, wi, make_alert):
        assert wi.extract_iocs(make_alert(data={'dns': {'rrname': 'localhost'}})) == []


class TestInternalNames:
    """Names that say something about the network they come from and can have no answer."""

    @pytest.mark.parametrize(
        'name',
        [
            'printer.local',
            'app.localhost',
            'host.localdomain',
            'db.internal',
            'wiki.intranet',
            'nas.private',
            'printer.lan',
            'router.home',
            'dc01.corp',
            '1.0.168.192.in-addr.arpa',
            'nas.home.arpa',
            'a.test',
            'b.example',
            'c.invalid',
            'd.onion',
            'DC01.Corp.Local.',
        ],
    )
    def test_never_sent(self, wi, make_alert, log_lines, name):
        assert wi.extract_iocs(make_alert(data={'dns': {'rrname': name}})) == []
        assert f'whisper: skip reason=internal-domain ioc={name.lower().rstrip(".")}' in log_lines()
        url = f'https://{name}/x'
        assert wi.extract_iocs(make_alert(data={'url': url})) == [] and wi.clean_url(url) is None

    @pytest.mark.parametrize('name', ['local.example.com', 'mylocal.com', 'corp.com', 'home.pl', 'a.testing'])
    def test_only_the_end_of_the_name_counts(self, wi, make_alert, name):
        assert wi.extract_iocs(make_alert(data={'dns': {'rrname': name}})) == [
            (name, 'domain', 'data.dns.rrname')
        ]


class TestUrlHostExtraction:
    """data.url is an active url_host path — host component of ABSOLUTE URLs only."""

    def test_absolute_url_host_extracted_as_domain(self, wi, make_alert):
        alert = make_alert(data={'url': 'https://evil.example.com/login.php'})
        assert wi.extract_iocs(alert) == [('evil.example.com', 'domain', 'data.url')]

    def test_absolute_url_with_ip_host(self, wi, make_alert):
        alert = make_alert(data={'url': 'http://185.220.101.1:8080/x'})
        assert wi.extract_iocs(alert) == [('185.220.101.1', 'ipv4', 'data.url')]

    def test_absolute_url_with_private_ip_guarded(self, wi, make_alert, log_lines):
        assert wi.extract_iocs(make_alert(data={'url': 'http://10.0.0.5/x'})) == []
        assert any('skip reason=non-global' in line for line in log_lines())

    def test_path_only_url_yields_nothing(self, wi, make_alert, log_lines):
        """nginx/apache access-log url values are path-only (Q1 live evidence)."""
        alert = make_alert(data={'url': '/q1test/suspicious.php'})
        assert wi.extract_iocs(alert) == []
        lines = log_lines()
        assert 'whisper: skip reason=no-ioc' not in lines  # present, just not an IOC
        assert not any('unsupported-type' in line for line in lines)  # data.url is active


class TestExtractionEdges:
    def test_no_supported_path_logs_no_ioc(self, wi, make_alert, log_lines):
        """TC-21."""
        assert wi.extract_iocs(make_alert(data={'something': 'else'})) == []
        assert 'whisper: skip reason=no-ioc' in log_lines()

    def test_unsupported_type_logged_not_extracted(self, wi, make_alert, log_lines):
        """TC-22: a file path is documented-but-inactive."""
        alert = make_alert(data={}, syscheck={'path': '/etc/passwd'})
        assert wi.extract_iocs(alert) == []
        lines = log_lines()
        assert 'whisper: skip reason=unsupported-type field=syscheck.path' in lines
        assert 'whisper: skip reason=no-ioc' not in lines  # values existed — not a no-ioc case

    def test_multiple_paths_deduplicated(self, wi, make_alert):
        alert = make_alert(data={'srcip': '185.220.101.1', 'src_ip': '185.220.101.1'})
        assert wi.extract_iocs(alert) == [('185.220.101.1', 'ipv4', 'data.srcip')]

    def test_multiple_distinct_iocs_ordered(self, wi, make_alert):
        alert = make_alert(data={'srcip': '185.220.101.1', 'dns': {'rrname': 'example.com'}})
        assert wi.extract_iocs(alert) == [
            ('185.220.101.1', 'ipv4', 'data.srcip'),
            ('example.com', 'domain', 'data.dns.rrname'),
        ]

    def test_the_source_address_comes_before_the_url(self, wi, make_alert):
        """A client picks the URL it asks for. It must not use up max_iocs before its own address."""
        alert = make_alert(data={'url': 'http://example.com/', 'srcip': '185.220.101.1'})
        assert [t for _, t, _ in wi.extract_iocs(alert)] == ['ipv4', 'domain']

    def test_list_valued_field_extracts_each(self, wi, make_alert):
        """JSON decoders can aggregate repeated fields into arrays."""
        alert = make_alert(data={'srcip': ['185.220.101.1', '185.220.101.2']})
        assert wi.extract_iocs(alert) == [
            ('185.220.101.1', 'ipv4', 'data.srcip'),
            ('185.220.101.2', 'ipv4', 'data.srcip'),
        ]

    def test_non_string_value_is_present_not_false_no_ioc(self, wi, make_alert, log_lines):
        """A numeric/dict value at a supported path must NOT produce the no-ioc line —
        the path was present; the value just isn't extractable."""
        assert wi.extract_iocs(make_alert(data={'srcip': 1234})) == []
        assert 'whisper: skip reason=no-ioc' not in log_lines()
        assert any('ignoring non-string value at data.srcip' in line for line in log_lines())

    def test_suricata_dest_ip_path(self, wi, make_alert):
        """Suricata uses dest_ip — NOT dst_ip (Q1 source audit)."""
        alert = make_alert(data={'dest_ip': '185.220.101.1'})
        assert wi.extract_iocs(alert) == [('185.220.101.1', 'ipv4', 'data.dest_ip')]

    def test_deep_guardduty_path(self, wi, make_alert):
        alert = make_alert(
            data={
                'aws': {
                    'service': {
                        'action': {
                            'networkConnectionAction': {'remoteIpDetails': {'ipAddressV4': '185.220.101.1'}}
                        }
                    }
                }
            }
        )
        assert wi.extract_iocs(alert) == [
            (
                '185.220.101.1',
                'ipv4',
                'data.aws.service.action.networkConnectionAction.remoteIpDetails.ipAddressV4',
            )
        ]


class TestHashCveJa3Extraction:
    """#84: file integrity, vulnerability and Suricata TLS alerts."""

    def test_file_hash(self, wi, make_alert):
        alert = make_alert(data={}, syscheck={'sha256_after': 'AB' * 32, 'path': '/tmp/x'})
        assert wi.extract_iocs(alert) == [('ab' * 32, 'hash', 'syscheck.sha256_after')]

    def test_cve(self, wi, make_alert):
        alert = make_alert(data={'vulnerability': {'cve': 'cve-2021-44228', 'status': 'Active'}})
        assert wi.extract_iocs(alert) == [('CVE-2021-44228', 'cve', 'data.vulnerability.cve')]

    def test_solved_cve_is_skipped(self, wi, make_alert, log_lines):
        """The package was patched or removed: an exploited-CVE alert would be wrong."""
        alert = make_alert(data={'vulnerability': {'cve': 'CVE-2021-44228', 'status': 'Solved'}})
        assert wi.extract_iocs(alert) == []
        assert 'whisper: skip reason=cve-solved ioc=CVE-2021-44228' in log_lines()

    def test_ja3_is_prefixed(self, wi, make_alert):
        """A bare 32-digit value would be looked up as an MD5 file hash."""
        alert = make_alert(data={'tls': {'ja3': {'hash': '51c64c77e60f3980eea90869b68c58a8'}}})
        assert wi.extract_iocs(alert) == [
            ('ja3:51c64c77e60f3980eea90869b68c58a8', 'ja3', 'data.tls.ja3.hash')
        ]

    def test_malformed_values_are_ignored(self, wi, make_alert):
        for data, extra in (
            ({'vulnerability': {'cve': 'GHSA-xxxx'}}, {}),
            ({'tls': {'ja3': {'hash': 'zz'}}}, {}),
            ({}, {'syscheck': {'sha256_after': 'ab' * 16}}),
        ):
            assert wi.extract_iocs(make_alert(data=data, **extra)) == []


class TestUrlLookup:
    """#84: URLs can hold tokens, so the lookup is opt-in and only sends scheme, host and path."""

    @pytest.mark.parametrize(
        'raw, sent',
        [
            ('https://evil.example.com/a/b.exe?token=s3cret#frag', 'https://evil.example.com/a/b.exe'),
            ('HTTP://user:s3cret@Evil.example.com:8080/x', 'http://evil.example.com:8080/x'),
            ('https://evil.example.com?token=s3cret', 'https://evil.example.com/'),
            ('http://[2001:4860:4860::8888]:81/x', 'http://[2001:4860:4860::8888]:81/x'),
            ('http://185.220.101.1/x', 'http://185.220.101.1/x'),
            ('https://evil.example.com/a;jsessionid=0A1B/b;v=1?x#y', 'https://evil.example.com/a/b'),
            ('https://evil.example.com/a%3Bjsessionid=0A1B', 'https://evil.example.com/a'),
            ('http://[2606:4700:4700::1111%25secret]/x', 'http://[2606:4700:4700::1111]/x'),
            ('http://10.0.0.5/x', None),
            ('http://intranet/x', None),
            ('ftp://evil.example.com/x', None),
            ('/only/a/path?token=s3cret', None),
            ('http://evil.example.com:99999/x', None),
            ('https://evil.example.com/' + 'a' * 3000, None),
        ],
    )
    def test_cleaning(self, wi, raw, sent):
        assert wi.clean_url(raw) == sent

    def test_off_by_default(self, wi, make_alert):
        alert = make_alert(data={'url': 'https://evil.example.com/login.php'})
        assert [t for _, t, _ in wi.extract_iocs(alert)] == ['domain']

    @pytest.mark.parametrize('options, types', [('{}', ['domain']), (URL_ON, ['domain', 'url'])])
    def test_main_reads_the_option(self, wi, write_alert, tmp_path, monkeypatch, options, types):
        seen = []

        def fake_enrich(ioc, ioc_type, *a, **k):
            seen.append((ioc_type, ioc))
            return {'integration': wi.INTEGRATION_NAME, 'whisper': {}}

        monkeypatch.setattr(wi, 'enrich', fake_enrich)
        monkeypatch.setattr(wi, 'send_event', lambda *a: 1)
        (tmp_path / 'options').write_text(options)
        alert = write_alert(data={'url': 'https://evil.example.com/login.php?token=s3cret'})
        assert wi.main(['s', alert, '', '', 'debug', str(tmp_path / 'options')]) == 0
        assert [t for t, _ in seen] == types
        assert not any('s3cret' in ioc for _, ioc in seen)


class TestOneLinePerRecord:
    """Agents control these fields; the log is what operators and the acceptance runs read."""

    @pytest.mark.parametrize(
        'data',
        [
            {'vulnerability': {'cve': 'CVE-1\nwhisper: emit dedup_key=x', 'status': 'Solved'}},
            {'vulnerability': {'cve': 'CVE-2021-44228\nwhisper: emit dedup_key=x', 'status': 'Solved'}},
            {'srcip': '[10.0.0.1]\nwhisper: emit dedup_key=x'},
            {'srcip': 'fe80::1%\nwhisper: emit dedup_key=x'},
        ],
    )
    def test_alert_fields_cannot_forge_a_line(self, wi, make_alert, log_lines, data):
        assert wi.extract_iocs(make_alert(data=data)) == []
        assert not any(line.startswith('whisper: emit') for line in log_lines())

    def test_log_strips_control_characters(self, wi, log_lines):
        wi.log_always('whisper: a\nb\x1b[31m\u2028c')
        assert log_lines() == ['whisper: a b [31m c']


OWN_RULE = {'id': '100501', 'level': 12, 'groups': ['whisper', 'whisper_enrichment', 'whisper_known_bad']}


class TestSelfAlertGuard:
    def test_self_alert_detected(self, wi, make_alert):
        alert = make_alert(rule=OWN_RULE, data={'integration': 'custom-whisper', 'whisper': {'ioc': 'x'}})
        assert wi.is_self_alert(alert) is True

    def test_every_shipped_rule_carries_the_group(self, wi):
        import xml.etree.ElementTree as ET
        from pathlib import Path

        rules = ET.parse(Path(wi.__file__).parent / 'whisper_rules.xml').getroot()
        assert wi.ENRICHMENT_GROUP in rules.get('name').split(',')

    def test_the_event_cannot_claim_to_be_ours(self, wi, make_alert):
        """data.* comes from the log line, so whoever writes it could switch its own lookup off."""
        alert = make_alert(data={'integration': 'custom-whisper', 'srcip': '185.220.101.1'})
        assert wi.is_self_alert(alert) is False

    @pytest.mark.parametrize('rule', [{}, {'groups': None}, {'groups': 'whisper_enrichment'}, 'x'])
    def test_odd_rule_is_not_self(self, wi, make_alert, rule):
        assert wi.is_self_alert(make_alert(rule=rule)) is False

    def test_normal_alert_not_self(self, wi, make_alert):
        assert wi.is_self_alert(make_alert(data={'srcip': '1.2.3.4'})) is False

    def test_main_exits_zero_on_self_alert(self, wi, write_alert, log_lines):
        alert_file = write_alert(rule=OWN_RULE, data={'integration': 'custom-whisper'})
        assert wi.main(['s', alert_file, '', '', 'debug']) == 0
        assert 'whisper: skip reason=self-alert' in log_lines()


class TestDedupKey:
    def test_format_with_agent(self, wi):
        assert wi.make_dedup_key('ipv4', '185.220.101.1', '001') == 'ipv4|185.220.101.1|001'

    def test_format_without_agent(self, wi):
        assert wi.make_dedup_key('domain', 'example.com', '001', include_agent=False) == 'domain|example.com'

    def test_scope_resolution(self, wi):
        assert wi.resolve_dedup_scope({'dedup_scope': 'org'}, {}) is False
        assert wi.resolve_dedup_scope({'dedup_scope': 'endpoint'}, {}) is True
        assert wi.resolve_dedup_scope({}, {'WHISPER_DEDUP_SCOPE': 'org'}) is False
        assert wi.resolve_dedup_scope({}, {}) is True  # default: per-endpoint


class TestSourceRef:
    def test_built_from_alert(self, wi, make_alert):
        ref = wi.build_source_ref(make_alert(data={'srcip': '1.2.3.4'}), 'data.srcip')
        assert ref == {
            'rule_id': '5710',
            'alert_id': '1751709600.123456',
            'agent_id': '001',
            'field_path': 'data.srcip',
            'original_full_log': 'Jul  5 10:00:00 server sshd[1234]: Failed password ...',
        }

    def test_full_log_truncated(self, wi, make_alert):
        ref = wi.build_source_ref(make_alert(full_log='x' * 2000), 'data.srcip')
        assert len(ref['original_full_log']) == wi.ORIGINAL_LOG_MAX


class TestVocabularyFormats:
    """The exact grep tokens the acceptance plan asserts on — do not drift."""

    def test_all_lines(self, wi, log_lines):
        wi.log_invoke('1.2.3.4', 'ipv4', 'ipv4|1.2.3.4|001')
        wi.log_skip('dedup', dedup_key='ipv4|1.2.3.4|001')
        wi.log_api('https://graph.whisper.online', 42)
        wi.log_error(wi.WhisperAuthError('401 from api'))
        wi.log_emit('ipv4|1.2.3.4|001', 2048)
        assert log_lines() == [
            'whisper: invoke ioc=1.2.3.4 type=ipv4 dedup_key=ipv4|1.2.3.4|001',
            'whisper: skip reason=dedup dedup_key=ipv4|1.2.3.4|001',
            'whisper: api url=https://graph.whisper.online ms=42',
            'whisper: error class=auth detail=401 from api',
            'whisper: emit dedup_key=ipv4|1.2.3.4|001 payload_bytes=2048',
        ]

    def test_error_taxonomy_classes(self, wi):
        assert wi.WhisperAuthError('x').log_class == 'auth'
        assert wi.WhisperTransportError('x').log_class == 'transport'
        assert wi.WhisperQueryError('x').log_class == 'query'
        assert wi.WhisperSocketError('x').log_class == 'socket'
