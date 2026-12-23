"""Does the shipped bundle still match the live Whisper graph and MCP server?

These checks call production, so the default `pytest` run never collects them. They run weekly from
.github/workflows/contract.yml, and by hand:

    pytest tests/contract                                    # this checkout
    WHISPER_BUNDLE_DIR=/path/to/bundle pytest tests/contract # another release
    WHISPER_API_KEY=... pytest tests/contract                # also the checks that need a key

They check shapes, never verdicts: a verdict may change any day, a field or a tool name may not.
"""

import re
import urllib.error
import urllib.request

import pytest
from live_bundle import ALERTS, KEYLESS_BUDGET, matches_all

# What a raw graph id looks like where an analyst expects a name: geoname:2950159, iana:292.
_ID_RE = re.compile(r'[a-z][a-z0-9_-]*:\d+')


def _fail(problems: 'list[str]') -> None:
    if problems:
        pytest.fail('\n'.join(problems), pytrace=False)


@pytest.mark.parametrize('kind', ALERTS)
@pytest.mark.parametrize('keyed', [False, True], ids=['keyless', 'keyed'])
def test_every_query_is_accepted(bundle, kind, keyed, request):
    if keyed:
        request.getfixturevalue('needs_key')
    if bundle.indicator(kind) is None:
        pytest.skip(f'this bundle does not enrich the type {kind}')
    run = bundle.run(kind, keyed)
    problems = [call.describe() for call in run.refused()]
    if run.error:
        problems.append(f'enrich() raised {run.error}')
    elif not run.calls:
        problems.append('enrich() sent no query')
    _fail([f'{run.label}: {p}' for p in problems])


def test_the_key_is_on_the_free_plan(bundle, needs_key):
    """The keyed checks stand for what a Free plan user gets, and only a Free plan key proves it."""
    rows = bundle.query("CALL whisper.quota() YIELD key, value WHERE key = 'plan' RETURN value", keyed=True)
    plan = str(rows[0].get('value')) if rows else 'unknown'
    if plan.upper() != 'FREE':
        pytest.skip(f'the key is on the plan {plan}, so the keyed checks do not prove Free plan access')


def test_mcp_tools_exist(bundle, needs_key):
    """Every tool whisper-investigate can call is served, and takes the argument it sends."""
    # Up to 1.2.2 every investigation went through one tool.
    table = getattr(bundle.cli, 'TOOLS', None)
    wanted = {t.name: t.argument for t in table.values()} if table else {'run_workflow': None}
    served = bundle.mcp_tools()
    problems = []
    for name, argument in sorted(wanted.items()):
        if name not in served:
            problems.append(f'the MCP server has no tool {name} ({len(served)} tools listed)')
        elif argument and argument not in served[name]:
            problems.append(f'the MCP tool {name} takes no argument {argument}, only {sorted(served[name])}')
    _fail(problems)


def test_display_fields_hold_names(bundle):
    """City and registrar are read by people: they must be names, not graph ids."""
    expected = {
        ('geo', 'city'): ('ipv4', 'ipv6'),
        ('whois', 'registrar'): ('domain',),
        ('whois', 'previous_registrar'): ('domain',),
    }
    optional = {('whois', 'previous_registrar')}  # most domains never changed registrar
    problems = []
    for (section, name), kinds in expected.items():
        seen = False
        for run in bundle.runs():
            value = ((run.envelope or {}).get(section) or {}).get(name)
            if run.kind not in kinds or not value:
                continue
            seen = True
            if _ID_RE.fullmatch(str(value)):
                problems.append(f'{section}.{name} is an id, {value!r} ({run.label})')
        if not seen and (section, name) not in optional:
            problems.append(f'{section}.{name} is missing from every enrichment of {" and ".join(kinds)}')
    _fail(problems)


def test_verdict_categories_exist(bundle):
    """Every feed category the verdict is based on is still a category in the graph."""
    # Bundles with a static feed table use the display names, later ones the graph's own slugs.
    prop = 'displayName' if hasattr(bundle.connector, 'FEED_CATEGORIES') else 'name'
    rows = bundle.query(f'MATCH (k:CATEGORY) RETURN k.{prop} AS category LIMIT 500')
    served = {r.get('category') for r in rows}
    # From 1.3.0 on, any other threat listing is suspicious, whatever its category.
    wanted = bundle.connector.CONFIRMED_BAD_CATEGORIES | getattr(
        bundle.connector, 'SUSPICIOUS_CATEGORIES', frozenset()
    )
    _fail([f'no CATEGORY node has the {prop} {c!r}' for c in sorted(wanted - served)])


def test_every_feed_has_a_category(bundle):
    """A listing without a category cannot count as evidence, so a listed host would look unknown."""
    if hasattr(bundle.connector, 'FEED_CATEGORIES'):
        rows = bundle.query(
            'MATCH (f:FEED_SOURCE)-[:BELONGS_TO]->(k:CATEGORY) RETURN f.id AS feed LIMIT 1000'
        )
        feeds = sorted({r['feed'] for r in rows})
        unknown = [f for f in feeds if bundle.connector.feed_category(f) is None]
        if unknown:
            _fail(
                [
                    f'the feed table is out of date: {len(unknown)} of {len(feeds)} live feeds have no '
                    f'category, for example {", ".join(unknown[:5])}'
                ]
            )
        return
    listings = [
        source
        for run in bundle.runs()
        for call in run.calls
        for row in call.rows
        for source in row.get('sources') or []
        if isinstance(source, dict) and source.get('feedId') and source.get('inCatalogue') is not False
    ]
    if not listings:
        pytest.skip('no answer of this run listed a feed')
    _fail(sorted({f'{s["feedId"]} is listed without a category' for s in listings if not s.get('category')}))


def test_tls_rule_matches_a_live_family(bundle):
    """Rule 100506 fires on a TLS fingerprint family, so at least one must still match it."""
    fields = bundle.rule_fields('100506', 'whisper.tls.family')
    assert fields, 'rule 100506 has no whisper.tls.family field'
    rows = bundle.query(
        'MATCH (t:TLS_FINGERPRINT)<-[:EMITS_TLS_FINGERPRINT]-(ip:IPV4) '
        'RETURN DISTINCT t.family AS family LIMIT 500'
    )
    families = sorted({str(r['family']) for r in rows if r.get('family')})
    if not any(matches_all(f, fields) for f in families):
        patterns = ', '.join(pattern for pattern, _ in fields)
        _fail([f'rule 100506 ({patterns}) matches none of the live families: {", ".join(families)}'])


def test_permalinks_open(bundle):
    """The console sends every address to its sign-in page, so for links there this only proves that
    the console answers, not that the page behind the sign-in exists."""
    links = sorted({r.envelope['permalink'] for r in bundle.runs() if (r.envelope or {}).get('permalink')})
    if not links:
        pytest.skip('no enrichment of this run has a permalink')
    problems = []
    for link in links:
        request = urllib.request.Request(link, headers={'User-Agent': bundle.client.USER_AGENT})
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                status = response.status
        except urllib.error.HTTPError as exc:
            status = exc.code
        if status == 404:
            problems.append(f'{link} answers HTTP 404')
    _fail(problems)


def test_the_keyless_run_stays_within_its_budget(bundle):
    """Last on purpose: it counts what the checks above sent."""
    bundle.runs()
    assert bundle.keyless_sent < KEYLESS_BUDGET, f'{bundle.keyless_sent} keyless queries sent'
