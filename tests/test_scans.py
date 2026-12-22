"""Tests that contact nothing: what the scans send, and how they read what comes back."""

import asyncio
import html
import inspect
import os
import runpy
import sys
from datetime import datetime, timedelta
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

import pytest
from multidict import CIMultiDict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import secaudit  # noqa: E402
from modules.threat_intel import ThreatIntelligenceEngine  # noqa: E402
from modules.vulnerability_scanner import VulnerabilityScanner  # noqa: E402
from modules.web_scanner import WebSecurityScanner  # noqa: E402

SITE = 'https://staging.bank.example'


class Answer:
    """One answer of a made-up site"""

    def __init__(self, body='', status=200, headers=None, kind='text/html'):
        self.body, self.status, self.content_type = body, status, kind
        self.headers = CIMultiDict(headers or {})

    async def __aenter__(self):
        return self

    async def __aexit__(self, *error):
        return False

    async def text(self):
        return self.body

    async def json(self):
        return self.body


class Session:
    """Stands in for aiohttp: keeps each request, and answers with a function of the method and the address"""

    def __init__(self, answer):
        self.answer, self.sent = answer, []

    def request(self, method, url, **options):
        self.sent.append(method)
        return self.answer(method, url)

    def get(self, url, **options):
        return self.request('GET', url)

    def post(self, url, **options):
        return self.request('POST', url)

    def options(self, url, **options):
        return self.request('OPTIONS', url)

    async def close(self):
        pass


def scan(answer, **options):
    session = Session(answer)
    with patch('aiohttp.ClientSession', return_value=session):
        found = asyncio.run(VulnerabilityScanner(None).scan(SITE, **options))
    return found, session.sent


def methods(found):
    return [v['method'] for v in found if v['type'] == 'HTTP Method']


def test_the_server_is_asked_and_nothing_that_writes_is_sent():
    def answer(method, url):
        return Answer(status=204, headers={'Allow': 'GET, HEAD, PUT, OPTIONS'}) if method == 'OPTIONS' else Answer()
    found, sent = scan(answer)
    assert set(sent) == {'GET', 'OPTIONS'}
    assert methods(found) == ['PUT']


def test_a_server_that_does_not_say_gives_no_finding():
    found, _ = scan(lambda method, url: Answer(status=405 if method == 'OPTIONS' else 200))
    assert methods(found) == []


def test_the_methods_are_sent_when_the_user_asks():
    status = {'PUT': 201, 'DELETE': 403, 'TRACE': 405, 'CONNECT': 400, 'PATCH': 302}
    found, sent = scan(lambda method, url: Answer(status=status.get(method, 200)), try_methods=True)
    assert [m for m in sent if m != 'GET'] == ['PUT', 'DELETE', 'TRACE', 'CONNECT', 'PATCH']
    assert methods(found) == ['PUT']


@pytest.mark.parametrize('extra, expected', [([], False), (['--try-methods'], True)])
def test_the_option_is_off_unless_it_is_written(monkeypatch, extra, expected):
    given = []

    async def note(self, target, scans, output, try_methods):
        given.append(try_methods)
    monkeypatch.setattr(secaudit.SecAudit, 'run_assessment', note)
    monkeypatch.setattr(sys, 'argv', ['secaudit', SITE, *extra])
    assert secaudit.run() == 0
    assert given == [expected]


def form(print_it):
    """A site whose home page has one form field, and prints what it is given"""
    def answer(method, url):
        value = parse_qs(urlparse(str(url)).query).get('q', [''])[0]
        return Answer(f'<form><input name="q"></form><p>{print_it(value)}</p>')
    return [v for v in scan(answer)[0] if v['type'] == 'Reflected XSS']


def test_encoded_text_is_not_reflected_xss():
    assert form(html.escape) == []
    assert [v['parameter'] for v in form(str)] == ['q']


def recent(date):
    engine = ThreatIntelligenceEngine(None)
    return [i['type'] for i in engine._parse_threatminer_data([{'domain': 'bank.example', 'whois': {'creation_date': date}}])]


def test_only_the_last_year_is_recent():
    month_ago = datetime.now() - timedelta(days=30)
    assert recent(f'{month_ago:%Y-%m-%d %H:%M:%S}') == ['Recent Registration']
    assert recent(f'{month_ago:%Y-%m-%dT%H:%M:%SZ}') == ['Recent Registration']
    for old in ('2020-05-03 00:00:00', '2021-01-01T00:00:00Z', '20020202', '14-Mar-1998', '', None):
        assert recent(old) == [], old


def test_a_service_that_refuses_has_not_said_it_found_nothing():
    engine = ThreatIntelligenceEngine(None)
    session = Session(lambda method, url: Answer(status=401))
    with patch('aiohttp.ClientSession', return_value=session):
        sources = asyncio.run(engine.enrich(SITE))['threat_sources']
    assert {s['status'] for s in sources.values()} == {'no_answer'}
    assert '401' in sources['urlhaus']['error']


def test_header_names_are_read_in_any_case():
    def answer(method, url):
        return Answer(headers={'Server': 'nginx/1.18.0', 'X-Powered-By': 'PHP/8.1'})
    assert [v['evidence'] for v in scan(answer)[0] if v['type'] == 'Information Disclosure'] == ['nginx/1.18.0', 'PHP/8.1']
    with patch('aiohttp.ClientSession', return_value=Session(answer)):
        web = asyncio.run(WebSecurityScanner(None).scan(SITE))
    assert web['server_info'] == {'server': 'nginx/1.18.0', 'powered_by': 'PHP/8.1', 'status_code': 200}


def test_the_command_finds_its_function(monkeypatch):
    monkeypatch.chdir(ROOT)
    with patch('setuptools.setup') as setup:
        runpy.run_path('setup.py')
    given = setup.call_args[1]
    module, function = given['entry_points']['console_scripts'][0].split('=')[1].split(':')
    assert module in given['py_modules']
    assert not inspect.iscoroutinefunction(getattr(sys.modules[module], function))
