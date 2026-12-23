"""Tests that contact nothing: the reports and the CVSS formula."""

import asyncio
import copy
import csv
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import demo  # noqa: E402
from modules.cvss_calculator import CVSSCalculator  # noqa: E402
from modules.reporter import SecurityReporter  # noqa: E402
from secaudit import SecAudit  # noqa: E402


def write(results, folder, fmt='all'):
    return asyncio.run(SecurityReporter(None).generate_report(results, fmt, str(folder)))


def test_all_four_files_are_written(tmp_path):
    first = write(demo.RESULTS, tmp_path)
    assert first.endswith('_executive.html')
    names = sorted(os.listdir(tmp_path))
    assert [n.rsplit('_', 1)[-1].split('.', 1)[-1] for n in names] == ['csv', 'json', 'html', 'html']
    assert all(n.startswith('secaudit_staging_bank_example_') for n in names)


def test_the_technical_report_holds_every_finding(tmp_path):
    with open(write(demo.RESULTS, tmp_path, 'technical'), encoding='utf-8') as f:
        page = f.read()
    for v in demo.RESULTS['vulnerabilities']:
        assert v['type'] in page and v['cwe'] in page
    assert page.index('SQL Injection') < page.index('Sensitive Path Exposure')


def test_what_a_site_sends_is_printed_as_text(tmp_path):
    results = copy.deepcopy(demo.RESULTS)
    results['vulnerabilities'][0]['evidence'] = '<script>alert(1)</script>'
    results['recommendations'][0]['description'] = '<script>alert(1)</script>'
    for fmt in ('executive', 'technical'):
        with open(write(results, tmp_path, fmt), encoding='utf-8') as f:
            page = f.read()
        assert '<script>' not in page and '&lt;script&gt;' in page


def test_critical_work_comes_before_the_headers(tmp_path):
    results = copy.deepcopy(demo.RESULTS)
    headers = [{'priority': 'High', 'title': f'Add header {n}', 'description': ''} for n in range(5)]
    results['recommendations'] = headers + [{'priority': 'Critical', 'title': 'Fix SQL Injection', 'description': ''}]
    with open(write(results, tmp_path, 'executive'), encoding='utf-8') as f:
        page = f.read()
    assert page.index('Fix SQL Injection') < page.index('Add header 0')


def test_a_high_finding_reaches_the_page_for_managers(tmp_path):
    results = copy.deepcopy(demo.RESULTS)
    results['web_security']['missing_headers'] = ['Content-Security-Policy', 'Strict-Transport-Security', 'Referrer-Policy',
                                                  'Permissions-Policy', 'X-Frame-Options']
    results['vulnerabilities'].insert(0, {'type': 'Reflected XSS', 'severity': 'HIGH', 'description': 'In parameter: q'})
    audit = object.__new__(SecAudit)  # without its log files
    audit.results = results
    results['recommendations'] = audit.generate_recommendations()
    with open(write(results, tmp_path, 'executive'), encoding='utf-8') as f:
        page = f.read()
    assert page.index('Fix SQL Injection') < page.index('Fix Reflected XSS') < page.index('Add the Content-Security-Policy header')


def test_the_csv_has_one_line_for_each_finding(tmp_path):
    with open(write(demo.RESULTS, tmp_path, 'csv'), encoding='utf-8') as f:
        rows = list(csv.DictReader(f))
    assert [r['Severity'] for r in rows] == ['CRITICAL', 'MEDIUM', 'MEDIUM']


@pytest.mark.parametrize('metrics, score', [
    ('NLNNUHHH', 9.8), ('NLNNCHHH', 10.0), ('NLNRCLLN', 6.1), ('NLNNUHNN', 7.5), ('LLLNUHHH', 7.8), ('NLHNUHHH', 7.2), ('NLNNUNNN', 0.0),
])
def test_cvss_base_scores(metrics, score):
    assert CVSSCalculator().calculate_base_score(*metrics)['base_score'] == score
