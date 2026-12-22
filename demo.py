#!/usr/bin/env python3
"""Writes the reports of a made-up assessment and works out two CVSS scores. It contacts nothing."""

import asyncio

from modules.cvss_calculator import CVSSCalculator
from modules.reporter import SecurityReporter
from utils.config import Config

SITE = 'https://staging.bank.example'

# made-up results, in the shape the scans give
RESULTS = {
    'scan_info': {'timestamp': '2026-12-22T09:04:00', 'version': '1.0.0', 'target': SITE},
    'web_security': {
        'security_score': 38,
        'missing_headers': ['Content-Security-Policy', 'Permissions-Policy'],
        'security_headers': {
            'Content-Security-Policy': {'status': 'Missing', 'recommendation': 'Begin with default-src self and allow only what the site needs'},
            'Strict-Transport-Security': {
                'status': 'Present', 'value': 'max-age=86400',
                'analysis': {'issues': ['max-age (86400) is less than 1 year']},
            },
            'X-Frame-Options': {'status': 'Present', 'value': 'SAMEORIGIN', 'analysis': {'issues': []}},
            'Permissions-Policy': {'status': 'Missing', 'recommendation': 'List the features and who may use them'},
        },
    },
    'vulnerabilities': [
        {
            'type': 'SQL Injection', 'severity': 'CRITICAL', 'target': SITE, 'parameter': 'account',
            'description': 'SQL injection vulnerability detected in parameter: account',
            'evidence': "Database error message detected with payload: 1'",
            'recommendation': 'Implement parameterized queries and input validation', 'cwe': 'CWE-89',
        },
        {
            'type': 'Sensitive Path Exposure', 'severity': 'MEDIUM', 'target': SITE + '/backup',
            'description': 'Sensitive path accessible: /backup', 'status_code': 403,
            'recommendation': 'Restrict access to /backup or remove if unnecessary', 'cwe': 'CWE-200',
        },
        {
            'type': 'Security Configuration', 'severity': 'MEDIUM', 'target': SITE,
            'description': 'Content Security Policy not implemented',
            'recommendation': 'Implement content-security-policy security header', 'cwe': 'CWE-16',
        },
    ],
    'threat_intelligence': {
        'risk_score': 0,
        'threat_sources': {
            'threatminer': {'source': 'ThreatMiner', 'status': 'not_found'},
            'urlhaus': {'source': 'URLhaus', 'status': 'clean'},
        },
    },
    'risk_assessment': {
        'overall_score': 43.6, 'risk_level': 'MEDIUM',
        'risk_factors': [
            {'category': 'Web Security Headers', 'description': 'Security headers that are missing or badly set'},
            {'category': 'Critical Vulnerabilities', 'description': 'Critical findings: 1'},
        ],
    },
    'recommendations': [
        {'priority': 'Critical', 'title': 'Fix SQL Injection', 'description': 'SQL injection vulnerability detected in parameter: account'},
        {'priority': 'High', 'title': 'Add the Content-Security-Policy header', 'description': 'Limits where scripts and other content may come from. Begin with default-src self and allow only what the site needs.'},
        {'priority': 'High', 'title': 'Add the Permissions-Policy header', 'description': 'Turns off browser features the site does not use, such as the camera. List the features and who may use them.'},
    ],
}


def main():
    path = asyncio.run(SecurityReporter(Config()).generate_report(RESULTS, output_dir='reports'))
    print(f'The reports of a made-up assessment, starting with the summary:\n  {path}\n')

    cvss = CVSSCalculator()
    print('Two CVSS v3.1 base scores:')
    for name, metrics in (('SQL injection anyone can reach', 'NLNNUHHH'), ('Reflected script in a page', 'NLNRCLLN')):
        score = cvss.calculate_base_score(*metrics)
        print(f"  {score['base_score']:>4}  {score['severity']:<9} {name}  {score['vector_string']}")


if __name__ == '__main__':
    main()
