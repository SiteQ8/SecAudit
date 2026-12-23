#!/usr/bin/env python3
"""
SecAudit 1.0.0, by Ali AlEnezi

Assesses one web site: its headers, a set of small tests, and what two public
services know about it. Then it writes the reports.
Use it only on systems you own or have written permission to test.
"""

import sys
import argparse
import json
import asyncio
from datetime import datetime
from typing import Dict, List, Optional, Any
import colorama
from colorama import Fore, Back, Style

from modules.web_scanner import WebSecurityScanner
from modules.threat_intel import ThreatIntelligenceEngine
from modules.vulnerability_scanner import VulnerabilityScanner
from modules.reporter import SecurityReporter
from modules.cvss_calculator import CVSSCalculator
from utils.logger import SecurityLogger
from utils.config import Config

class SecAudit:
    """One assessment of one site"""

    def __init__(self, config_path: Optional[str] = None):
        """Initialize SecAudit with configuration"""
        colorama.init()
        self.config = Config(config_path)
        self.logger = SecurityLogger()
        self.results = {
            'scan_info': {
                'timestamp': datetime.now().isoformat(),
                'version': '1.0.0',
                'target': None
            },
            'web_security': {},
            'vulnerabilities': [],
            'threat_intelligence': {},
            'risk_assessment': {},
            'recommendations': []
        }

    def print_banner(self):
        """Say what this is, and on what condition"""
        print(f"\n{Fore.CYAN}SecAudit 1.0{Style.RESET_ALL}")
        print("Only for systems you own or have written permission to test.\n")

    async def run_assessment(self, target: str, scan_types: List[str] = None, output_dir: str = 'reports',
                             try_methods: bool = False):
        """
        Run the scans one after the other and write the reports

        Args:
            target: the address or domain of the site
            scan_types: 'web', 'vuln', 'threat', 'risk', or None for all of them
            output_dir: the folder for the reports
            try_methods: send the methods that can change something, instead of asking which ones are accepted
        """
        self.results['scan_info']['target'] = target
        self.print_banner()

        print(f"{Fore.GREEN}[INFO]{Style.RESET_ALL} Assessing {Fore.YELLOW}{target}{Style.RESET_ALL}")

        if not scan_types:
            scan_types = ['web', 'vuln', 'threat', 'risk']

        # Initialize scanners
        web_scanner = WebSecurityScanner(self.config)
        vuln_scanner = VulnerabilityScanner(self.config) 
        threat_engine = ThreatIntelligenceEngine(self.config)
        cvss_calc = CVSSCalculator()

        # Run scans based on selected types
        if 'web' in scan_types:
            print(f"\n{Fore.CYAN}[SCAN]{Style.RESET_ALL} Headers and HTTPS")
            self.results['web_security'] = await web_scanner.scan(target)

        if 'vuln' in scan_types:
            print(f"\n{Fore.CYAN}[SCAN]{Style.RESET_ALL} Small tests of the site")
            self.results['vulnerabilities'] = await vuln_scanner.scan(target, try_methods)

        if 'threat' in scan_types:
            print(f"\n{Fore.CYAN}[SCAN]{Style.RESET_ALL} What ThreatMiner and URLhaus know about it")
            self.results['threat_intelligence'] = await threat_engine.enrich(target)

        if 'risk' in scan_types:
            print(f"\n{Fore.CYAN}[SCAN]{Style.RESET_ALL} Risk score")
            self.results['risk_assessment'] = self.calculate_risk_score()

        # Generate recommendations
        self.results['recommendations'] = self.generate_recommendations()

        # Generate and save report
        reporter = SecurityReporter(self.config)
        report_path = await reporter.generate_report(self.results, output_dir=output_dir)

        print(f"\n{Fore.GREEN}[DONE]{Style.RESET_ALL} The reports are written, starting with the summary:")
        print(f"{Fore.YELLOW}{report_path}{Style.RESET_ALL}")

        return self.results

    def calculate_risk_score(self) -> Dict[str, Any]:
        """Calculate overall risk score based on findings"""
        total_score = 0.0
        risk_factors = []

        # Web security risk factors
        if self.results.get('web_security'):
            web_score = self.results['web_security'].get('security_score', 0)
            if web_score < 70:
                risk_factors.append({
                    'category': 'Web Security Headers',
                    'score': web_score,
                    'impact': 'Medium',
                    'description': 'Security headers that are missing or badly set'
                })
                total_score += (100 - web_score) * 0.3

        # Vulnerability risk factors  
        if self.results.get('vulnerabilities'):
            high_vulns = len([v for v in self.results['vulnerabilities'] 
                            if v.get('severity') == 'HIGH'])
            critical_vulns = len([v for v in self.results['vulnerabilities'] 
                                if v.get('severity') == 'CRITICAL'])

            if critical_vulns > 0:
                risk_factors.append({
                    'category': 'Critical Vulnerabilities',
                    'count': critical_vulns,
                    'impact': 'Critical',
                    'description': f'Critical findings: {critical_vulns}'
                })
                total_score += critical_vulns * 25

            if high_vulns > 0:
                risk_factors.append({
                    'category': 'High Vulnerabilities', 
                    'count': high_vulns,
                    'impact': 'High',
                    'description': f'High findings: {high_vulns}'
                })
                total_score += high_vulns * 15

        # Threat intelligence risk factors
        if self.results.get('threat_intelligence'):
            threat_score = self.results['threat_intelligence'].get('risk_score', 0)
            if threat_score > 5:
                risk_factors.append({
                    'category': 'Threat Intelligence',
                    'score': threat_score,
                    'impact': 'High' if threat_score > 7 else 'Medium',
                    'description': 'The site is known to the threat services'
                })
                total_score += threat_score * 10

        # Normalize score to 0-100
        final_score = min(100, max(0, total_score))

        risk_level = 'LOW'
        if final_score >= 70:
            risk_level = 'CRITICAL'
        elif final_score >= 50:
            risk_level = 'HIGH'
        elif final_score >= 30:
            risk_level = 'MEDIUM'

        return {
            'overall_score': round(final_score, 2),
            'risk_level': risk_level,
            'risk_factors': risk_factors,
            'calculated_at': datetime.now().isoformat()
        }

    def generate_recommendations(self) -> List[Dict[str, str]]:
        """Generate security recommendations based on findings"""
        recommendations = []

        # The findings come first, critical and then high. The page for managers shows five things,
        # so a missing header must not push a hole in the site off it.
        found = self.results.get('vulnerabilities', [])
        for level, most in (('CRITICAL', 3), ('HIGH', 2)):
            for vuln in [v for v in found if v.get('severity') == level][:most]:
                recommendations.append({
                    'category': 'Vulnerability Management',
                    'priority': level.capitalize(),
                    'title': f'Fix {vuln.get("type", "vulnerability")}',
                    'description': vuln.get('description', f'{level.capitalize()} vulnerability found'),
                    'remediation': vuln.get('recommendation', 'Apply security patches and updates')
                })

        # Web security recommendations
        if self.results.get('web_security'):
            # the old XSS filter is not worth adding, browsers no longer read it
            missing_headers = [h for h in self.results['web_security'].get('missing_headers', []) if h != 'X-XSS-Protection']
            for header in missing_headers[:5]:
                info = WebSecurityScanner.SECURITY_HEADERS[header]
                recommendations.append({
                    'category': 'Web Security',
                    'priority': 'High',
                    'title': f'Add the {header} header',
                    'description': f"{info['description']}. {info['recommendation']}.",
                    'remediation': 'Set it once in the web server, so that every page sends it'
                })

        # Threat intelligence recommendations
        if self.results.get('threat_intelligence', {}).get('risk_score', 0) > 5:
            recommendations.append({
                'category': 'Threat Intelligence',
                'priority': 'High',
                'title': 'Find out why the threat services know this site',
                'description': 'It may have been used in an attack, or be compromised now',
                'remediation': 'Check the server and its files, then ask the services to review the listing'
            })

        return recommendations

async def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(description='Assesses one web site and writes the reports. '
                                     'Use it only on systems you own or have written permission to test.')
    parser.add_argument('target', help='Address or domain of the site')
    parser.add_argument('--scans', '-s', 
                       choices=['web', 'vuln', 'threat', 'risk'], 
                       nargs='+', 
                       default=['web', 'vuln', 'threat', 'risk'],
                       help='The scans to run (default: all of them)')
    parser.add_argument('--config', '-c', help='JSON file with settings. None of the scans reads them yet')
    parser.add_argument('--output', '-o', default='reports', help='Folder for the reports (default: reports)')
    parser.add_argument('--try-methods', action='store_true',
                       help='Send a real PUT, DELETE, PATCH, TRACE and CONNECT instead of asking the server with OPTIONS. '
                            'A site that accepts them can lose data')

    args = parser.parse_args()

    try:
        audit = SecAudit(args.config)
        await audit.run_assessment(args.target, args.scans, args.output, args.try_methods)
        return 0
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}[INTERRUPTED]{Style.RESET_ALL} Stopped")
        return 1
    except Exception as e:
        print(f"\n{Fore.RED}[ERROR]{Style.RESET_ALL} The assessment failed: {str(e)}")
        return 1

def run():
    """What the installed command starts"""
    return asyncio.run(main())

if __name__ == "__main__":
    sys.exit(run())
