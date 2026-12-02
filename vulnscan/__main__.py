#!/usr/bin/env python3
"""VulnScan CLI"""
import argparse
import sys, sys, json
from .scanner import VulnScanner

BANNER = """\033[91m
   ██╗   ██╗██╗   ██╗██╗     ███╗   ██╗███████╗ ██████╗ █████╗ ███╗   ██╗
   ██║   ██║██║   ██║██║     ████╗  ██║██╔════╝██╔════╝██╔══██╗████╗  ██║
   ██║   ██║██║   ██║██║     ██╔██╗ ██║███████╗██║     ███████║██╔██╗ ██║
   ╚██╗ ██╔╝██║   ██║██║     ██║╚██╗██║╚════██║██║     ██╔══██║██║╚██╗██║
    ╚████╔╝ ╚██████╔╝███████╗██║ ╚████║███████║╚██████╗██║  ██║██║ ╚████║
     ╚═══╝   ╚═════╝ ╚══════╝╚═╝  ╚═══╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
\033[0m
   \033[93m🕷️  Web Vulnerability Scanner v1.0.0\033[0m
   \033[90mBy Yassine Lasraoui (redX000)\033[0m
"""

C = {'critical':'\033[91m','high':'\033[91m','medium':'\033[93m','low':'\033[94m','info':'\033[90m','R':'\033[0m','B':'\033[1m'}

def main():
    # Windows consoles using a legacy code page cannot print some symbols in the output;
    # replace unprintable characters instead of crashing (fix 2026-12).
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    p = argparse.ArgumentParser(prog='vulnscan')
    p.add_argument('target', help='Target URL')
    p.add_argument('--xss', action='store_true', help='Test XSS only')
    p.add_argument('--sqli', action='store_true', help='Test SQLi only')
    p.add_argument('--headers', action='store_true', help='Check headers only')
    p.add_argument('--lfi', action='store_true', help='Test LFI only')
    p.add_argument('--full', action='store_true', help='Full scan (default)')
    p.add_argument('--json', action='store_true', help='JSON output')
    p.add_argument('-o', '--output', help='Save results to file')
    p.add_argument('--timeout', type=int, default=10)
    args = p.parse_args()

    if not args.json:
        print(BANNER)
        print(f"  Target: {args.target}\n")

    scanner = VulnScanner(args.target, timeout=args.timeout)
    specific = args.xss or args.sqli or args.headers or args.lfi

    if not specific or args.full:
        scanner.full_scan()
    else:
        scanner.crawl_forms()
        parsed = __import__('urllib.parse', fromlist=['parse_qsl','urlparse'])
        params = dict(parsed.parse_qsl(parsed.urlparse(args.target).query))
        if args.xss: scanner.test_xss(params=params if params else None)
        if args.sqli: scanner.test_sqli(params=params if params else None)
        if args.headers: scanner.test_headers()
        if args.lfi: scanner.test_lfi(params=params if params else None)

    if args.json:
        out = [{'type':f.vuln_type,'severity':f.severity,'url':f.url,
                'parameter':f.parameter,'payload':f.payload,'evidence':f.evidence} for f in scanner.findings]
        print(json.dumps(out, indent=2))
    else:
        if not scanner.findings:
            print("  ✅ No vulnerabilities found!")
        else:
            sev_order = {'critical':0,'high':1,'medium':2,'low':3,'info':4}
            findings = sorted(scanner.findings, key=lambda f: sev_order.get(f.severity, 5))
            print(f"  {'═'*60}")
            print(f"  Found {len(findings)} issue(s)\n")
            for f in findings:
                c = C.get(f.severity, '')
                print(f"  {c}[{f.severity.upper()}]{C['R']} {f.vuln_type}")
                print(f"    URL: {f.url}")
                if f.parameter: print(f"    Param: {f.parameter}")
                if f.payload: print(f"    Payload: {f.payload}")
                if f.evidence: print(f"    Evidence: {f.evidence}")
                if f.description: print(f"    Info: {f.description}")
                print()

            crits = sum(1 for f in findings if f.severity == 'critical')
            highs = sum(1 for f in findings if f.severity == 'high')
            if crits: print(f"  🚨 {crits} CRITICAL findings!")
            if highs: print(f"  ⚠️  {highs} HIGH findings!")

    if args.output:
        with open(args.output, 'w') as f:
            out = [{'type':fi.vuln_type,'severity':fi.severity,'url':fi.url,
                    'parameter':fi.parameter,'payload':fi.payload,'evidence':fi.evidence} for fi in scanner.findings]
            json.dump(out, f, indent=2)
        print(f"\n  Results saved: {args.output}")

if __name__ == '__main__':
    main()
