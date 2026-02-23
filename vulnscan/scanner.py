#!/usr/bin/env python3
"""Core web vulnerability scanner"""

import re
import socket
import ssl
import json
import urllib.request
import urllib.parse
import urllib.error
from typing import List, Dict, Optional
from dataclasses import dataclass, field
from html.parser import HTMLParser


@dataclass
class Finding:
    vuln_type: str
    severity: str  # critical, high, medium, low, info
    url: str
    parameter: str = ""
    payload: str = ""
    evidence: str = ""
    description: str = ""


class FormParser(HTMLParser):
    """Extract forms and inputs from HTML"""
    def __init__(self):
        super().__init__()
        self.forms = []
        self.current_form = None

    def handle_starttag(self, tag, attrs):
        attrs_dict = dict(attrs)
        if tag == 'form':
            self.current_form = {
                'action': attrs_dict.get('action', ''),
                'method': attrs_dict.get('method', 'GET').upper(),
                'inputs': []
            }
        elif tag == 'input' and self.current_form is not None:
            self.current_form['inputs'].append({
                'name': attrs_dict.get('name', ''),
                'type': attrs_dict.get('type', 'text'),
                'value': attrs_dict.get('value', '')
            })
        elif tag == 'textarea' and self.current_form is not None:
            self.current_form['inputs'].append({
                'name': attrs_dict.get('name', ''),
                'type': 'textarea',
                'value': ''
            })

    def handle_endtag(self, tag):
        if tag == 'form' and self.current_form:
            self.forms.append(self.current_form)
            self.current_form = None


class VulnScanner:
    """Web application vulnerability scanner"""

    XSS_PAYLOADS = [
        '<script>alert(1)</script>',
        '"><script>alert(1)</script>',
        "'-alert(1)-'",
        '<img src=x onerror=alert(1)>',
        '"><img src=x onerror=alert(1)>',
        "javascript:alert(1)",
        '<svg/onload=alert(1)>',
        '{{7*7}}',  # SSTI
    ]

    SQLI_PAYLOADS = [
        "' OR '1'='1",
        "' OR '1'='1' --",
        "' UNION SELECT NULL--",
        "1' ORDER BY 1--",
        "1 AND 1=1",
        "1 AND 1=2",
        "' AND '1'='1",
        "1; DROP TABLE users--",
        "admin'--",
    ]

    SQLI_ERRORS = [
        r"SQL syntax.*MySQL", r"Warning.*mysql_", r"MySQLSyntaxErrorException",
        r"valid MySQL result", r"check the manual that (corresponds to|fits)",
        r"ORA-[0-9]+", r"Oracle.*Driver", r"Warning.*oci_",
        r"Microsoft.*ODBC.*SQL Server", r"SQLServer JDBC Driver",
        r"PostgreSQL.*ERROR", r"Warning.*pg_",
        r"SQLite.*error", r"sqlite3\.OperationalError",
        r"Unclosed quotation mark", r"quoted string not properly terminated",
    ]

    SSRF_PAYLOADS = [
        'http://127.0.0.1',
        'http://localhost',
        'http://[::1]',
        'http://169.254.169.254/latest/meta-data/',
        'http://metadata.google.internal/',
        'http://0x7f000001',
    ]

    LFI_PAYLOADS = [
        '../../../etc/passwd',
        '....//....//....//etc/passwd',
        '/etc/passwd',
        '..%2f..%2f..%2fetc%2fpasswd',
        '....\\....\\....\\windows\\system32\\drivers\\etc\\hosts',
        'php://filter/convert.base64-encode/resource=/etc/passwd',
    ]

    def __init__(self, target: str, timeout: int = 10, user_agent: str = None):
        self.target = target.rstrip('/')
        self.timeout = timeout
        self.user_agent = user_agent or 'VulnScan/1.0 (Security Scanner)'
        self.findings: List[Finding] = []
        self.forms_found: List[dict] = []

    def _request(self, url: str, data: dict = None, method: str = 'GET') -> Optional[Dict]:
        """Make HTTP request"""
        try:
            if method == 'GET' and data:
                params = urllib.parse.urlencode(data)
                url = f"{url}?{params}"
                req = urllib.request.Request(url)
            elif method == 'POST' and data:
                encoded = urllib.parse.urlencode(data).encode()
                req = urllib.request.Request(url, data=encoded)
            else:
                req = urllib.request.Request(url)

            req.add_header('User-Agent', self.user_agent)

            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

            with urllib.request.urlopen(req, timeout=self.timeout, context=ctx) as resp:
                body = resp.read().decode('utf-8', errors='replace')
                return {
                    'status': resp.status,
                    'headers': dict(resp.headers),
                    'body': body,
                    'url': resp.url
                }
        except urllib.error.HTTPError as e:
            body = e.read().decode('utf-8', errors='replace') if e.fp else ''
            return {'status': e.code, 'headers': {}, 'body': body, 'url': url}
        except Exception:
            return None

    def crawl_forms(self, url: str = None) -> List[dict]:
        """Find forms on the target page"""
        resp = self._request(url or self.target)
        if not resp:
            return []

        parser = FormParser()
        parser.feed(resp['body'])
        self.forms_found = parser.forms
        return parser.forms

    def test_xss(self, url: str = None, params: dict = None):
        """Test for reflected XSS"""
        target = url or self.target

        if params:
            for param_name in params:
                for payload in self.XSS_PAYLOADS:
                    test_params = params.copy()
                    test_params[param_name] = payload
                    resp = self._request(target, test_params)
                    if resp and payload in resp['body']:
                        self.findings.append(Finding(
                            vuln_type='XSS (Reflected)',
                            severity='high',
                            url=target,
                            parameter=param_name,
                            payload=payload,
                            evidence=f"Payload reflected in response",
                            description="User input reflected without sanitization"
                        ))
                        break

        # Test forms
        for form in self.forms_found:
            action = urllib.parse.urljoin(target, form['action']) if form['action'] else target
            for inp in form['inputs']:
                if inp['type'] in ('hidden', 'submit', 'button'):
                    continue
                for payload in self.XSS_PAYLOADS[:4]:
                    form_data = {i['name']: i['value'] for i in form['inputs'] if i['name']}
                    form_data[inp['name']] = payload
                    resp = self._request(action, form_data, form['method'])
                    if resp and payload in resp['body']:
                        self.findings.append(Finding(
                            vuln_type='XSS (Reflected)',
                            severity='high',
                            url=action,
                            parameter=inp['name'],
                            payload=payload,
                            evidence="Payload reflected in form response"
                        ))
                        break

    def test_sqli(self, url: str = None, params: dict = None):
        """Test for SQL injection"""
        target = url or self.target

        if params:
            for param_name in params:
                for payload in self.SQLI_PAYLOADS:
                    test_params = params.copy()
                    test_params[param_name] = payload
                    resp = self._request(target, test_params)
                    if resp:
                        for pattern in self.SQLI_ERRORS:
                            if re.search(pattern, resp['body'], re.IGNORECASE):
                                self.findings.append(Finding(
                                    vuln_type='SQL Injection',
                                    severity='critical',
                                    url=target,
                                    parameter=param_name,
                                    payload=payload,
                                    evidence=f"SQL error pattern detected: {pattern}"
                                ))
                                break

    def test_lfi(self, url: str = None, params: dict = None):
        """Test for Local File Inclusion"""
        target = url or self.target
        if not params:
            return

        for param_name in params:
            for payload in self.LFI_PAYLOADS:
                test_params = params.copy()
                test_params[param_name] = payload
                resp = self._request(target, test_params)
                if resp and ('root:' in resp['body'] or 'daemon:' in resp['body']):
                    self.findings.append(Finding(
                        vuln_type='Local File Inclusion (LFI)',
                        severity='critical',
                        url=target,
                        parameter=param_name,
                        payload=payload,
                        evidence="/etc/passwd contents found in response"
                    ))
                    break

    def test_headers(self, url: str = None):
        """Check security headers"""
        resp = self._request(url or self.target)
        if not resp:
            return

        headers = {k.lower(): v for k, v in resp['headers'].items()}
        checks = {
            'x-frame-options': ('Clickjacking protection', 'medium'),
            'x-content-type-options': ('MIME-type sniffing protection', 'low'),
            'x-xss-protection': ('Browser XSS filter', 'low'),
            'strict-transport-security': ('HSTS enforcement', 'medium'),
            'content-security-policy': ('Content Security Policy', 'medium'),
            'referrer-policy': ('Referrer Policy', 'low'),
            'permissions-policy': ('Permissions Policy', 'low'),
        }

        for header, (desc, severity) in checks.items():
            if header not in headers:
                self.findings.append(Finding(
                    vuln_type='Missing Security Header',
                    severity=severity,
                    url=resp.get('url', self.target),
                    parameter=header,
                    description=f"Missing {desc} header"
                ))

        # Check for information disclosure
        server = headers.get('server', '')
        if server:
            self.findings.append(Finding(
                vuln_type='Information Disclosure',
                severity='info',
                url=self.target,
                parameter='Server',
                evidence=server,
                description=f"Server header reveals: {server}"
            ))

        powered = headers.get('x-powered-by', '')
        if powered:
            self.findings.append(Finding(
                vuln_type='Information Disclosure',
                severity='low',
                url=self.target,
                parameter='X-Powered-By',
                evidence=powered,
                description=f"Technology disclosure: {powered}"
            ))

    def test_ssl(self, hostname: str = None):
        """Check SSL/TLS configuration"""
        host = hostname or urllib.parse.urlparse(self.target).hostname
        if not host:
            return

        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(socket.socket(), server_hostname=host) as s:
                s.settimeout(self.timeout)
                s.connect((host, 443))
                cert = s.getpeercert()
                protocol = s.version()

                if protocol in ('TLSv1', 'TLSv1.1'):
                    self.findings.append(Finding(
                        vuln_type='Weak TLS Version',
                        severity='medium',
                        url=self.target,
                        evidence=f"Server supports {protocol}",
                        description="Deprecated TLS version in use"
                    ))

                # Check cert expiry
                import datetime
                not_after = datetime.datetime.strptime(
                    cert['notAfter'], '%b %d %H:%M:%S %Y %Z'
                )
                if not_after < datetime.datetime.utcnow():
                    self.findings.append(Finding(
                        vuln_type='Expired SSL Certificate',
                        severity='high',
                        url=self.target,
                        evidence=f"Expired: {cert['notAfter']}"
                    ))
        except Exception:
            pass

    def full_scan(self) -> List[Finding]:
        """Run all vulnerability checks"""
        self.crawl_forms()
        self.test_headers()
        self.test_ssl()

        # Parse existing URL params
        parsed = urllib.parse.urlparse(self.target)
        params = dict(urllib.parse.parse_qsl(parsed.query))

        if params:
            self.test_xss(params=params)
            self.test_sqli(params=params)
            self.test_lfi(params=params)

        # Test forms
        self.test_xss()
        return self.findings
