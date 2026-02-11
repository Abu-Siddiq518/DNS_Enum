from flask import Flask, render_template, request, jsonify, Response
from flask_cors import CORS
import dns.resolver
import dns.reversename
import socket
import whois
import requests
import threading
import json
import time
import re
import os
import subprocess
import platform
import datetime
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
CORS(app)


# ─── Helpers ────────────────────────────────────────────────────────────────

def clean_domain(domain: str) -> str:
    domain = domain.strip().lower()
    domain = re.sub(r'^https?://', '', domain)
    domain = re.sub(r'^www\.', '', domain)
    domain = domain.split('/')[0]
    return domain


def safe_resolve(domain, record_type):
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 5
        answers = resolver.resolve(domain, record_type)
        return [str(r) for r in answers]
    except Exception:
        return []


# ─── Routes ─────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return render_template('index.html')


@app.route('/api/dns', methods=['POST'])
def dns_lookup():
    data = request.get_json()
    domain = clean_domain(data.get('domain', ''))
    if not domain:
        return jsonify({'error': 'Domain is required'}), 400

    record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA', 'PTR', 'SRV', 'CAA']
    results = {}

    for rtype in record_types:
        records = safe_resolve(domain, rtype)
        if records:
            results[rtype] = records

    # Reverse DNS for A records
    if 'A' in results:
        reverse = []
        for ip in results['A']:
            try:
                rev = dns.reversename.from_address(ip)
                ptr = safe_resolve(str(rev), 'PTR')
                if ptr:
                    reverse.append({'ip': ip, 'hostname': ptr[0]})
            except Exception:
                pass
        if reverse:
            results['REVERSE'] = reverse

    return jsonify({'domain': domain, 'records': results})


@app.route('/api/whois', methods=['POST'])
def whois_lookup():
    data = request.get_json()
    domain = clean_domain(data.get('domain', ''))
    if not domain:
        return jsonify({'error': 'Domain is required'}), 400

    try:
        w = whois.whois(domain)
        info = {}

        fields = [
            'domain_name', 'registrar', 'creation_date', 'expiration_date',
            'updated_date', 'status', 'emails', 'dnssec', 'name',
            'org', 'address', 'city', 'state', 'registrant_postal_code',
            'country', 'name_servers'
        ]

        for field in fields:
            val = getattr(w, field, None)
            if val:
                if hasattr(val, 'isoformat'):
                    info[field] = val.isoformat()
                elif isinstance(val, list):
                    serialized = []
                    for v in val:
                        if hasattr(v, 'isoformat'):
                            serialized.append(v.isoformat())
                        else:
                            serialized.append(str(v))
                    info[field] = serialized
                else:
                    info[field] = str(val)

        return jsonify({'domain': domain, 'whois': info})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/subdomains', methods=['POST'])
def subdomain_enum():
    data = request.get_json()
    domain = clean_domain(data.get('domain', ''))
    if not domain:
        return jsonify({'error': 'Domain is required'}), 400

    # Common subdomains wordlist
    wordlist = [
        'www', 'mail', 'ftp', 'localhost', 'webmail', 'smtp', 'pop', 'ns1', 'ns2',
        'imap', 'mx', 'remote', 'blog', 'server', 'vpn', 'monitor', 'dev', 'staging',
        'test', 'portal', 'admin', 'api', 'cdn', 'cloud', 'shop', 'store', 'app',
        'mobile', 'secure', 'gateway', 'dashboard', 'status', 'static', 'media',
        'images', 'img', 'assets', 'backup', 'db', 'database', 'support', 'help',
        'docs', 'wiki', 'forum', 'community', 'news', 'blog', 'feed', 'rss', 'demo',
        'sandbox', 'qa', 'uat', 'beta', 'alpha', 'internal', 'intranet', 'legacy',
        'old', 'new', 'v2', 'v1', 'web', 'www2', 'mail2', 'ns3', 'ns4', 'smtp2',
        'pop3', 'exchange', 'autodiscover', 'calendar', 'citrix', 'cpanel', 'whm',
        'ssl', 'direct', 'download', 'upload', 'files', 'git', 'svn', 'repo', 'jenkins'
    ]

    found = []
    lock = threading.Lock()

    def check_subdomain(sub):
        full = f"{sub}.{domain}"
        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = 2
            resolver.lifetime = 2
            answers = resolver.resolve(full, 'A')
            ips = [str(r) for r in answers]
            with lock:
                found.append({'subdomain': full, 'ips': ips, 'status': 'resolved'})
        except Exception:
            pass

    threads = []
    for sub in wordlist:
        t = threading.Thread(target=check_subdomain, args=(sub,))
        threads.append(t)
        t.start()
        if len(threads) >= 30:
            for t in threads:
                t.join()
            threads = []

    for t in threads:
        t.join()

    found.sort(key=lambda x: x['subdomain'])
    return jsonify({'domain': domain, 'subdomains': found, 'count': len(found)})


@app.route('/api/portscan', methods=['POST'])
def port_scan():
    data = request.get_json()
    domain = clean_domain(data.get('domain', ''))
    if not domain:
        return jsonify({'error': 'Domain is required'}), 400

    # Resolve IP
    try:
        ip = socket.gethostbyname(domain)
    except Exception as e:
        return jsonify({'error': f'Cannot resolve domain: {str(e)}'}), 400

    # Common ports with service names
    common_ports = {
        21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
        80: 'HTTP', 110: 'POP3', 111: 'RPC', 143: 'IMAP', 443: 'HTTPS',
        445: 'SMB', 587: 'SMTP-TLS', 993: 'IMAPS', 995: 'POP3S',
        1433: 'MSSQL', 1521: 'Oracle', 2222: 'SSH-Alt', 3306: 'MySQL',
        3389: 'RDP', 5432: 'PostgreSQL', 5900: 'VNC', 6379: 'Redis',
        8080: 'HTTP-Alt', 8443: 'HTTPS-Alt', 8888: 'HTTP-Dev',
        9200: 'Elasticsearch', 27017: 'MongoDB'
    }

    open_ports = []
    lock = threading.Lock()

    def check_port(port, service):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex((ip, port))
            sock.close()
            if result == 0:
                banner = ''
                try:
                    s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s2.settimeout(1)
                    s2.connect((ip, port))
                    s2.send(b'HEAD / HTTP/1.0\r\n\r\n')
                    banner = s2.recv(128).decode('utf-8', errors='ignore').split('\n')[0].strip()
                    s2.close()
                except Exception:
                    pass
                with lock:
                    open_ports.append({'port': port, 'service': service, 'banner': banner})
        except Exception:
            pass

    threads = []
    for port, service in common_ports.items():
        t = threading.Thread(target=check_port, args=(port, service))
        threads.append(t)
        t.start()

    for t in threads:
        t.join()

    open_ports.sort(key=lambda x: x['port'])
    return jsonify({'domain': domain, 'ip': ip, 'open_ports': open_ports})


@app.route('/api/http_headers', methods=['POST'])
def http_headers():
    data = request.get_json()
    domain = clean_domain(data.get('domain', ''))
    if not domain:
        return jsonify({'error': 'Domain is required'}), 400

    results = {}
    for scheme in ['https', 'http']:
        try:
            url = f"{scheme}://{domain}"
            resp = requests.get(url, timeout=8, allow_redirects=True,
                                headers={'User-Agent': 'Mozilla/5.0 (DomainEnum/1.0)'})
            headers = dict(resp.headers)
            results[scheme] = {
                'status_code': resp.status_code,
                'url': resp.url,
                'headers': headers,
                'redirect_chain': [r.url for r in resp.history]
            }
        except Exception as e:
            results[scheme] = {'error': str(e)}

    return jsonify({'domain': domain, 'results': results})


@app.route('/api/ssl', methods=['POST'])
def ssl_info():
    data = request.get_json()
    domain = clean_domain(data.get('domain', ''))
    if not domain:
        return jsonify({'error': 'Domain is required'}), 400

    import ssl
    import datetime

    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(8)
            s.connect((domain, 443))
            cert = s.getpeercert()

        # Parse cert info
        subject = dict(x[0] for x in cert.get('subject', []))
        issuer = dict(x[0] for x in cert.get('issuer', []))

        not_before = cert.get('notBefore', '')
        not_after = cert.get('notAfter', '')

        san = []
        for ext in cert.get('subjectAltName', []):
            san.append(ext[1])

        # Days until expiry
        days_left = None
        try:
            exp_date = datetime.datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')
            days_left = (exp_date - datetime.datetime.utcnow()).days
        except Exception:
            pass

        return jsonify({
            'domain': domain,
            'ssl': {
                'subject': subject,
                'issuer': issuer,
                'not_before': not_before,
                'not_after': not_after,
                'days_until_expiry': days_left,
                'san': san,
                'version': cert.get('version'),
                'serial_number': str(cert.get('serialNumber', '')),
            }
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/geoip', methods=['POST'])
def geo_ip():
    data = request.get_json()
    domain = clean_domain(data.get('domain', ''))
    if not domain:
        return jsonify({'error': 'Domain is required'}), 400

    try:
        ip = socket.gethostbyname(domain)
        resp = requests.get(f'http://ip-api.com/json/{ip}?fields=status,country,countryCode,region,regionName,city,isp,org,as,lat,lon,timezone,query', timeout=8)
        geo = resp.json()
        return jsonify({'domain': domain, 'ip': ip, 'geo': geo})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/full_scan', methods=['POST'])
def full_scan():
    data = request.get_json()
    domain = clean_domain(data.get('domain', ''))
    if not domain:
        return jsonify({'error': 'Domain is required'}), 400

    results = {'domain': domain}

    # DNS
    try:
        dns_resp = requests.post(request.url_root + 'api/dns', json={'domain': domain}, timeout=30)
        results['dns'] = dns_resp.json()
    except Exception as e:
        results['dns'] = {'error': str(e)}

    # WHOIS
    try:
        w_resp = requests.post(request.url_root + 'api/whois', json={'domain': domain}, timeout=30)
        results['whois'] = w_resp.json()
    except Exception as e:
        results['whois'] = {'error': str(e)}

    # GeoIP
    try:
        g_resp = requests.post(request.url_root + 'api/geoip', json={'domain': domain}, timeout=15)
        results['geoip'] = g_resp.json()
    except Exception as e:
        results['geoip'] = {'error': str(e)}

    return jsonify(results)


# ─── OpenRouter helpers ──────────────────────────────────────────────────────

def build_system_prompt(scan_data: dict) -> str:
    """Build a rich, context-aware system prompt with the full scan data injected."""
    domain  = scan_data.get('domain', 'unknown')
    ctx_raw = json.dumps(scan_data, indent=2, default=str)

    # Pre-extract key facts for the prompt so the AI focuses correctly
    dns_data    = scan_data.get('dns',   {})
    whois_data  = scan_data.get('whois', {})
    ssl_data    = scan_data.get('ssl',   {})
    port_data   = scan_data.get('ports', {})
    header_data = scan_data.get('http_headers', {})
    geo_data    = scan_data.get('geoip', {})
    sub_data    = scan_data.get('subdomains', {})

    # Extract specific values for context hints
    records     = dns_data.get('records', {})
    a_records   = records.get('A', [])
    mx_records  = records.get('MX', [])
    ns_records  = records.get('NS', [])
    txt_records = records.get('TXT', [])
    open_ports  = port_data.get('open_ports', [])
    subdomains  = sub_data.get('subdomains', [])
    ssl_info    = ssl_data.get('ssl', {})
    days_left   = ssl_info.get('days_until_expiry')
    whois_info  = whois_data.get('whois', {})
    geo_info    = geo_data.get('geo', {})

    # Build a human-readable context summary for the AI to reason from
    context_summary = f"""
=== SCAN SUMMARY FOR: {domain} ===

TARGET: {domain}
RESOLVED IP: {', '.join(a_records) if a_records else 'Not resolved'}
LOCATION: {geo_info.get('city','?')}, {geo_info.get('country','?')} (ISP: {geo_info.get('isp','?')}, ASN: {geo_info.get('as','?')})

DNS RECORDS:
  A records    : {', '.join(a_records) or 'None'}
  MX records   : {', '.join(mx_records) or 'None'}
  NS records   : {', '.join(ns_records) or 'None'}
  TXT records  : {len(txt_records)} found
  Has SPF      : {'Yes' if any('spf' in t.lower() for t in txt_records) else 'No'}
  Has DMARC    : {'Yes (check _dmarc)' if any('dmarc' in t.lower() for t in txt_records) else 'Not in TXT — check _dmarc subdomain'}
  Has DKIM     : {'Possible (check selector._domainkey)' if any('dkim' in t.lower() for t in txt_records) else 'Not directly visible in TXT'}

WHOIS:
  Registrar    : {whois_info.get('registrar','Unknown')}
  Created      : {whois_info.get('creation_date','Unknown')}
  Expires      : {whois_info.get('expiration_date','Unknown')}
  DNSSEC       : {whois_info.get('dnssec','Unknown')}

SSL/TLS:
  Issuer       : {ssl_info.get('issuer',{}).get('organizationName','Unknown')}
  Common Name  : {ssl_info.get('subject',{}).get('commonName','Unknown')}
  Expires      : {ssl_info.get('not_after','Unknown')} ({f'{days_left} days remaining' if days_left is not None else 'Unknown'})
  SANs count   : {len(ssl_info.get('san',[]))}

OPEN PORTS ({len(open_ports)} found):
{chr(10).join(f"  {p['port']}/tcp  {p['service']}  {p.get('banner','')}" for p in open_ports) or '  None found (or port scan not run)'}

SUBDOMAINS ({len(subdomains)} found):
{chr(10).join(f"  {s['subdomain']} → {', '.join(s['ips'])}" for s in subdomains[:20]) or '  None found (or subdomain scan not run)'}
{'  ... and more' if len(subdomains) > 20 else ''}

HTTP HEADERS (security-relevant):
"""

    # Extract security headers from HTTP data
    http_results = header_data.get('results', {})
    for scheme, info in http_results.items():
        if isinstance(info, dict) and 'headers' in info:
            hdrs = info['headers']
            sec_headers = ['Strict-Transport-Security','Content-Security-Policy',
                           'X-Frame-Options','X-Content-Type-Options',
                           'X-XSS-Protection','Referrer-Policy',
                           'Permissions-Policy','Server','X-Powered-By']
            for h in sec_headers:
                val = hdrs.get(h, 'MISSING')
                context_summary += f"  [{scheme.upper()}] {h}: {val}\n"

    context_summary += f"\n=== FULL RAW SCAN DATA (JSON) ===\n{ctx_raw}\n=== END ==="

    return f"""You are DomainRecon AI, an expert offensive and defensive cybersecurity analyst embedded inside a professional domain enumeration tool.

You have just performed a full reconnaissance scan of the domain: **{domain}**

{context_summary}

## YOUR ROLE
You are a senior security researcher. Answer every question with:
- **Specific data** from the scan above — always cite actual values (IPs, ports, record values, expiry dates, etc.)
- **Technical depth** — explain WHY something is a risk, not just that it is
- **Actionable advice** — what exact next steps or remediation commands to run
- **Honest assessment** — if data shows something is well-configured, say so; don't manufacture risks

## RESPONSE STYLE
- Use **bold** for key findings and field names
- Use bullet points for lists of findings
- Use `code blocks` for commands, DNS records, headers, or technical values
- Keep responses focused and scannable — avoid padding
- If the question is about data not in the scan (e.g., subdomains when that wasn't run), say so and suggest running that module

## SECURITY ANALYSIS GUIDELINES
When analyzing security posture, consider:
- **Email security**: SPF/DKIM/DMARC presence and correctness
- **TLS/SSL**: Certificate validity, expiry urgency, issuer trust, SANs
- **DNS hardening**: DNSSEC, CAA records, zone transfer exposure
- **Port exposure**: Unexpected open ports, old/risky services (Telnet/FTP/RDP exposed)
- **HTTP headers**: Missing HSTS, CSP, X-Frame-Options = common attack vectors
- **Infrastructure**: Hosting provider, CDN presence, single-point-of-failure risks
- **WHOIS**: Expiry risk, privacy protection, registrar lock status
- **Subdomain attack surface**: Dev/staging/admin subdomains increase risk

Do NOT invent findings. Only analyze what exists in the scan data above.
If a module wasn't run (e.g., ports = empty), acknowledge it and tell the user to run that scan.
"""


def call_openrouter(messages: list, stream: bool = False):
    """Send chat messages to OpenRouter API."""
    headers = {
        "Authorization": f"Bearer {os.environ.get('OPENROUTER_API_KEY')}",
        "Content-Type":  "application/json",
        "HTTP-Referer":  "http://localhost:5000",
        "X-Title":       "DomainRecon Suite",
    }
    payload = {
        "model":    os.environ.get('OPENROUTER_MODEL'),
        "messages": messages,
        "stream":   stream,
    }
    resp = requests.post(os.environ.get('OPENROUTER_BASE_URL'), headers=headers,
                         json=payload, timeout=60, stream=stream)
    resp.raise_for_status()
    return resp


# ─── Chatbot route ───────────────────────────────────────────────────────────

@app.route('/api/chat', methods=['POST'])
def chat():
    data      = request.get_json()
    user_msg  = data.get('message', '').strip()
    history   = data.get('history', [])       # [{role, content}, ...]
    scan_data = data.get('scan_data', {})     # full scan payload from frontend

    if not user_msg:
        return jsonify({'error': 'Message is required'}), 400

    system_prompt = build_system_prompt(scan_data)

    messages = [{"role": "system", "content": system_prompt}]
    for h in history[-20:]:                   # keep last 20 turns max
        messages.append({"role": h["role"], "content": h["content"]})
    messages.append({"role": "user", "content": user_msg})

    try:
        def generate():
            resp = call_openrouter(messages, stream=True)
            for line in resp.iter_lines():
                if not line:
                    continue
                line = line.decode('utf-8')
                if line.startswith('data: '):
                    payload = line[6:]
                    if payload == '[DONE]':
                        yield 'data: [DONE]\n\n'
                        break
                    try:
                        chunk = json.loads(payload)
                        delta = chunk['choices'][0]['delta'].get('content', '')
                        if delta:
                            yield f'data: {json.dumps({"delta": delta})}\n\n'
                    except Exception:
                        pass

        return Response(generate(), mimetype='text/event-stream',
                        headers={'Cache-Control': 'no-cache',
                                 'X-Accel-Buffering': 'no'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ─── Report generation route ─────────────────────────────────────────────────

@app.route('/api/report', methods=['POST'])
def generate_report():
    data      = request.get_json()
    scan_data = data.get('scan_data', {})
    domain    = scan_data.get('domain', 'unknown')
    ts        = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    system_prompt = f"""You are DomainRecon AI, an expert cybersecurity report writer producing a professional penetration testing recon report.

Generate a thorough, professional Domain Reconnaissance Report in clean Markdown. Be specific — use the actual data values from the scan.

The report MUST follow this exact structure:

---

# Domain Reconnaissance Report: {domain}

**Generated:** {ts}
**Analyst:** DomainRecon Suite (Automated)
**Classification:** Confidential — Authorized Use Only
**Target:** {domain}

---

## 1. Executive Summary
Write 4-6 sentences covering: what was scanned, overall security posture (Good/Fair/Poor), most critical findings, and top recommendation. Be specific with data.

## 2. Target Overview
A table with: Domain, Primary IP(s), Registrar, Created Date, Expires Date, Hosting Country, ISP/ASN, Hosting Provider.

## 3. DNS Record Analysis
3.1 Show ALL DNS records found in a table: Record Type | Value | Security Notes
3.2 Email authentication analysis: SPF (exists? correct?), DMARC (exists?), DKIM (visible?). Mark Missing as a risk.
3.3 DNSSEC status. CAA record analysis (if found).

## 4. WHOIS Intelligence
Table with all WHOIS data. Note: domain lock status, privacy protection, days until expiry (flag if < 60 days as HIGH risk), DNSSEC.

## 5. SSL/TLS Certificate Analysis
Table: Issuer | Common Name | Valid From | Valid To | Days Remaining | CRITICAL/WARNING/OK
Subject Alternative Names (SANs) — list them all. Note if wildcard cert.
Flag: expired (CRITICAL), < 30 days (HIGH), 30-90 days (MEDIUM).

## 6. HTTP Security Headers Analysis
Two tables (HTTP / HTTPS). For each response: Header | Value | Status (Present/Missing) | Risk
Security headers to check: Strict-Transport-Security, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, X-XSS-Protection, Referrer-Policy, Permissions-Policy.
Also note: Server header (information disclosure?), X-Powered-By.

## 7. Open Ports & Services
Table: Port | Service | Banner | Risk Level | Notes
Flag any: Telnet (23), FTP (21), RDP (3389), SMB (445) as HIGH/CRITICAL if found.
If port scan was not run, note this.

## 8. Subdomain Enumeration
Table: Subdomain | IP Address | Notes
Flag admin/dev/staging/internal subdomains as increased attack surface.
If not run, note this.

## 9. Geolocation & Infrastructure
Hosting country, ISP, ASN, lat/lon if available. Note CDN usage if detected.

## 10. Risk Assessment Matrix
A comprehensive table with ALL findings:
| # | Finding | Category | Severity | Description | Recommendation |
|---|---------|----------|----------|-------------|----------------|
Severity: Critical / High / Medium / Low / Informational
Include ALL issues found — minimum 5 rows, ideally 10+.

## 11. Prioritized Recommendations
Numbered list ordered Critical → High → Medium → Low:
For each: **Finding** — specific action with commands or links where applicable.

## 12. Appendix: Raw Data Summary
Brief tables of all raw values (DNS records, open ports, subdomains) for reference.

---
*Report generated by DomainRecon Suite · {ts} · Target: {domain}*

RULES:
- Use actual values from the scan data — never placeholder text like "N/A" when real data exists
- Every table must have proper markdown formatting with | separators
- Bold all severity labels: **Critical**, **High**, **Medium**, **Low**
- Be specific: "SPF record missing — email spoofing possible" not just "email security issue"
- If a module wasn't scanned, acknowledge it and recommend running it
"""

    user_msg = f"Generate the full report for this scan data:\n\n{json.dumps(scan_data, indent=2, default=str)}"

    messages = [
        {"role": "system",  "content": system_prompt},
        {"role": "user",    "content": user_msg},
    ]

    try:
        def generate():
            resp = call_openrouter(messages, stream=True)
            for line in resp.iter_lines():
                if not line:
                    continue
                line = line.decode('utf-8')
                if line.startswith('data: '):
                    payload = line[6:]
                    if payload == '[DONE]':
                        yield 'data: [DONE]\n\n'
                        break
                    try:
                        chunk = json.loads(payload)
                        delta = chunk['choices'][0]['delta'].get('content', '')
                        if delta:
                            yield f'data: {json.dumps({"delta": delta})}\n\n'
                    except Exception:
                        pass

        return Response(generate(), mimetype='text/event-stream',
                        headers={'Cache-Control': 'no-cache',
                                 'X-Accel-Buffering': 'no'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


if __name__ == '__main__':
    app.run(debug=os.environ.get('DEBUG', 'False').lower() == 'true',
             host=os.environ.get('APP_HOST', '0.0.0.0'),
             port=int(os.environ.get('APP_PORT', 5000)))
