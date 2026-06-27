from flask import Flask, render_template, request
import requests
import socket
import ssl
import time
from urllib.parse import urlparse

app = Flask(__name__)


def normalize_url(raw_url):
    value = (raw_url or "").strip()
    if not value:
        raise ValueError("Please enter a website URL.")

    if "://" not in value:
        value = f"https://{value}"

    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("Please enter a valid website URL.")

    return value


def analyze_website(url):
    start = time.time()
    response = requests.get(url, timeout=10, allow_redirects=True)
    end = time.time()

    response_time = round((end - start) * 1000, 2)
    parsed = urlparse(url)
    domain = parsed.netloc
    https_enabled = parsed.scheme == "https"

    try:
        ip_address = socket.gethostbyname(domain)
    except socket.gaierror:
        ip_address = "Unknown"

    server = response.headers.get("Server", "Unknown")

    ssl_status = "Not Available"
    ssl_issuer = "Unknown"
    ssl_expiry = "Unknown"

    if https_enabled:
        try:
            context = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    certificate = ssock.getpeercert()
                    ssl_status = "Valid"
                    ssl_issuer = dict(x[0] for x in certificate.get("issuer", [])) .get("organizationName", "Unknown")
                    ssl_expiry = certificate.get("notAfter", "Unknown")
        except Exception:
            ssl_status = "Invalid"

    headers = response.headers
    security_headers = {
        "Content-Security-Policy": "Present" if "Content-Security-Policy" in headers else "Missing",
        "Strict-Transport-Security": "Present" if "Strict-Transport-Security" in headers else "Missing",
        "X-Frame-Options": "Present" if "X-Frame-Options" in headers else "Missing",
        "X-Content-Type-Options": "Present" if "X-Content-Type-Options" in headers else "Missing",
    }

    score = 50
    if https_enabled:
        score += 20
    if response.status_code == 200:
        score += 10

    present_headers = sum(1 for value in security_headers.values() if value == "Present")
    score += present_headers * 5
    if ssl_status == "Valid":
        score += 10

    score = min(score, 100)

    if score >= 85:
        risk = "LOW"
    elif score >= 65:
        risk = "MEDIUM"
    else:
        risk = "HIGH"

    recommendations = []
    if not https_enabled:
        recommendations.append("Enable HTTPS encryption.")

    for header, value in security_headers.items():
        if value == "Missing":
            recommendations.append(f"Add {header}")

    if ssl_status != "Valid":
        recommendations.append("Install a valid SSL certificate.")

    if not recommendations:
        recommendations.append("No major security issues detected.")

    return {
        "url": url,
        "score": score,
        "risk": risk,
        "status_code": response.status_code,
        "response_time": response_time,
        "https_status": "Enabled ✅" if https_enabled else "Disabled ❌",
        "server": server,
        "ip_address": ip_address,
        "ssl_status": ssl_status,
        "ssl_issuer": ssl_issuer,
        "ssl_expiry": ssl_expiry,
        "security_headers": security_headers,
        "recommendations": recommendations,
    }


@app.route('/')
def home():
    return render_template('index.html', scanned=False)


@app.route('/scan', methods=['POST'])
def scan():
    url = request.form.get('url', '').strip()

    try:
        normalized_url = normalize_url(url)
        report = analyze_website(normalized_url)
        return render_template('index.html', scanned=True, **report)
    except Exception as exc:
        return render_template(
            'index.html',
            scanned=True,
            url=url,
            score=0,
            risk='HIGH',
            status_code='Error',
            response_time='N/A',
            https_status='Failed ❌',
            server='Unknown',
            ip_address='Unknown',
            ssl_status='Unknown',
            ssl_issuer='Unknown',
            ssl_expiry='Unknown',
            security_headers={},
            recommendations=[f'Scan failed: {exc}'],
        )


if __name__ == '__main__':
    app.run(debug=True)