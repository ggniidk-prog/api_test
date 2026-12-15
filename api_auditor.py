
#!/usr/bin/env python3

import argparse
import urllib.request
import urllib.error
import ssl
import sys
import json
import re
import socket
from datetime import datetime
from urllib.parse import urlparse


class Color:
    RESET = "\033[0m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    CYAN = "\033[96m"
    BOLD = "\033[1m"
    WHITE = "\033[97m"


results = []
findings = []
passed = 0
failed = 0
warnings = 0
not_applicable = 0


def banner():
    print(Color.CYAN + Color.BOLD + r"""
     ___    ____  ____
    /   |  / __ \/  _/
   / /| | / /_/ // /
  / ___ |/ ____// /
 /_/  |_/_/   /___/

      API SECURITY AUDITOR
          VERSION 1.0
    """ + Color.RESET)


def report(name, status, detail, severity="INFO"):
    global passed, failed, warnings, not_applicable

    entry = {
        "test": name,
        "status": status,
        "severity": severity,
        "detail": detail
    }

    results.append(entry)

    if status == "PASS":
        passed += 1
        color = Color.GREEN
        symbol = "[PASS]"
    elif status == "FAIL":
        failed += 1
        color = Color.RED
        symbol = "[FAIL]"
        findings.append(entry)
    elif status == "WARN":
        warnings += 1
        color = Color.YELLOW
        symbol = "[WARN]"
        findings.append(entry)
    else:
        not_applicable += 1
        color = Color.BLUE
        symbol = "[N/A]"

    print(f"{color}{symbol} {name}: {detail}{Color.RESET}")


def request(url, method="HEAD", headers=None):
    req = urllib.request.Request(
        url,
        headers=headers or {
            "User-Agent": "API-Security-Auditor/1.0"
        },
        method=method
    )

    try:
        with urllib.request.urlopen(
            req,
            timeout=10,
            context=ssl.create_default_context()
        ) as response:
            body = response.read(8192).decode(
                "utf-8", errors="replace"
            )
            return response.status, response.headers, body

    except urllib.error.HTTPError as e:
        body = e.read(8192).decode("utf-8", errors="replace")
        return e.code, e.headers, body

    except Exception as e:
        return None, None, str(e)


def check_https(url):
    parsed = urlparse(url)

    if parsed.scheme == "https":
        report("HTTPS", "PASS", "Endpoint uses HTTPS.")
        return True

    report(
        "HTTPS",
        "FAIL",
        "Endpoint uses HTTP instead of HTTPS.",
        "HIGH"
    )
    return False


def check_tls(url):
    if not url.startswith("https://"):
        report("TLS certificate", "N/A",
               "TLS does not apply to HTTP endpoints.")
        return

    try:
        host = urlparse(url).hostname
        port = urlparse(url).port or 443

        with ssl.create_default_context().wrap_socket(
            socket.create_connection((host, port), timeout=10),
            server_hostname=host
        ) as sock:
            cert = sock.getpeercert()

        if cert:
            report(
                "TLS certificate",
                "PASS",
                "Certificate validated successfully."
            )
        else:
            report(
                "TLS certificate",
                "WARN",
                "Certificate information unavailable."
            )

    except Exception as e:
        report(
            "TLS certificate",
            "FAIL",
            f"TLS validation failed: {e}",
            "HIGH"
        )


def check_headers(headers):
    security_headers = {
        "Strict-Transport-Security": "HSTS header missing.",
        "X-Content-Type-Options": "X-Content-Type-Options missing.",
        "Content-Security-Policy": "CSP header missing.",
        "Referrer-Policy": "Referrer-Policy missing."
    }

    for header, message in security_headers.items():
        value = headers.get(header)

        if value:
            report(f"Header: {header}", "PASS", f"Present: {value}")
        else:
            report(f"Header: {header}", "WARN", message, "LOW")

    value = headers.get("Strict-Transport-Security", "")

    if value:
        if "max-age=" in value.lower():
            report("HSTS max-age", "PASS", value)
        else:
            report(
                "HSTS max-age",
                "WARN",
                "HSTS is missing a max-age directive.",
                "LOW"
            )


def check_server(headers):
    server = headers.get("Server")
    powered = headers.get("X-Powered-By")

    if server:
        report(
            "Server disclosure",
            "WARN",
            f"Server banner exposed: {server}",
            "LOW"
        )
    else:
        report("Server disclosure", "PASS",
               "No Server banner detected.")

    if powered:
        report(
            "Technology disclosure",
            "WARN",
            f"X-Powered-By exposed: {powered}",
            "LOW"
        )
    else:
        report("Technology disclosure", "PASS",
               "No X-Powered-By header detected.")


def check_cors(url):
    headers = {
        "Origin": "https://security-audit.invalid",
        "Access-Control-Request-Method": "GET"
    }

    status, response_headers, body = request(
        url, "OPTIONS", headers
    )

    if response_headers is None:
        report("CORS", "WARN",
               "Could not retrieve CORS configuration.")
        return

    origin = response_headers.get(
        "Access-Control-Allow-Origin", ""
    )

    credentials = response_headers.get(
        "Access-Control-Allow-Credentials", ""
    ).lower()

    if origin == "*" and credentials == "true":
        report(
            "CORS",
            "FAIL",
            "Wildcard origin combined with credentials.",
            "HIGH"
        )
    elif origin == "*":
        report(
            "CORS",
            "WARN",
            "Wildcard origin permits any website to read "
            "non-credentialed responses.",
            "MEDIUM"
        )
    elif origin == "https://security-audit.invalid":
        report(
            "CORS",
            "WARN",
            "The test origin was explicitly reflected. "
            "Verify the origin allowlist.",
            "MEDIUM"
        )
    elif origin:
        report("CORS", "PASS", f"Origin response: {origin}")
    else:
        report("CORS", "PASS",
               "No permissive CORS origin was advertised.")


def check_methods(url):
    status, headers, body = request(url, "OPTIONS")

    if headers is None:
        report("HTTP methods", "WARN",
               "Could not inspect allowed methods.")
        return

    methods = headers.get("Allow", "")
    cors_methods = headers.get(
        "Access-Control-Allow-Methods", ""
    )

    exposed = methods or cors_methods

    if not exposed:
        report("HTTP methods", "N/A",
               "Server did not advertise allowed methods.")
        return

    dangerous = [
        method for method in ["TRACE", "CONNECT"]
        if method in exposed.upper()
    ]

    if dangerous:
        report(
            "HTTP methods",
            "WARN",
            f"Potentially risky methods advertised: "
            f"{', '.join(dangerous)}",
            "MEDIUM"
        )
    else:
        report("HTTP methods", "PASS",
               f"Advertised methods: {exposed}")


def check_cookies(headers):
    cookies = headers.get_all("Set-Cookie") or []

    if not cookies:
        report("Cookie security", "N/A",
               "No cookies observed in the response.")
        return

    for cookie in cookies:
        name = cookie.split("=", 1)[0]

        for attribute in ["Secure", "HttpOnly"]:
            present = bool(re.search(
                rf"(?i)(?:^|;)\s*{attribute}(?:\s*(?:;|$))",
                cookie
            ))

            if present:
                report(
                    f"Cookie {name}: {attribute}",
                    "PASS",
                    f"{attribute} attribute present."
                )
            else:
                report(
                    f"Cookie {name}: {attribute}",
                    "FAIL" if attribute == "Secure" else "WARN",
                    f"Cookie lacks {attribute} attribute.",
                    "MEDIUM" if attribute == "Secure" else "LOW"
                )

        if re.search(r"(?i)(?:^|;)\s*SameSite\s*=", cookie):
            report(
                f"Cookie {name}: SameSite",
                "PASS",
                "SameSite attribute present."
            )
        else:
            report(
                f"Cookie {name}: SameSite",
                "WARN",
                "SameSite attribute missing.",
                "LOW"
            )


def check_redirect(url):
    status, headers, body = request(url, "HEAD")

    if headers is None:
        report("Redirect behavior", "WARN",
               "Could not inspect redirect behavior.")
        return

    location = headers.get("Location")

    if location and location.startswith("http://"):
        report(
            "Redirect behavior",
            "WARN",
            f"Redirect points to insecure HTTP: {location}",
            "MEDIUM"
        )
    else:
        report("Redirect behavior", "PASS",
               "No insecure HTTP redirect observed.")


def check_error_disclosure(body):
    patterns = [
        r"Traceback \(most recent call last\)",
        r"stack trace",
        r"SQL syntax.*error",
        r"password\s*=",
        r"api[_-]?key\s*=",
        r"secret\s*=",
        r"-----BEGIN PRIVATE KEY-----"
    ]

    matches = [
        pattern for pattern in patterns
        if re.search(pattern, body, re.IGNORECASE)
    ]

    if matches:
        report(
            "Error information disclosure",
            "WARN",
            "Potential sensitive diagnostic information detected.",
            "HIGH"
        )
    else:
        report(
            "Error information disclosure",
            "PASS",
            "No common diagnostic disclosure patterns detected."
        )


def calculate_score():
    applicable = passed + failed + warnings

    if applicable == 0:
        return 0

    return round(
        ((passed + warnings * 0.5) / applicable) * 100,
        1
    )


def save_report(filename, url, standard, score):
    data = {
        "tool": "API Security Auditor",
        "date": datetime.now().isoformat(),
        "endpoint": url,
        "standard": standard,
        "score": score,
        "summary": {
            "passed": passed,
            "failed": failed,
            "warnings": warnings,
            "not_applicable": not_applicable
        },
        "vulnerabilities": findings,
        "all_tests": results
    }

    with open(filename, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)

    print(
        f"\n{Color.GREEN}[+] Report saved: "
        f"{filename}{Color.RESET}"
    )


def main():
    parser = argparse.ArgumentParser(
        description="Non-invasive API Security Auditor"
    )

    parser.add_argument("-api", required=True)
    parser.add_argument("-output")
    parser.add_argument(
        "-standard",
        choices=["2026", "owasp"],
        default="2026"
    )

    args = parser.parse_args()
    url = args.api.strip()

    if not url.startswith(("http://", "https://")):
        print(Color.RED + "Invalid URL." + Color.RESET)
        sys.exit(1)

    parsed = urlparse(url)

    if not parsed.hostname or parsed.username or parsed.password:
        print(Color.RED + "Invalid or unsafe URL." + Color.RESET)
        sys.exit(1)

    banner()

    print(f"{Color.CYAN}Target: {url}")
    print(f"Standard: {args.standard}")
    print(f"Started: {datetime.now()}{Color.RESET}\n")

    check_https(url)
    check_tls(url)

    print(f"\n{Color.BOLD}--- Endpoint inspection ---{Color.RESET}")

    status, headers, body = request(url, "HEAD")

    if headers is None:
        report("Endpoint availability", "FAIL",
               f"Connection failed: {body}", "HIGH")

        score = calculate_score()

        if args.output:
            save_report(args.output, url, args.standard, score)

        return

    report("Endpoint availability", "PASS",
           f"HTTP response: {status}")

    check_headers(headers)
    check_server(headers)
    check_cookies(headers)
    check_redirect(url)
    check_cors(url)
    check_methods(url)
    check_error_disclosure(body)

    score = calculate_score()

    print(f"\n{Color.BOLD}========== RESULTS =========={Color.RESET}")
    print(f"{Color.GREEN}Passed: {passed}{Color.RESET}")
    print(f"{Color.RED}Failed: {failed}{Color.RESET}")
    print(f"{Color.YELLOW}Warnings: {warnings}{Color.RESET}")
    print(f"{Color.BLUE}N/A: {not_applicable}{Color.RESET}")

    color = (
        Color.GREEN if score >= 80
        else Color.YELLOW if score >= 50
        else Color.RED
    )

    print(
        f"\n{Color.BOLD}Security Score: "
        f"{color}{score}/100{Color.RESET}"
    )

    if findings:
        print(f"\n{Color.BOLD}FINDINGS{Color.RESET}")

        for item in findings:
            print(
                f"{Color.YELLOW}- [{item['severity']}] "
                f"{item['test']}: {item['detail']}"
                f"{Color.RESET}"
            )
    else:
        print(
            f"{Color.GREEN}No issues detected.{Color.RESET}"
        )

    if args.output:
        save_report(args.output, url, args.standard, score)

    print(f"\n{Color.CYAN}Audit completed.{Color.RESET}")


if __name__ == "__main__":
    main()
