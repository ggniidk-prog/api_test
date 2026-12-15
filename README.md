# API Security Auditor

Version: 1.0
Language: Python 3
Type: API Security Testing Tool
License: MIT

## Overview

API Security Auditor is a Python 3 command-line tool designed to perform non-invasive security assessments of API endpoints.

It checks common API security configurations, identifies potential security weaknesses, displays results using colored terminal output, and calculates a security score.

## Features

- HTTPS configuration inspection
- TLS certificate validation
- HTTP security header inspection
- CORS configuration checks
- HTTP methods inspection
- Server information disclosure detection
- Cookie security attribute checks
- Redirect behavior inspection
- Error information disclosure detection
- Automatic security scoring
- Colored terminal output
- JSON report export
- Multiple security standard profiles

Requirements

- Python 3.8+
- Internet connection
- No external Python packages required

## Installation

Clone the repository:
```shell
git clone https://github.com/USERNAME/api-security-auditor.git
```
Enter the project directory:

``shell
cd api-security-auditor
``
No additional dependencies are required.

Usage

Basic scan

```shell
python3 api_auditor.py -api "https://example.com/api"
```
Scan with report export
```shell
python3 api_auditor.py -api "https://example.com/api" -output report.json
```
Select security standard

2026 profile:
```shell
python3 api_auditor.py -api "https://example.com/api" -standard 2026
```
OWASP profile:
```shell
python3 api_auditor.py -api "https://example.com/api" -standard owasp
```
Available Arguments

Argument| Description| Required
"-api"| Target API URL| Yes
"-output"| JSON report filename| No
"-standard"| Security profile| No

Default standard: "2026"

Security Score

The tool calculates a score from 0 to 100.

Score| Classification
80–100| Good
50–79.9| Needs improvement
0–49.9| Poor

The score is based on passed checks, failed checks, and warnings. It is an indicative assessment, not an official security certification.

Result Types

- PASS: Check passed.
- FAIL: A potentially serious security issue was detected.
- WARN: Configuration requires further investigation.
- N/A: Check could not meaningfully be applied.

Report Export

When "-output" is specified, the scanner generates a JSON report containing:

- Target endpoint
- Scan timestamp
- Selected security profile
- Overall security score
- Passed checks
- Failed checks
- Warnings
- Detailed findings

Example:
```json
{
    "tool": "API Security Auditor",
    "endpoint": "https://example.com/api",
    "score": 85.0,
    "summary": {
        "passed": 8,
        "failed": 1,
        "warnings": 2
    }
}
```
Limitations

This version performs basic, non-invasive configuration checks.

It does not fully assess:

- Broken Object Level Authorization (BOLA)
- Broken authentication
- Broken function-level authorization
- SQL injection
- Server-side request forgery (SSRF)
- JWT implementation weaknesses
- Rate limiting effectiveness
- Business logic vulnerabilities

The selected profiles currently use the same baseline checks.

Legal Disclaimer

This software is intended for authorized security testing and educational purposes.

Only scan API endpoints that you own or have explicit permission to test.

The developer assumes no responsibility for unauthorized use or damage caused by misuse of this software.

Future Development

Planned improvements:

- OpenAPI / Swagger specification support
- JWT security inspection
- Authentication testing
- Rate-limit assessment
- API endpoint discovery
- OWASP API Security Top 10 coverage
- HTML report generation
- More detailed vulnerability severity ratings
- Configurable scan profiles

License

MIT License

Copyright (c) 2026

Permission is hereby granted, free of charge, to any person obtaining a copy of this software, to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies, subject to the conditions of the MIT License.

---

API Security Auditor — Python 3