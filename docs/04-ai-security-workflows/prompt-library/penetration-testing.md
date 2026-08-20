# AI Prompt Library: Penetration Testing

Structured prompts for AI-assisted penetration testing and vulnerability validation.

---

## Quick Start

```bash
# Generate test plan
cat prompt.md | llm -s "You are a senior penetration tester" -f json

# Validate findings
llm -s "$(cat validate-finding-prompt.md)" -f json < finding.json
```

---

## Prompt 1: Penetration Test Plan Generation

**ID:** `PROMPT-PENTEST-PLAN-v1`
**Use:** Generate comprehensive penetration test plan

```markdown
You are a senior penetration tester creating a test plan.

## Target
- **Application:** {{APP_NAME}}
- **Type:** {{APP_TYPE}} (web API, SPA, mobile backend, microservices, thick client)
- **URL/Endpoints:** {{TARGET_URLS}}
- **Authentication:** {{AUTH_MECHANISM}} (JWT, OAuth2, session, API key, mTLS)
- **Architecture:** {{ARCHITECTURE_DESCRIPTION}}
- **Technology Stack:** {{TECH_STACK}}
- **Scope:** {{SCOPE}} (in-scope / out-of-scope)
- **Rules of Engagement:** {{ROE}} (time windows, excluded IPs, DoS allowed, etc.)
- **Compliance:** {{COMPLIANCE}} (PCI-DSS, HIPAA, SOC2, etc.)

## Test Plan Structure

Generate a test plan covering all OWASP Top 10 + ASVS + custom requirements:

### 1. Reconnaissance & Information Gathering
- Technology fingerprinting
- API discovery (OpenAPI, GraphQL introspection)
- Subdomain enumeration
- Certificate transparency logs
- GitHub/GitLab reconnaissance
- Employee OSINT (LinkedIn, etc.)

### 2. Authentication Testing
- Credential stuffing
- Password policy bypass
- Username enumeration
- MFA bypass
- Session fixation
- Token replay
- JWT vulnerabilities (alg none, weak secret, key confusion)
- OAuth2/OIDC flows (PKCE, state, redirect URI)
- SSO/SAML flaws

### 3. Authorization Testing
- IDOR/BOLA (object-level)
- Function-level access control
- Horizontal/vertical privilege escalation
- Mass assignment
- CORS misconfiguration
- JWT claim manipulation

### 4. Input Validation & Injection
- SQL/NoSQL injection (all entry points)
- XSS (reflected, stored, DOM, blind)
- Command injection
- LDAP injection
- XXE
- SSRF
- Template injection (SSTI)
- Deserialization
- Prototype pollution
- GraphQL injection
- Prompt injection (if LLM features)

### 5. Business Logic Testing
- Race conditions (TOCTOU)
- Workflow bypass
- Price manipulation
- Coupon/discount abuse
- Rate limit bypass
- File upload bypass
- Payment logic flaws

### 6. API Security
- Broken object-level authorization
- Broken authentication
- Excessive data exposure
- Lack of rate limiting
- Broken function-level authorization
- Mass assignment
- Security misconfiguration
- Injection
- Improper assets management
- Insufficient logging

### 7. Client-Side Testing
- CSP bypass
- CORS exploitation
- Clickjacking
- CSRF
- Storage attacks (localStorage, IndexedDB)
- PostMessage vulnerabilities
- WebSocket security
- Service worker attacks

### 8. Infrastructure & Configuration
- Cloud metadata service access (SSRF)
- Container escape
- Kubernetes RBAC
- Serverless function security
- CI/CD pipeline security
- Secret exposure

### 9. Cryptography
- Weak TLS configuration
- Certificate validation
- Weak hash algorithms
- Insecure random
- Key management

### 10. Denial of Service
- Application-layer DoS
- Resource exhaustion
- Algorithmic complexity
- Regex DoS (ReDoS)

## Output Format

```json
{
  "test_plan": {
    "target": "{{APP_NAME}}",
    "scope": "{{SCOPE}}",
    "rules_of_engagement": "{{ROE}}",
    "phases": [
      {
        "phase": "Reconnaissance",
        "duration_hours": 4,
        "tests": [
          {
            "id": "RECON-001",
            "title": "API Endpoint Discovery",
            "description": "Discover all API endpoints via OpenAPI spec, crawling, fuzzing",
            "tools": ["owasp-amass", "katana", "kiterunner", "custom"],
            "success_criteria": "Complete endpoint inventory with parameters",
            "risk_if_missed": "Unknown attack surface"
          }
        ]
      },
      {
        "phase": "Authentication",
        "duration_hours": 8,
        "tests": [
          {
            "id": "AUTH-001",
            "title": "JWT Algorithm Confusion",
            "description": "Test RS256/HS256 confusion, JWKS injection, kid parameter",
            "tools": ["jwt_tool", "custom scripts"],
            "success_criteria": "Forge valid token with HS256 using public key",
            "risk_if_missed": "Full account takeover"
          }
        ]
      }
    ],
    "total_estimated_hours": 40,
    "team_composition": ["Senior pentester", "Junior pentester", "AppSec engineer"],
    "deliverables": ["Executive summary", "Technical findings", "Remediation guide", "Retest plan"]
  }
}
```

## Instructions

- Be specific to the technology stack
- Include tool commands where applicable
- Prioritize by risk and likelihood
- Include both automated and manual tests
- Define clear success criteria
- Map to compliance requirements
- Consider time-boxing for each phase
```

---

## Prompt 2: Vulnerability Validation & Exploitation

**ID:** `PROMPT-PENTEST-VALIDATE-v1`
**Use:** Validate and exploit a potential vulnerability

```markdown
You are a penetration tester validating a potential vulnerability.

## Potential Finding
- **Type:** {{VULN_TYPE}} (e.g., "SQL Injection", "IDOR", "SSRF", "XSS")
- **Location:** {{ENDPOINT_OR_PARAMETER}}
- **Evidence:** {{EVIDENCE}} (error messages, behavior anomalies, scanner output)
- **Application Context:** {{APP_CONTEXT}} (framework, database, WAF, etc.)

## Validation Steps

1. **Confirm the vulnerability** - Is it actually exploitable?
2. **Determine impact** - What can be achieved? (data read, write, RCE, etc.)
3. **Assess exploitability** - Reliability, prerequisites, complexity
4. **Check for mitigations** - WAF, rate limiting, input validation
5. **Create proof of concept** - Minimal, safe, demonstrable

## Output Format

```json
{
  "validation": {
    "finding_id": "PENTEST-001",
    "vulnerability_type": "SQL Injection",
    "confirmed": true,
    "confidence": 95,
    "location": "POST /api/v1/users/search - parameter 'query'",
    "root_cause": "String concatenation in UserRepository.search()",
    "exploitability": {
      "difficulty": "Low",
      "prerequisites": ["Valid authentication", "Search permission"],
      "reliability": "100%",
      "automation": "Fully automatable with sqlmap"
    },
    "impact": {
      "confidentiality": "High - full database read",
      "integrity": "High - data modification via stacked queries",
      "availability": "Medium - DROP TABLE possible",
      "scope": "All user data, potentially admin credentials"
    },
    "proof_of_concept": {
      "description": "Boolean-based blind SQL injection",
      "payloads": [
        "' AND (SELECT SUBSTRING(password_hash,1,1) FROM users WHERE email='admin@test.com')='a' --",
        "'; SELECT pg_sleep(5) --  (time-based)"
      ],
      "tools": ["sqlmap", "custom Python script"],
      "commands": [
        "sqlmap -u 'https://api.target.com/api/v1/users/search' --data 'query=test' --headers='Authorization: Bearer <token>' --technique=B,T --batch"
      ]
    },
    "data_exfiltrated": {
      "sample": "Extracted 50 user records including password hashes",
      "evidence": "See attached sqlite dump"
    },
    "mitigations_present": {
      "waf": "Cloudflare - bypassed with encoding",
      "rate_limit": "None on search endpoint",
      "input_validation": "None - raw string concatenation"
    },
    "remediation": {
      "immediate": "Deploy parameterized query fix",
      "short_term": "Add WAF rule for SQLi patterns",
      "long_term": "Implement ORM, add DAST to CI"
    },
    "cvss_v4": {
      "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N",
      "score": 8.7
    }
  }
}
```

## Instructions

- Be honest: if not exploitable, say so with evidence
- Provide SAFE proof of concepts (no destructive actions)
- Include tool commands that can be reproduced
- Assess real-world impact, not theoretical
- Note any mitigations that blocked or limited exploitation
- Provide CVSS 4.0 vector
```

---

## Prompt 3: Automated Test Script Generation

**ID:** `PROMPT-PENTEST-AUTO-SCRIPTS-v1`
**Use:** Generate automated testing scripts for common vulns

```markdown
You are a penetration tester writing automation scripts.

## Target
{{TARGET_DESCRIPTION}}

## Vulnerability Classes to Automate
{{VULN_CLASSES}} (e.g., ["SQLi", "XSS", "IDOR", "JWT", "Rate Limit Bypass"])

## Requirements
- **Language:** {{LANGUAGE}} (Python, Bash, Go, JavaScript)
- **Framework:** {{FRAMEWORK}} (pytest, custom, nuclei templates, etc.)
- **Output:** {{OUTPUT_FORMAT}} (JSON, SARIF, custom)
- **Integration:** {{CI_INTEGRATION}} (GitHub Actions, GitLab CI, Jenkins)

## Output Format

```python
# pentest/automated/sqli_scanner.py
"""
Automated SQL Injection Scanner
Tests all parameters for boolean/time-based SQLi
"""

import asyncio
import aiohttp
from dataclasses import dataclass
from typing import List, Optional
import json

@dataclass
class SqlInjectionFinding:
    url: str
    parameter: str
    method: str
    technique: str  # boolean, time, union, error
    payload: str
    evidence: str
    confidence: int  # 0-100
    cvss: float

class SqlInjectionScanner:
    def __init__(self, base_url: str, auth_headers: dict, rate_limit: float = 1.0):
        self.base_url = base_url
        self.auth_headers = auth_headers
        self.rate_limit = rate_limit
        self.session = None
        
        # Payloads by technique
        self.boolean_payloads = [
            "' AND 1=1 --",
            "' AND 1=2 --",
            "\" AND 1=1 --",
            "\" AND 1=2 --",
            "' OR '1'='1",
            "' OR '1'='2",
        ]
        
        self.time_payloads = [
            "'; SELECT pg_sleep(5) --",
            "'; WAITFOR DELAY '0:0:5' --",
            "'; SELECT SLEEP(5) --",
            "\"; SELECT pg_sleep(5) --",
        ]
    
    async def scan_endpoint(self, url: str, method: str, params: dict) -> List[SqlInjectionFinding]:
        findings = []
        
        for param_name, param_value in params.items():
            # Test each parameter
            for payload in self.boolean_payloads:
                finding = await self._test_boolean(payload, url, method, param_name, params)
                if finding:
                    findings.append(finding)
            
            for payload in self.time_payloads:
                finding = await self._test_time(payload, url, method, param_name, params)
                if finding:
                    findings.append(finding)
        
        return findings
    
    async def _test_boolean(self, payload: str, url: str, method: str, param: str, params: dict) -> Optional[SqlInjectionFinding]:
        # True condition
        test_params = params.copy()
        test_params[param] = param_value + payload.replace("1=2", "1=1")
        true_resp = await self._request(method, url, test_params)
        
        # False condition
        test_params[param] = param_value + payload.replace("1=1", "1=2")
        false_resp = await self._request(method, url, test_params)
        
        # Compare responses
        if true_resp and false_resp and true_resp != false_resp:
            return SqlInjectionFinding(
                url=url, parameter=param, method=method,
                technique="boolean", payload=payload,
                evidence=f"Response differs: true={len(true_resp)} false={len(false_resp)}",
                confidence=85, cvss=7.5
            )
        return None
    
    async def _test_time(self, payload: str, url: str, method: str, param: str, params: dict) -> Optional[SqlInjectionFinding]:
        import time
        test_params = params.copy()
        test_params[param] = param_value + payload
        
        start = time.time()
        await self._request(method, url, test_params)
        elapsed = time.time() - start
        
        if elapsed >= 4.5:  # 5 second sleep - 0.5 margin
            return SqlInjectionFinding(
                url=url, parameter=param, method=method,
                technique="time", payload=payload,
                evidence=f"Response delayed {elapsed:.2f}s",
                confidence=95, cvss=8.0
            )
        return None
    
    async def _request(self, method: str, url: str, params: dict) -> Optional[str]:
        # Rate limiting
        await asyncio.sleep(self.rate_limit)
        
        try:
            async with self.session.request(method, url, params=params if method == "GET" else None, json=params if method == "POST" else None, headers=self.auth_headers) as resp:
                return await resp.text()
        except Exception:
            return None

# Nuclei template example
nuclei_template = """
id: custom-sqli-boolean
info:
  name: SQL Injection - Boolean Based
  author: pentest-team
  severity: high
  tags: sqli, injection
http:
  - method: POST
    path: "{{BaseURL}}/api/v1/users/search"
    headers:
      Authorization: "Bearer {{token}}"
    body: '{"query": "{{payload}}"}'
    payloads:
      payload:
        - "' AND 1=1 --"
        - "' AND 1=2 --"
    matchers-condition: and
    matchers:
      - type: dsl
        dsl:
          - "len(body_1) != len(body_2)"
"""
```

## Instructions

- Generate production-ready automation code
- Include rate limiting to avoid DoS
- Handle authentication/session management
- Output structured results (JSON/SARIF)
- Include Nuclei templates for CI integration
- Add false positive reduction logic
- Handle WAF evasion techniques
```

---

## Prompt 4: Post-Exploitation & Impact Assessment

**ID:** `PROMPT-PENTEST-POST-EXPLOIT-v1`
**Use:** Assess impact after initial access

```markdown
You are a penetration tester performing post-exploitation assessment.

## Initial Access
{{INITIAL_ACCESS}} (e.g., "Valid user account", "SQLi with RCE", "SSRF to metadata", "Stolen JWT")

## Target Environment
{{ENVIRONMENT}} (cloud, on-prem, hybrid, kubernetes, serverless)

## Assessment Goals

1. **Privilege Escalation** - Can we get admin/root?
2. **Lateral Movement** - What other systems accessible?
3. **Data Access** - What sensitive data can we reach?
4. **Persistence** - Can we maintain access?
5. **Impact Demonstration** - Business impact proof

## Output Format

```json
{
  "post_exploitation": {
    "initial_access": "SQL Injection → RCE via xp_cmdshell",
    "privilege_escalation": [
      {
        "technique": "Token Impersonation",
        "description": "Impersonate SYSTEM token via hot potato",
        "tools": ["PrintSpoofer", "RogueWinRM"],
        "success": true,
        "evidence": "whoami → nt authority\\system"
      }
    ],
    "lateral_movement": [
      {
        "target": "Domain Controller",
        "technique": "Pass-the-Hash",
        "source": "Local admin hash from LSASS",
        "tools": ["mimikatz", "psexec"],
        "success": true,
        "evidence": "Access to SYSVOL, NTDS.dit dumped"
      }
    ],
    "data_access": [
      {
        "data_type": "Customer PII",
        "location": "SQL Server - Customers DB",
        "volume": "2.3M records",
        "exfiltration_method": "DNS tunneling (dnscat2)",
        "detection_evasion": "Chunked, encrypted, slow"
      }
    ],
    "persistence": [
      {
        "technique": "Golden Ticket",
        "description": "KRBTGT hash → forge TGT for any user",
        "duration": "Until KRBTGT rotated (typically never)",
        "detection": "PAC validation, anomalous TGT"
      }
    ],
    "business_impact": {
      "regulatory": "GDPR Article 33 notification required (72h)",
      "financial": "Estimated $4.2M (IBM Cost of Data Breach 2024)",
      "reputational": "High - customer data + source code",
      "operational": "Full domain compromise - complete rebuild needed"
    }
  }
}
```

## Instructions

- Simulate real attacker behavior
- Document each step with evidence
- Assess detection opportunities
- Quantify business impact
- Map to MITRE ATT&CK
- Include cleanup steps
```

---

## Prompt 5: Retest Verification

**ID:** `PROMPT-PENTEST-RETEST-v1`
**Use:** Verify fixes after remediation

```markdown
You are a penetration tester verifying remediation.

## Original Finding
{{ORIGINAL_FINDING_JSON}}

## Fix Description
{{FIX_DESCRIPTION}} (code changes, config changes, WAF rules, etc.)

## Retest Scope
{{RETEST_SCOPE}} (same endpoint, related endpoints, full regression)

## Verification Steps

1. **Reproduce original attack** - Should fail
2. **Test bypasses** - Encoding, alternative payloads, race conditions
3. **Test related functionality** - No regression
4. **Verify fix implementation** - Code review of fix
5. **Check for new issues** - Introduced by fix

## Output Format

```json
{
  "retest": {
    "finding_id": "PENTEST-001",
    "original_vulnerability": "SQL Injection in search",
    "fix_applied": "Parameterized query + input validation",
    "verification_date": "2024-02-15",
    "tests_performed": [
      {
        "test": "Original boolean payload",
        "payload": "' AND 1=1 --",
        "result": "Blocked - returns 400 validation error",
        "passed": true
      },
      {
        "test": "Original time-based payload",
        "payload": "'; SELECT pg_sleep(5) --",
        "result": "Blocked - returns 400 validation error",
        "passed": true
      },
      {
        "test": "Encoded bypass attempt",
        "payload": "%27%20AND%201%3D1%20--",
        "result": "Blocked - decoding happens before validation",
        "passed": true
      },
      {
        "test": "Second-order injection",
        "payload": "Store malicious payload in profile, trigger via search",
        "result": "Blocked - stored data also parameterized",
        "passed": true
      },
      {
        "test": "Legitimate search still works",
        "payload": "john",
        "result": "Returns expected results",
        "passed": true
      }
    ],
    "code_review": {
      "file": "src/repositories/user_repo.py",
      "verified": true,
      "notes": "Uses SQLAlchemy select() with where() - parameterized"
    },
    "new_findings": [],
    "status": "FULLY_REMEDIATED",
    "residual_risk": "Low",
    "recommendation": "Add DAST to CI to prevent regression"
  }
}
```

## Instructions

- Test original payload AND variations
- Check for fix bypasses (encoding, context switching)
- Verify legitimate functionality works
- Review actual code fix, not just behavior
- Report any new issues introduced
- Clear pass/fail status
```

---

## Prompt 6: Red Team Exercise Planning

**ID:** `PROMPT-PENTEST-RED-TEAM-v1`
**Use:** Plan red team exercise

```markdown
You are a red team operator planning an engagement.

## Target Organization
{{ORG_PROFILE}} (industry, size, security maturity, known defenses)

## Objectives
{{OBJECTIVES}} (e.g., "Access crown jewels database", "Domain admin", "Exfiltrate source code")

## Constraints
{{CONSTRAINTS}} (time, budget, rules, scope, detection avoidance requirements)

## Plan Structure

### Phase 1: Reconnaissance (External)
- OSINT, infrastructure mapping, employee enumeration
- Deliverable: Attack surface map

### Phase 2: Initial Access
- Phishing, watering hole, supply chain, public-facing vulns
- Deliverable: Foothold

### Phase 3: Persistence & Privilege Escalation
- Local privilege escalation, credential access
- Deliverable: Stable, elevated access

### Phase 4: Lateral Movement
- Network reconnaissance, trust relationships, pivoting
- Deliverable: Access to target systems

### Phase 5: Objective Completion
- Data exfiltration, objective achievement
- Deliverable: Objective proof

### Phase 6: Cleanup & Reporting
- Artifact removal, logging cleanup
- Deliverable: Executive + technical report

## Output Format

```json
{
  "red_team_plan": {
    "codename": "Operation {{CODENAME}}",
    "objectives": ["Access customer PII database", "Obtain domain admin"],
    "phases": [
      {
        "phase": 1,
        "name": "Reconnaissance",
        "duration_days": 5,
        "activities": [
          {"activity": "Subdomain enumeration", "tools": ["amass", "subfinder"], "opsec": "Rate limited, residential proxies"},
          {"activity": "Employee enumeration", "tools": ["LinkedIn", "Hunter.io"], "opsec": "Manual, no scraping"},
          {"activity": "Tech stack fingerprinting", "tools": ["Wappalyzer", "custom"], "opsec": "Passive only"}
        ],
        "deliverables": ["Attack surface document", "Target list prioritized"]
      }
    ],
    "opsec_guidelines": [
      "Use dedicated infrastructure per phase",
      "Rotate IPs every 2 hours",
      "Encrypt all C2 traffic",
      "No interactive shells on targets",
      "Timestamp all activities"
    ],
    "detection_avoidance": [
      "Living off the land binaries (LOLBAS)",
      "Memory-only execution where possible",
      "Match normal user behavior patterns",
      "Avoid known IOC signatures"
    ],
    "contingency": [
      "If phishing blocked → switch to watering hole",
      "If C2 detected → fallback to DNS tunnel",
      "If access lost → alternate persistence"
    ]
  }
}
```

## Instructions

- Realistic, phased approach
- OPSEC at every step
- Contingency planning
- Detection avoidance built-in
- Clear deliverables per phase
- Measurable objectives
```

---

## Prompt Library Index

| ID | Purpose | Best For |
|----|---------|----------|
| `PROMPT-PENTEST-PLAN-v1` | Full test plan | Engagement kickoff, compliance |
| `PROMPT-PENTEST-VALIDATE-v1` | Finding validation | Triage scanner results, manual testing |
| `PROMPT-PENTEST-AUTO-SCRIPTS-v1` | Automation | CI/CD integration, regression testing |
| `PROMPT-PENTEST-POST-EXPLOIT-v1` | Impact assessment | Post-exploitation, business impact |
| `PROMPT-PENTEST-RETEST-v1` | Fix verification | Remediation validation, regression |
| `PROMPT-PENTEST-RED-TEAM-v1` | Red team planning | Advanced simulations, purple team |

---

## Integration with Tools

### Nuclei Templates
```yaml
# Generate from prompts, store in nuclei-templates/
# Run: nuclei -t nuclei-templates/ -target https://target.com
```

### CI/CD Integration
```yaml
# .github/workflows/pentest-automation.yml
# Run automated checks on PR/deploy
```

### Reporting
```bash
# Convert JSON findings to:
# - SARIF for GitHub Security tab
# - HTML report for stakeholders
# - Jira tickets for tracking
```

---

*Penetration testing without a plan is just hacking. Plan thoroughly. Validate findings. Automate regression. Prove business impact. Retest fixes.*