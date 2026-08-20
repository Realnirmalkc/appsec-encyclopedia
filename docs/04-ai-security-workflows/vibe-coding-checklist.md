# Vibe Coding Security Checklist

50 prompts across the SDLC. Paste into your AI tool. Ship secure code.

---

## How to Use

1. **Pick your phase** — Planning? Coding? Review? Testing?
2. **Copy the prompt** — Fill in `[brackets]` with your context
3. **Run it** — Paste into Cursor, Copilot, Claude, whatever
4. **Verify** — AI output isn't gospel. Run the tests it generates.

---

## Phase 1: Planning & Design (Prompts 1-8)

### 1. Threat Model a Feature
```
Apply STRIDE to this feature: [paste feature spec/API contract].
For each threat: category (S/T/R/I/D/E), likelihood (1-5), impact (1-5), mitigations, test case.
Output as markdown table.
```

### 2. Identify Trust Boundaries
```
Analyze this architecture for trust boundaries: [paste diagram/description].
List each boundary, data crossing it, and required validation/authorization.
```

### 3. Data Classification
```
Classify data sensitivity for this feature: [describe data flows].
For each data element: classification (public/internal/confidential/restricted), regulations (GDPR/PCI/HIPAA), encryption requirements.
```

### 4. Abuse Case Generation
```
Generate 10 abuse cases for this user story: [paste story].
Format: "As a [attacker type], I want to [malicious action], so that [impact]."
Include: prerequisite, steps, expected system behavior.
```

### 5. Security Requirements
```
Generate security requirements (non-functional) for: [feature description].
Categories: authentication, authorization, encryption, logging, monitoring, resilience.
Format: REQ-SEC-XXX: [requirement] - Priority: [Critical/High/Medium] - Test: [how to verify]
```

### 6. Compliance Mapping
```
Map compliance requirements for this feature: [description + data types].
Regulations: [GDPR, CCPA, PCI, HIPAA, SOX, SOC2].
Output: requirement → regulation → implementation → evidence.
```

### 7. Threat Model Review (AI reviews your model)
```
Review this threat model for completeness: [paste your STRIDE table].
Check: missing STRIDE categories, weak mitigations, untestable controls, trust boundary gaps.
```

### 8. Architecture Decision Record (Security)
```
Create an ADR for this security decision: [context + options considered].
Format: Title, Status, Context, Decision, Consequences, Security Implications, Alternatives Rejected.
```

---

## Phase 2: Implementation (Prompts 9-20)

### 9. Secure Function Generation
```
Write a secure [language] function for: [description].
Requirements:
- Input validation: [schema or description]
- Authorization: [who can call, what they can access]
- Error handling: no stack traces, structured logging, no secret leakage
- Tests: happy path + 3 attack cases (injection, authz bypass, DoS)
```

### 10. API Endpoint with Full Security
```
Create a [FastAPI/Express/Spring] endpoint for: [operation].
Include: validation (Zod/Pydantic), authZ check, parameterized queries, rate limiting, structured logging, OpenAPI docs.
Generate unit + integration tests.
```

### 11. Input Validation Schema
```
Generate [Zod/Pydantic/Joi] validation schema for: [data description].
Rules: [business rules, format, length, allowed values].
Include: sanitization transforms, custom refinements, error messages.
```

### 12. Authorization Check
```
Write an authorization dependency/middleware for: [resource + actions].
Policy: [e.g., owner or admin, org member with role, ABAC rules].
Include: unit tests for allow/deny cases.
```

### 13. Secure Database Query
```
Convert this vulnerable query to parameterized/ORM: [paste raw SQL].
Language: [Python/SQLAlchemy, Node/Prisma, Go/sqlc, Java/JPA].
Show: before/after + explanation of injection prevention.
```

### 14. Secrets Management
```
Generate code to securely load secrets for: [environment + secret types].
Pattern: [Vault, AWS Secrets Manager, GCP Secret Manager, env files].
Include: rotation handling, caching, fallback, audit logging.
```

### 15. Secure File Upload
```
Write a file upload handler in [language/framework].
Requirements: type validation (magic bytes), size limits, malware scan, secure storage (no execution), CDN integration.
```

### 16. Secure Deserialization
```
Write safe deserialization for: [format - JSON, YAML, pickle, protobuf].
Language: [language].
Prevent: prototype pollution, arbitrary code execution, DoS via deep nesting.
```

### 17. Crypto Implementation
```
Implement [encryption/signing/key derivation] in [language].
Algorithm: [AES-GCM, ChaCha20-Poly1305, Ed25519, Argon2, HKDF].
Include: key management, nonce/IV handling, constant-time comparison, tests.
```

### 18. Error Handling (No Info Leakage)
```
Create error handling middleware for [framework].
Rules: no stack traces in prod, structured JSON logs, correlation IDs, sanitized user messages, alert on 5xx.
```

### 19. Rate Limiting Implementation
```
Implement rate limiting for [endpoint type] in [framework].
Strategy: [fixed window, sliding window, token bucket, leaky bucket].
Storage: [Redis, in-memory, database].
Include: key extraction, bypass for allowlist, headers, tests.
```

### 20. Secure Configuration
```
Generate secure config for [framework] in [environment].
Include: TLS, CSP, HSTS, secure cookies, CORS allowlist, header hardening, debug disabled.
```

---

## Phase 3: Code Review (Prompts 21-30)

### 21. Security Code Review (General)
```
Review this diff for security vulnerabilities: [paste diff].
Context: [framework, auth model, data sensitivity].
Focus: injection, authz bypass, crypto failures, secrets, deserialization, path traversal, SSRF, race conditions, DoS.
Output: JSON array with severity, file, line, issue, exploit, fix, test.
```

### 22. Injection-Focused Review
```
Review for injection vulnerabilities only: [paste code].
Check: SQL, command, LDAP, XSS, XPath, template, prompt injection.
For each: sink, user input path, exploit payload, fix.
```

### 23. Authorization Review
```
Review for authorization bypasses: [paste code + auth model].
Check: IDOR, missing checks, privilege escalation, horizontal/vertical access, parameter pollution, mass assignment.
```

### 24. Cryptography Review
```
Review cryptographic implementations: [paste code].
Check: algorithm choice, key management, IV/nonce reuse, constant-time ops, side channels, deprecated algos.
```

### 25. Secrets Exposure Review
```
Scan for secrets in code/logs/errors: [paste code].
Check: API keys, passwords, tokens, PII, credit cards, crypto keys, connection strings.
```

### 26. Dependency Review
```
Analyze this dependency for security risk: [package@version].
Usage: [paste import/usage code].
Check: CVEs, maintenance, license, transitive risk, alternatives.
Output: risk score (1-10), recommendation (keep/upgrade/replace), migration effort.
```

### 27. Secure Refactoring
```
Refactor this code for security. Preserve behavior: [paste code].
Fix: [ ] SQL concatenation [ ] Missing validation [ ] Missing authZ [ ] Secret logging [ ] Error leakage [ ] Rate limiting [ ] Tests for attacks.
Output: refactored code + diff summary + new tests.
```

### 28. Logic Flaw Review
```
Review for business logic vulnerabilities: [paste code + business rules].
Check: race conditions, state manipulation, workflow bypass, price manipulation, coupon abuse, inventory race, authZ timing.
```

### 29. API Contract Security Review
```
Review this API spec for security issues: [OpenAPI/GraphQL schema].
Check: excessive data exposure, missing authZ, mass assignment, broken pagination, rate limiting, versioning.
```

### 30. Configuration Review
```
Review this config for security misconfigurations: [paste config].
Framework: [framework]. Environment: [prod/staging].
Check: debug flags, default credentials, open ports, permissive CORS, weak TLS, missing headers, logging.
```

---

## Phase 4: Testing (Prompts 31-40)

### 31. Security Test Generation
```
Generate security tests for this endpoint: [method] [path].
Handler: [paste code].
Auth: [requirements].
Input schema: [validation rules].
Business rules: [what should/shouldn't happen].
Tests for: happy path, auth missing/invalid/expired, authz bypass, injection, business logic violations, rate limiting, error handling.
Framework: [pytest/Jest/JUnit/Go test].
```

### 32. Property-Based Tests
```
Generate property-based tests for this validation function: [paste function].
Properties: [invariants that must always hold].
Framework: [Hypothesis, fast-check, jqwik, rapid].
```

### 33. Fuzzing Inputs
```
Generate fuzzing inputs for this parser/handler: [paste code].
Categories: valid, invalid syntax, boundary, injection, encoding, Unicode, large, nested.
Output: test data generators.
```

### 34. Contract Tests
```
Generate contract tests for this API: [OpenAPI spec].
Provider tests: [Pact/Spring Cloud Contract].
Consumer tests: [Pact].
Include: security headers, auth, error formats.
```

### 35. Chaos Engineering Experiments
```
Design chaos experiments for this service: [architecture description].
Experiments: [latency, errors, partition, resource exhaustion, dependency failure].
Steady state hypothesis: [metrics].
Rollback criteria.
```

### 36. Penetration Test Plan
```
Create a pen test plan for: [application description].
Scope: [in-scope, out-of-scope].
Methodology: [OWASP WSTG, PTES, custom].
Phases: recon, threat modeling, vuln analysis, exploitation, post-exploitation, reporting.
```

### 37. Prompt Injection Tests (LLM Apps)
```
Generate 20 prompt injection test cases for this LLM app:
System prompt: [paste].
Tools: [list].
Data access: [description].
Categories: direct, indirect, tool misuse, data exfil, control bypass, multi-turn, encoding.
```

### 38. RAG Poisoning Tests
```
Generate indirect injection test cases for this RAG system:
Data sources: [description].
Retrieval: [method].
LLM: [model + prompt template].
Test cases: poisoned documents, conversation history, tool outputs.
```

### 39. Security Regression Suite
```
Create a security regression test suite for: [feature area].
Tests: one per historical vulnerability + common patterns.
Format: [framework].
CI integration: [GitHub Actions/GitLab CI].
```

### 40. Red Team Exercise Design
```
Design a red team exercise for: [organization/app].
Objectives: [crown jewels, detection testing, response testing].
Constraints: [scope, rules of engagement, notification].
TTPs: [MITRE ATT&CK techniques].
Reporting: [format, timeline, stakeholders].
```

---

## Phase 5: Deployment & Operations (Prompts 41-50)

### 41. Secure Dockerfile
```
Generate a secure Dockerfile for: [language/framework].
Requirements: non-root user, minimal base (distroless/alpine), read-only FS, dropped capabilities, no secrets, multi-stage, SBOM.
```

### 42. Kubernetes Security Policies
```
Generate K8s security manifests for: [service description].
Resources: NetworkPolicy, PodSecurityStandard, RBAC, ResourceQuota, LimitRange, PodDisruptionBudget.
```

### 43. CI/CD Security Pipeline
```
Generate GitHub Actions workflow with: CodeQL, dependency audit, secret scan, container scan, license check, SBOM generation, policy gate.
Triggers: push, PR, schedule, release.
```

### 43. Infrastructure as Code Security
```
Review this Terraform/CloudFormation for security: [paste IaC].
Check: public resources, encryption, logging, least privilege, secrets, drift detection, policy as code.
```

### 45. Monitoring & Alerting Rules
```
Generate Prometheus/Grafana alerts for security events:
- Failed auth spikes
- Authorization denials
- Injection attempts (WAF logs)
- Privilege escalation
- Data exfiltration patterns
- Crypto failures
- Config changes
```

### 46. Incident Response Runbook
```
Create runbook for: [incident type - credential theft, data breach, ransomware, supply chain].
Phases: detect, triage, contain, eradicate, recover, postmortem.
Commands: [CLI/API calls for each step].
Contacts: [internal, external, legal, PR].
```

### 47. Credential Rotation Playbook
```
Generate credential rotation procedure for: [secret types].
Steps: generate new, update consumers, verify, revoke old, audit.
Automation: [scripts, CI/CD, tools].
Rollback plan.
```

### 48. Security Posture Dashboard
```
Design security dashboard with: [metrics list].
Panels: vuln trends, MTTD/MTTR, deployment risk, dependency health, auth anomalies, compliance status.
Tools: [Grafana, Datadog, Splunk, custom].
```

### 49. Compliance Evidence Collection
```
Generate evidence collection checklist for: [SOC2/PCI/HIPAA/GDPR].
Controls: [list].
Evidence types: [configs, logs, screenshots, reports, attestations].
Automation: [scripts, APIs, tools].
```

### 50. Threat Intelligence Integration
```
Design threat intel integration for: [organization].
Sources: [CVE, CISA KEV, vendor advisories, ISAC, commercial feeds].
Processing: enrichment, scoring, deduplication, alerting.
Integration: [SIEM, SOAR, ticketing, vulnerability management].
```

---

## Quick Reference Card

| Phase | Prompts | When to Use |
|-------|---------|-------------|
| Planning | 1-8 | Before writing code |
| Implementation | 9-20 | While coding |
| Review | 21-30 | PR review (self or AI) |
| Testing | 31-40 | Writing tests |
| Operations | 41-50 | Deploy/operate |

---

## Pro Tips

1. **Always provide context** — Framework, auth model, data sensitivity, threat model
2. **Run the tests** — AI generates tests; you run them
3. **Chain prompts** — Output of one becomes input to next
4. **Save what works** — Add to your team's prompt library
5. **Version prompts** — Track what works, retire what doesn't

---

*50 prompts. Not a checklist to complete — a toolkit to draw from. Use what fits. Ignore what doesn't. The best security tool is the one you actually use.*