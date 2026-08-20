# Threat Modeling in 30 Minutes

Not the academic version. The "I have a feature to ship" version.

---

## When to Threat Model

- **New feature** — before writing code
- **New service** — before deploying
- **Major refactor** — before merging
- **New integration** — before trusting it
- **Compliance asks** — you already have the artifact

**Not:** "Let's threat model the whole system next quarter." That never happens.

---

## The 4-Question Framework (Adam Shostack)

Answer these for the thing you're building. Write it down. Share with a peer.

### 1. What are we building?

Draw a diagram. Boxes = processes/services/data stores. Arrows = data flows. Label trust boundaries.

```
┌─────────────┐     HTTPS      ┌─────────────┐
│   Browser   │ ─────────────► │  API Gateway │
│  (Untrusted)│ ◄───────────── │  (Trusted)   │
└─────────────┘   JSON/WebSocket └──────┬──────┘
                                        │
                              ┌─────────┴─────────┐
                              ▼                   ▼
                       ┌─────────────┐      ┌─────────────┐
                       │  Auth Svc   │      │  Order Svc  │
                       │ (Trusted)   │      │ (Trusted)   │
                       └──────┬──────┘      └──────┬──────┘
                              │                    │
                       ┌──────┴──────┐      ┌──────┴──────┐
                       │  User DB    │      │  Order DB   │
                       │ (Encrypted) │      │ (Encrypted) │
                       └─────────────┘      └─────────────┘
```

**Trust boundaries** (dotted lines above) = where validation/authorization happens.

### 2. What can go wrong? (STRIDE per data flow)

| Threat | Question | Example |
|--------|----------|---------|
| **S**poofing | Can someone pretend to be someone else? | Steal JWT, forge API key, DNS hijack |
| **T**ampering | Can data be modified in transit/storage? | Modify order total, inject SQL, bit-flip |
| **R**epudiation | Can someone deny they did something? | No audit log, logs mutable, no signatures |
| **I**nformation Disclosure | Can data leak to unauthorized party? | PII in logs, error messages, cache headers |
| **D**enial of Service | Can service be made unavailable? | Resource exhaustion, lock contention, quota |
| **E**levation of Privilege | Can attacker gain more access? | IDOR, path traversal, container escape |

**Do this per arrow in your diagram.** Not per component. Per data flow.

### 3. What are we going to do about it?

For each threat: **Mitigate, Eliminate, Transfer, Accept.** Document the decision.

| Threat | Decision | Control | Owner | Verified By |
|--------|----------|---------|-------|-------------|
| Spoofing: JWT theft | Mitigate | Short expiry (15m), refresh rotation, secure/httponly cookies | Backend | Unit test + integration test |
| Tampering: Order total | Eliminate | Server calculates total from line items, ignores client value | Backend | Property-based test |
| Info Disclosure: PII in logs | Mitigate | Structured logging with PII scrubber, log level per env | Backend | Log assertion test |
| DoS: Order endpoint | Mitigate | Rate limit (10 req/s per user), idempotency keys | Platform | Load test + chaos experiment |
| EoP: IDOR on /orders/{id} | Mitigate | Authorization check: `order.user_id == current_user.id` | Backend | Authorization test matrix |

**No "we'll be careful."** That's not a control.

### 4. Did we do a good job?

- **Review with someone who didn't build it.** Fresh eyes find blind spots.
- **Check against past incidents.** "Would this have caught the 2023 breach?"
- **Update when the system changes.** Threat model is a living document, not a PDF.

---

## STRIDE Cheatsheet for Common Patterns

### Authentication Flows
| Flow | Top Threats | Key Mitigations |
|------|-------------|-----------------|
| Username/password | Spoofing (credential stuffing), Info Disclosure (timing) | Rate limit, constant-time compare, breached password check |
| OAuth/OIDC | Spoofing (token theft), EoP (scope escalation) | PKCE, short access tokens, validate audience/issuer |
| MFA | Spoofing (SIM swap, phishing) | WebAuthn/FIDO2 preferred, TOTP backup, recovery codes |
| Session mgmt | Spoofing (session fixation, hijacking) | Secure/httponly/sameSite cookies, rotate on auth, absolute timeout |

### API Endpoints
| Pattern | Top Threats | Key Mitigations |
|---------|-------------|-----------------|
| REST CRUD | EoP (IDOR, mass assignment), Tampering | AuthZ per resource, allowlist fields, optimistic locking |
| GraphQL | DoS (complexity), Info Disclosure (introspection) | Query depth/cost limits, disable introspection in prod |
| Webhooks | Spoofing (forged callbacks), Replay | HMAC signatures, timestamp validation, idempotency keys |
| File upload | Tampering (malicious content), DoS (zip bombs) | Type validation, size limits, virus scan, storage isolation |

### Data Flows
| Flow | Top Threats | Key Mitigations |
|------|-------------|-----------------|
| Service-to-service | Spoofing (stolen mTLS cert), EoP | mTLS + SPIFFE, short-lived certs, authZ per call |
| Async messaging | Tampering (queue injection), Replay | Message signing, deduplication, schema validation |
| External API | Spoofing (compromised vendor), Info Disclosure | Vendor risk assessment, minimal data sharing, contracts |

---

## Lightweight Threat Model Template

Copy this into your design doc or PR description:

```markdown
## Threat Model: [Feature/Service Name]

### System Context
- **What:** One paragraph. What does this do?
- **Actors:** Users, services, external systems
- **Trust Boundaries:** [Diagram or description]

### Data Flows & Threats
| Flow | STRIDE | Threat Scenario | Likelihood | Impact | Mitigation | Test |
|------|--------|-----------------|------------|--------|------------|------|
| User → API: Create Order | T | Client sends negative price | Medium | High | Server validates price > 0 | Unit test |
| API → Payment: Charge | S | Attacker replays charge request | Low | Critical | Idempotency key per order | Integration test |
| Order Svc → Email: Confirm | I | PII in email logs | Medium | Medium | Structured logging, PII scrubber | Log assertion |

### Decisions
- [ ] Accepted: [Threat] — Reason: [Why]
- [ ] Transferred: [Threat] — To: [WAF/Cloud provider/Insurance]

### Review
- **Reviewed by:** @teammate
- **Date:** YYYY-MM-DD
- **Next review:** On significant change or 6 months
```

---

## Tools That Don't Suck

| Tool | Good For | Skip If |
|------|----------|---------|
| **Draw.io / Excalidraw** | Quick diagrams, version controlled as SVG | You need collaboration |
| **OWASP Threat Dragon** | STRIDE automation, template library | You want something lighter |
| **Microsoft Threat Modeling Tool** | Enterprise, DFD-based, reporting | You're not on Windows/Enterprise |
| **pytm / Threagile** | Code-first, CI integration, version control | You prefer visual |

**My workflow:** Excalidraw for diagram → markdown table in design doc → done. No tool lock-in.

---

## Common Mistakes

| Mistake | Why It Fails | Fix |
|---------|--------------|-----|
| Modeling the whole system at once | Too big, never finishes | Model one feature/flow at a time |
| Only looking at external threats | Insider threats, compromised dependencies | Include service-to-service, supply chain |
| Listing threats without mitigations | False sense of security | Every threat = decision documented |
| Doing it once at design | System evolves, threats change | Update on every significant change |
| Security team does it alone | They don't know the code | Engineer owns it, security facilitates |

---

## Example: Threat Modeling a Password Reset Flow

### Diagram
```
User → [Forgot Password] → API → [Generate Token] → Email → User
                    │                              │
                    ▼                              ▼
              Rate Limited                    Token Store
              (5/hr per IP)                   (Hashed, 1hr TTL)
```

### Threats

| Flow | Threat | Mitigation |
|------|--------|------------|
| User → Forgot Password | DoS: Enumerate valid emails | Always return "email sent" regardless of existence |
| API → Generate Token | Spoofing: Predictable token | Crypto-random 256-bit, hashed in DB |
| Email → User | Info Disclosure: Token in Referer | Token via POST form, not URL param |
| User → Reset (token) | EoP: Token reuse | Single-use, delete on use or expiry |
| Reset → DB Update | Tampering: SQLi in new password | Parameterized query, password policy |

### Tests to Write
```python
def test_password_reset_token_single_use():
    token = generate_reset_token(user)
    reset_password(token, "newpass1")
    assert reset_password(token, "newpass2") == ERROR_TOKEN_USED

def test_password_reset_no_user_enumeration():
    # Both return identical response
    assert forgot_password("exists@example.com") == "Email sent"
    assert forgot_password("notfound@example.com") == "Email sent"
```

---

## Integrating Into Your Workflow

### In PR Template
```markdown
## Threat Model Changes
- [ ] No threat model changes needed
- [ ] Updated threat model: [link to design doc]
- [ ] New threats identified: [list]
- [ ] New mitigations added: [list]
- [ ] Tests added for new mitigations: [test names]
```

### In CI (Optional)
```yaml
# .github/workflows/threat-model.yml
- name: Check threat model updated
  run: |
    if git diff --name-only HEAD~1 | grep -q "design/.*threat-model"; then
      echo "Threat model updated ✓"
    else
      echo "⚠️  Consider updating threat model for this change"
    fi
```

---

## Further Reading

- [Mental Models](01-mental-models.md) — The thinking behind this
- [Secure Defaults](03-secure-defaults.md) — Controls that mitigate common threats
- [Vulnerability Classes](../02-vulnerability-classes/) — Deep dive on each STRIDE category
- [AI Threat Modeling Prompts](../04-ai-security-workflows/prompt-library/threat-modeling/) — Let AI do the first pass

---

*Threat modeling isn't a ceremony. It's "think before you code" written down. Takes 15-30 minutes for a feature. Saves days of cleaning up breaches.*