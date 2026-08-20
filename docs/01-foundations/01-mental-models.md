# Mental Models for Application Security

How to think about security without becoming a paranoid mess.

---

## Model 1: Trust Boundaries, Not Perimeters

The castle model is dead. There's no "inside" anymore.

```
┌─────────────────────────────────────────────────────────────┐
│                        INTERNET                              │
│  (Attackers, bots, curious teens, nation states, your mom)  │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                      EDGE / WAF                              │
│         (Rate limiting, geo-blocking, known bad sigs)       │
└─────────────────────────────────────────────────────────────┘
                              │
        ┌─────────────────────┼─────────────────────┐
        ▼                     ▼                     ▼
┌───────────────┐    ┌───────────────┐    ┌───────────────┐
│   API GW      │    │   AUTH SVC    │    │  STATIC CDN   │
│  (AuthZ,      │    │  (Tokens,     │    │  (No auth,    │
│   routing)    │    │   sessions)   │    │   public)     │
└───────┬───────┘    └───────┬───────┘    └───────┬───────┘
        │                    │                    │
        └────────────────────┼────────────────────┘
                             ▼
              ┌───────────────────────────────┐
              │       APPLICATION LAYER        │
              │  (Your code. Many services.    │
              │   Each with its own trust      │
              │   boundary. Zero trust between │
              │   services.)                   │
              └───────────────┬───────────────┘
                              │
              ┌───────────────┼───────────────┐
              ▼               ▼               ▼
       ┌──────────┐    ┌──────────┐    ┌──────────┐
       │  DATABASE │    │  CACHE   │    │  QUEUE   │
       │ (Encrypt, │    │ (No PII, │    │ (Validate│
       │  least    │    │  TTL,    │    │  payloads│
       │  priv)    │    │  auth)   │    │          │
       └──────────┘    └──────────┘    └──────────┘
```

**Rule:** Every arrow crossing a box boundary = validation, authorization, encryption decision.

**Corollary:** "Internal service" is a meaningless term. Treat every service call as untrusted input.

---

## Model 2: Data Flow > Code Flow

Attackers don't read your code. They trace data.

```
USER INPUT → [VALIDATION] → [BUSINESS LOGIC] → [STORAGE] → [OUTPUT]
                │               │                │           │
                ▼               ▼                ▼           ▼
           "Is this      "Does this      "Is this     "Is this
           expected?"    make sense?"    safe to      safe to
           (syntax)      (semantics)     store?"      render?"
```

**Three validation layers, different purposes:**

| Layer | Question | Example |
|-------|----------|---------|
| **Syntax** | Is it the right shape? | Email format, UUID, max 200 chars |
| **Semantics** | Does it make sense in context? | User can't transfer > balance, date not in future |
| **Storage/Output** | Is it safe for this sink? | Parameterized query, HTML escape, CSP nonce |

**Most bugs happen at layer boundaries.** SQL injection = syntax validation passed, storage validation failed. XSS = syntax passed, output validation failed.

---

## Model 3: Attacker Economics

Attackers optimize for **ROI**. You optimize for **raising their cost**.

```
Attacker Cost ←─────────────────────────────────────────────────→ Defender Cost
     $0                                                        $∞
  (spray & pray)                                        (formal verification)

                    ▲
                    │
           SWEET SPOT
           (~$10k-100k
            to exploit)
```

**Raise their cost without raising yours proportionally:**

| Cheap for you | Expensive for them |
|---------------|-------------------|
| Parameterized queries | SQLi exploitation |
| CSP + nonce | XSS exploitation |
| Rate limiting | Credential stuffing |
| Short JWTs + refresh rotation | Token theft impact |
| Dependency pinning + automated updates | Supply chain attack |
| Structured logging + alerts | Silent persistence |
| Feature flags | Blast radius |

**Don't aim for unhackable.** Aim for "not worth the effort for 99% of attackers."

---

## Model 4: The Three Questions

Before every security decision, ask:

1. **What breaks if this fails?** (Impact)
2. **Who can trigger the failure?** (Exposure)
3. **How fast do we know?** (Detectability)

If you can't answer all three, you don't understand the risk.

---

## Model 5: Secure by Default, Explicit to Opt Out

```python
# BAD: Secure requires effort
def query(sql: str, params: list = []):  # Easy to misuse
    return db.execute(sql, params)

# GOOD: Insecure requires effort
def query(sql: str, params: list):  # params REQUIRED
    assert params, "Use parameterized queries"
    return db.execute(sql, params)

# BETTER: Make the safe thing the only thing
class UserRepository:
    def find_by_email(self, email: str) -> User:
        # No raw SQL exposed. ORM handles parameterization.
        return self.session.query(User).filter(User.email == email).first()
```

**Pattern:** Hide dangerous APIs. Expose only safe abstractions. If someone needs the dangerous thing, make them write `UNSAFE_` prefix and justify it in a comment.

---

## Model 6: Defense in Depth ≠ Redundancy

Redundancy = same control twice. Defense in depth = different controls at different layers.

```
┌─────────────────────────────────────────────────────────────┐
│  LAYER 1: PREVENT (stop the exploit)                        │
│  Parameterized queries, CSP, input validation, authZ        │
├─────────────────────────────────────────────────────────────┤
│  LAYER 2: DETECT (know when prevention fails)               │
│  WAF alerts, anomalous query patterns, failed auth spikes   │
├─────────────────────────────────────────────────────────────┤
│  LAYER 3: CONTAIN (limit blast radius)                      │
│  Least privilege DB users, network segmentation, secrets    │
│   rotation, feature flags                                   │
├─────────────────────────────────────────────────────────────┤
│  LAYER 4: RECOVER (restore with confidence)                 │
│   Immutable logs, backup verification, reproducible builds  │
└─────────────────────────────────────────────────────────────┘
```

**Each layer assumes the previous one failed.** That's the mindset.

---

## Model 7: Security as Product Quality

Security bugs are just bugs with higher severity. Treat them that way.

| Normal Bug | Security Bug |
|------------|--------------|
| "Feature doesn't work" | "Attacker can do X" |
| Fix in next sprint | Fix now |
| Unit test added | Regression test + exploit test added |
| Deploy via CI | Deploy via CI (same pipeline) |

**Don't create a separate "security process."** Integrate into existing workflow:
- Threat model → Design doc (same doc)
- Security review → Code review (same PR)
- Security tests → Test suite (same CI)
- Incident → Postmortem (same process)

---

## Model 8: The "So What?" Test

Every security control must answer: **So what if this fails?**

| Control | So what if it fails? | Still worth it? |
|---------|---------------------|-----------------|
| WAF | Legit traffic blocked, attackers bypass | Yes — catches script kiddies, buys time |
| CSP | XSS still possible via policy gaps | Yes — raises exploit difficulty significantly |
| Rate limiting | Legit users locked out, distributed attacks bypass | Yes — forces attacker to invest infrastructure |
| Encryption at rest | Disk theft = data theft | Yes — required for compliance, cheap |
| Input validation | Business logic bugs still exist | Yes — catches 80% of injection attempts |

**If the answer is "nothing much," drop the control.** Complexity is the enemy.

---

## Model 9: Assume Breach, Design for Containment

```
┌─────────────────────────────────────────────────────────────┐
│  "We got breached" is a WHEN, not IF                        │
├─────────────────────────────────────────────────────────────┤
│  What limits the damage?                                    │
│  • Service A compromised → Service B still safe?            │
│  • DB user for Service A → Can't read Service B tables?     │
│  • Stolen JWT → Valid for 15 min, not 30 days?              │
│  • Admin key leaked → Rotated in 5 min via automation?      │
│  • Logs show exactly what attacker accessed?                │
└─────────────────────────────────────────────────────────────┘
```

**Design question for every component:** "If this gets owned, what else falls?"

---

## Model 10: Security is a Team Sport (But You Own Your Code)

```
Security Team:  Threat modeling, tooling, training, incident response, policy
                ↑
                │ Enables, doesn't gatekeep
                ↓
Engineering:    Secure coding, threat modeling their features, reviewing peers,
                running tools, fixing findings, on-call for their services
```

**You are the first line of defense for your code.** Security team scales you. They don't replace you.

---

## Quick Reference Card

| Situation | Mental Model to Apply |
|-----------|----------------------|
| New feature design | Trust Boundaries + Three Questions |
| Code review | Data Flow + Secure by Default |
| Choosing controls | Attacker Economics + So What? |
| Architecture review | Defense in Depth + Assume Breach |
| Prioritizing fixes | Attacker Economics + Impact |
| Writing tests | Data Flow (test each layer) |
| Incident response | Assume Breach + Containment |

---

## Further Reading

- [Threat Modeling](02-threat-modeling.md) — Apply these models to your actual system
- [Secure Defaults](03-secure-defaults.md) — Concrete configs for your stack
- [AI-Assisted Security](04-ai-assisted-sec.md) — Prompts that encode these models

---

*These models aren't academic. They're the filters I run every decision through. If one feels wrong for your context, discard it. But have a reason.*