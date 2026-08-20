# Start Here

Five minutes. You'll know how to use this reference, where to go next, and what to ignore.

---

## Who this is for

**You write code that runs in production.** Maybe you're a backend dev, full-stack, mobile, DevOps, whatever. You don't need a CISSP. You need to know where the bodies are buried.

**You use AI to write code.** Copilot, Cursor, Claude, whatever. You want prompts that catch security issues before they ship, not generic "review this code" fluff.

**You want a reference, not a course.** You dip in, get what you need, get back to work.

---

## How to read this

### If you have 10 minutes right now

Read **Foundations** in order:
1. [Mental Models](01-foundations/01-mental-models.md) — How to think about security without paranoia
2. [Threat Modeling](01-foundations/02-threat-modeling.md) — STRIDE in 15 minutes, applied to your actual app
3. [Secure Defaults](01-foundations/03-secure-defaults.md) — Framework configs, headers, dependency hygiene. Do these first.
4. [AI-Assisted Security](01-foundations/04-ai-assisted-sec.md) — Prompts you can paste into your editor today

That's your baseline. Everything else references these.

### If you're debugging a specific issue

Jump to **Vulnerability Classes**. Each entry follows the same pattern:

```
Theory (2 min) → Real Exploit (5 min) → Vulnerable Code (copy-paste) → Fix (copy-paste) → Test (copy-paste) → AI Prompts (paste into your editor)
```

Don't read top to bottom. Scan the exploit. If it looks familiar, read the fix. Copy the test. Move on.

### If you're starting a new project

1. Check [Language Frameworks](03-language-frameworks/) for your stack — secure defaults, recommended libraries, common footguns
2. Run the [Vibe Coding Checklist](04-ai-security-workflows/vibe-coding-checklist.md) — 50 prompts across the SDLC
3. Set up [CI/CD Integration](06-tools-automation/ci-cd/) — SAST, dependency scanning, secret detection before first commit

### If you're doing a security review

Use the [Code Review Prompts](04-ai-security-workflows/prompt-library/code-review/) — structured, category-specific, tested against real vulnerabilities. Paste the diff. Get findings ranked by exploitability.

---

## Navigation cheatsheet

| You want... | Go here |
|-------------|---------|
| "What is SQL injection really?" | [Injection → SQL Injection](02-vulnerability-classes/injection/sql-injection.md) |
| "How do I threat model my API?" | [Foundations → Threat Modeling](01-foundations/02-threat-modeling.md) |
| "Secure config for Express/Next.js/Django/FastAPI/Go/Rails" | [Language Frameworks → your stack](03-language-frameworks/) |
| "Prompts for AI code review" | [AI Workflows → Code Review](04-ai-security-workflows/prompt-library/code-review/) |
| "Supply chain security for npm/cargo/pip/maven" | [Advanced → Supply Chain](05-advanced-topics/supply-chain/) |
| "Set up SAST in GitHub Actions/GitLab CI" | [Tools → CI/CD](06-tools-automation/ci-cd/) |
| "One-page cheat sheet" | [Quick Reference](QUICK-REFERENCE.md) |

---

## Conventions used throughout

**Code blocks** are copy-paste ready. They run. If they don't, it's a bug — file an issue.

**⚠️ Warning** = "This will get you pwned if you ignore it"
**💡 Tip** = "Saved me hours, might save you hours"
**🔗 See also** = "Related reading, not required"
**🤖 AI Prompt** = "Paste this into your AI tool. Tested. Works."

**Difficulty tags** on each page:
- 🟢 Beginner — no security background needed
- 🟡 Intermediate — know the basics, want depth
- 🔴 Advanced — deep internals, exploit dev, architecture

---

## What to ignore (for now)

- **Advanced Topics** (05-) — come back when you hit those problems
- **Custom Rules** (06-tools-automation/custom-rules/) — write these after you know the built-in rules
- **Agent Patterns** (04-ai-security-workflows/agent-patterns/) — overkill for solo devs, great for teams
- **Eval Benchmarks** (04-ai-security-workflows/eval-benchmarks/) — only if you're building AI security tooling

---

## A personal note

I started this because every "security guide" I found was either:
- Compliance theater (checklists nobody reads)
- Academic (theory without code)
- Vendor-flavored (buy our scanner)
- Outdated (last updated 2019)

This is none of those. It's the reference I keep open in a browser tab. It gets updated when I learn something new, when a CVE teaches me a new variant, when a prompt fails and I fix it.

It's not complete. It'll never be complete. Security doesn't work that way.

But it's honest. Every exploit works. Every fix compiles. Every prompt has been tested against real code.

---

**Next:** Pick your path above. Or just start with [Mental Models](01-foundations/01-mental-models.md) — it's the shortest high-leverage read in here.

---

*Questions? Confused? [Open an issue](https://github.com/Realnirmalkc/appsec-encyclopedia/issues/new) — I read all of them.*