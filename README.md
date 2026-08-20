# appsec-encyclopedia

The application security reference I wished existed when I started. Still wish existed most days.

## What this is

A curated, opinionated collection of:
- **Real vulnerability breakdowns** — not CVE summaries. Actual exploit code, the flawed pattern, the fix, and the test that catches the regression.
- **AI security workflows** — prompts, patterns, and agent setups that actually work for threat modeling, code review, and secure coding. Not theory. Stuff I use.
- **Language-specific guidance** — because "sanitize input" means different things in Go vs Python vs JavaScript.
- **Tiered learning paths** — start at foundations, work up. Or jump to what you need. Both work.

## What this isn't

- A compliance checklist generator
- Academic theory without code
- A replacement for professional penetration testing
- Complete. Security moves fast. This moves with it.

## Quick start

```bash
# Browse locally
open docs/START-HERE.md

# Or read on the web
# https://learn.appsec-encyclopedia.nirmal-kc.com.np
```

**New here?** → [Start Here](docs/START-HERE.md) — 5 minutes, tells you how to use this thing.

**Know what you're looking for?** → [Quick Reference](docs/QUICK-REFERENCE.md) — one page, top vulns, top prompts, key commands.

**Want to contribute?** → [Contributing](CONTRIBUTING.md) — we take PRs, not ego.

## Structure at a glance

```
docs/
├── 01-foundations/           # Read these first. Mental models, threat modeling, secure defaults.
├── 02-vulnerability-classes/ # Organized by OWASP Top 10 + modern additions (prompt injection, SSRF).
├── 03-language-frameworks/   # What "secure" looks like in your stack.
├── 04-ai-security-workflows/ # The differentiator. Prompts, agents, evals for AI-assisted security.
├── 05-advanced-topics/       # Supply chain, zero trust, cloud native, compliance.
└── 06-tools-automation/      # Scanners, CI/CD, pre-commit hooks, custom rules.

data/
├── vulnerabilities/          # Machine-readable vuln records (JSON). Feed your tools.
├── prompts/                  # Prompt library with metadata. Versioned, tested.
└── snippets/                 # Minimal vuln/fix pairs. Copy-paste into tests.

scripts/
├── sync-cves.ts              # Pulls latest CVEs, enriches, writes to data/vulnerabilities/
├── validate-prompts.ts       # Runs prompts against test cases, catches regressions
├── build-site.ts             # Generates mkdocs site, validates links
└── generate-index.ts         # Builds search index for the docs site
```

## The philosophy

**Code over prose.** Every vulnerability entry has a minimal reproduction. Every prompt has a test case. Every recommendation has a "why" you can verify.

**Tiered, not gated.** Beginner content doesn't hide advanced content. Advanced content doesn't assume you read beginner content. Cross-references let you go deep when you want.

**AI-native.** This isn't "AI-assisted." The prompt library is a first-class citizen. The vuln database is structured for RAG. The evals tell you if your AI security tooling actually works.

**Opinionated.** I don't present "both sides" on parameterized queries vs ORM. Use the ORM. Here's why. Here's the exception. Here's the test.

## Keeping it current

- **CVE sync** runs weekly via GitHub Actions. New entries get `needs-review` label.
- **Prompt evals** run on every PR. Broken prompts fail CI.
- **Link check** runs daily. Dead links block merges.
- **Version tags** on major structural changes. `v1.0.0` = foundations + vuln classes complete.

## License

MIT — use it, fork it, sell it, whatever. Attribution appreciated, not required.

## Contact

Issues → GitHub Issues (preferred, public, searchable)
Security issues → [security@nirmal-kc.com.np] (PGP key in repo root)
Everything else → [@realnirmalkc on Twitter/X]

---

*Built by [NIRMAL K.C.](https://github.com/Realnirmalkc). If this saved you time, star the repo. If it didn't, file an issue.*
