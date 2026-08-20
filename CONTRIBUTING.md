# Contributing

Thanks for contributing. This project succeeds because people like you make it better.

---

## Ways to Contribute

| Type | Description | Effort |
|------|-------------|--------|
| **Fix a vulnerability entry** | Found an error in a vuln record? Wrong fix pattern? Missing test? | Low |
| **Add a new vulnerability** | Recent CVE not covered? New variant discovered? | Medium |
| **Add a prompt** | Found a prompt that catches real bugs? Share it. | Medium |
| **Add a code snippet** | Vulnerable → secure pair for your language/framework | Medium |
| **Improve a guide** | Unclear explanation? Missing example? Better mental model? | Low-Medium |
| **Translate** | Non-English speakers need this too | High |
| **Build tooling** | Better validation, search, automation | High |

---

## Quick Start

```bash
# 1. Fork and clone
git clone https://github.com/your-username/appsec-encyclopedia
cd appsec-encyclopedia

# 2. Install deps
npm ci

# 3. Make changes
# Edit files in docs/, data/, scripts/

# 4. Validate locally
npm run validate:all

# 5. Push and PR
git push origin your-branch
# Open PR on GitHub
```

---

## Content Standards

### Vulnerability Records (`data/vulnerabilities/`)

Every entry must have:
- ✅ Unique ID: `VULN-CATEGORY-YEAR-SEQ`
- ✅ Real exploit scenario (not theoretical)
- ✅ Minimal vulnerable code (copy-paste runnable)
- ✅ Secure fix (parameterized, validated, tested)
- ✅ Test cases that FAIL on vulnerable, PASS on fixed
- ✅ AI prompts for generation + review
- ✅ References to authoritative sources

### Prompts (`data/prompts/`)

Every prompt must have:
- ✅ Unique ID: `PROMPT-CATEGORY-YEAR-SEQ`
- ✅ Context requirements listed
- ✅ Input/output JSON schemas
- ✅ Test cases with expected findings
- ✅ Model recommendations (temp, tokens)
- ✅ Validation results from CI

### Guides (`docs/`)

Every guide should:
- ✅ Start with TL;DR / mental model
- ✅ Show real exploit → vulnerable code → fix → test
- ✅ Include framework-specific examples
- ✅ Link to related vulnerabilities
- ✅ Tag difficulty: beginner/intermediate/advanced
- ✅ Pass link check and spell check

---

## Code Style

### Markdown
- Use ATX headers (`# ## ###`)
- Fenced code blocks with language: ```python
- Tables for comparisons
- Admonitions for warnings/tips:
  ```markdown
  > ⚠️ **Warning**: This will get you pwned
  > 💡 **Tip**: Saved me hours
  ```

### JSON Data
- 2-space indent
- Sort keys alphabetically where order doesn't matter
- ISO 8601 dates: `2024-01-15T10:00:00Z`
- No trailing commas

### TypeScript Scripts
- Strict mode enabled
- Explicit return types on exported functions
- JSDoc for public APIs
- Run `npx tsc --noEmit` before commit

---

## Adding a New Vulnerability

### 1. Check if it exists
```bash
grep -r "CVE-2024-XXXX" data/vulnerabilities/
```

### 2. Create the record
```bash
# Copy template
cp data/vulnerabilities/VULN-INJECTION-SQL-2024-0001.json \
   data/vulnerabilities/VULN-NEW-CAT-2024-0001.json

# Edit with real data
```

### 3. Required fields checklist
- [ ] `id` unique, follows pattern
- [ ] `category` from enum
- [ ] `severity` matches CVSS
- [ ] `cvss_vector` valid CVSS 3.1
- [ ] `cwe_ids` at least one
- [ ] `cve_ids` if applicable
- [ ] `affected_patterns` for 3+ languages
- [ ] `fix_pattern` working code
- [ ] `test_cases` minimum 3 (attack + valid)
- [ ] `references` with types
- [ ] `ai_prompts` for generation + review
- [ ] `difficulty` appropriate

### 4. Add snippet pair
```bash
cp data/snippets/SNIP-INJECTION-SQL-2024-0001.json \
   data/snippets/SNIP-NEW-CAT-2024-0001.json
```

### 5. Validate
```bash
npm run validate:schemas
```

---

## Adding a New Prompt

### 1. Identify the use case
- Code review? Threat modeling? Secure coding? Pen testing?

### 2. Create the prompt record
```bash
cp data/prompts/PROMPT-CODE-REVIEW-2024-0001.json \
   data/prompts/PROMPT-NEW-CAT-2024-0001.json
```

### 3. Required
- [ ] Real test cases with expected findings
- [ ] Input/output JSON schemas
- [ ] Context requirements (what user must provide)
- [ ] Model recommendations

### 4. Test it
```bash
ANTHROPIC_API_KEY=xxx npm run validate:prompts
```

---

## Writing a New Guide

### Structure
```markdown
# Title

One-paragraph summary. Why this matters.

---

## The Vulnerability

What it is. Minimal code showing the flaw.

## Real Exploit Walkthrough

Scenario → Vulnerable code → Attack steps → Impact

## The Fix

Primary fix with code. Defense in depth table.

## Framework-Specific Fixes

Code for each major framework.

## Advanced Variants

Edge cases, bypasses, related vulns.

## Test Cases

Copy-paste test suite.

## Detection Checklist

Grep patterns to find in your codebase.

## AI Prompts

Generation + review prompts.

## Further Reading

Authoritative links only.
```

---

## Review Process

| Check | Who | When |
|-------|-----|------|
| Schema validation | CI | Every PR |
| Link check | CI | Every PR |
| Spell check | CI | Every PR |
| Prompt validation | CI | Every PR (production prompts) |
| Content review | Maintainer | Before merge |
| Security review | Maintainer | New vuln categories |

**We optimize for accuracy over speed.** A wrong fix pattern is worse than no fix pattern.

---

## Attribution

- Vulnerability data: NVD, MITRE, OWASP, PortSwigger
- Prompts: Community contributions, battle-tested in production
- Code snippets: Real vulnerabilities, anonymized
- Guides: Experience + research, cited

**All content MIT licensed.** Use it, improve it, share it.

---

## Questions?

- GitHub Issues for bugs/feature requests
- GitHub Discussions for questions/ideas
- Security issues: security@domain.com (PGP in repo)

---

*First PR? Look for `good first issue` label. We'll guide you through.*