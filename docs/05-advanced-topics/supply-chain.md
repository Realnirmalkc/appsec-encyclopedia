# Supply Chain Security

Securing your software supply chain from source to production.

---

## Quick Wins

```bash
# 1. Generate SBOM on every build
docker run --rm -v $(pwd):/src anchore/syft:latest packages dir:/src -o spdx-json > sbom.spdx.json

# 2. Sign artifacts with cosign
cosign sign --yes $IMAGE_URI

# 3. Verify signatures on deploy
cosign verify --certificate-identity-regexp=".*" $IMAGE_URI

# 4. Scan for malicious packages
npm install -g @socketdev/socket
socket scan

# 5. Pin all dependencies (no ranges)
# package.json: "express": "4.18.2" not "^4.18.0"
```

---

## The Threat Model

```
Developer → Source Code → CI/CD → Artifacts → Registry → Deploy → Runtime
    │           │           │           │           │          │
    │           │           │           │           │          └─ Runtime attacks
    │           │           │           │           └─ Registry compromise
    │           │           │           └─ Artifact tampering
    │           │           └─ CI/CD compromise (injected steps)
    │           └─ Source compromise (malicious commit)
    └─ Developer compromise (stolen credentials)
```

### Attack Vectors

| Vector | Example | Impact |
|--------|---------|--------|
| **Dependency Confusion** | Internal package `company-utils` published to public npm | Code execution in CI/prod |
| **Typosquatting** | `reqeusts` vs `requests` | Malicious code install |
| **Compromised Maintainer** | Legitimate package updated with backdoor | Supply chain worm |
| **CI/CD Poisoning** | Malicious step in GitHub Actions | Credential theft, artifact tampering |
| **Registry Compromise** | Docker Hub account takeover | Malicious images |
| **Build System Compromise** | SolarWinds-style build injection | Signed malicious artifacts |

---

## SLSA Framework (Supply Chain Levels for Software Artifacts)

```
Level 1: Documentation
  → Build script documented, reproducible

Level 2: Tamper Resistance  
  → Hosted build service, signed provenance

Level 3: Hardened Builds
  → Non-falsifiable provenance, isolated builds

Level 4: Hermetic Builds
  → Reproducible, two-party review, hermetic
```

### Minimum Viable SLSA (Level 2+)

```yaml
# .github/workflows/slsa-build.yml
name: SLSA Build
on: [push, pull_request]

permissions:
  contents: read
  id-token: write  # For OIDC token
  attestations: write  # For provenance

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      
      - name: Build
        id: build
        run: |
          # Your build steps
          docker build -t myapp:${{ github.sha }} .
          
      - name: Generate Provenance
        uses: slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@v1.9.0
        with:
          base64-subjects: "${{ steps.build.outputs.subjects }}"
          
      - name: Publish to Registry
        run: |
          docker push myregistry/myapp:${{ github.sha }}
          # Provenance automatically uploaded
```

---

## SBOM (Software Bill of Materials)

### Generation

```bash
# Syft (recommended - supports many formats)
syft packages dir:. -o spdx-json > sbom.spdx.json
syft packages docker:myapp:latest -o cyclonedx-json > sbom.cdx.json

# Trivy (also scans for vulns)
trivy image --format spdx-json --output sbom.spdx.json myapp:latest

# CycloneDX CLI
cyclonedx-bom -o sbom.xml
```

### Consumption

```bash
# Check for vulnerabilities in SBOM
grype sbom:sbom.spdx.json

# Verify license compliance
cyclonedx-cli license -i sbom.spdx.json -p "MIT;Apache-2.0;BSD-3-Clause"

# Check for malicious packages
socket sbom sbom.spdx.json
```

---

## Artifact Signing & Verification

### Cosign (Keyless Signing)

```bash
# Install
cosign install

# Sign container image (keyless - uses OIDC identity)
cosign sign --yes ghcr.io/myorg/myapp:v1.2.3

# Sign with specific identity (GitHub Actions)
cosign sign --yes --annotation "github.workflow=build" ghcr.io/myorg/myapp:v1.2.3

# Verify
cosign verify --certificate-identity-regexp="https://github.com/myorg/myrepo/.github/workflows/.*" ghcr.io/myorg/myapp:v1.2.3

# Verify with policy (CUE/JSON)
cosign verify --policy policy.cue ghcr.io/myorg/myapp:v1.2.3
```

```cue
# policy.cue
{
  "criteria": {
    "identity": "https://github.com/myorg/myrepo/.github/workflows/build.yml@refs/heads/main",
    "issuer": "https://token.actions.githubusercontent.com"
  }
}
```

### Sigstore Bundle Verification

```bash
# Download signature bundle
cosign download signature ghcr.io/myorg/myapp:v1.2.3

# Verify offline
cosign verify-blob --signature=sig --certificate=cert --certificate-identity-regexp=".*" myartifact.tar.gz
```

---

## Dependency Integrity

### Lockfile Verification (Every CI Run)

```yaml
# .github/workflows/lockfile-check.yml
- name: Verify npm lockfile
  run: npm ci --ignore-scripts  # Fails if package-lock.json doesn't match

- name: Verify Python lockfile
  run: pip-compile --verify requirements.in  # Fails if requirements.txt outdated

- name: Verify Go modules
  run: go mod verify  # Fails if go.sum doesn't match

- name: Verify Cargo lockfile
  run: cargo verify-project  # Verifies lock file integrity
```

### Hash Pinning for External Resources

```dockerfile
# Dockerfile - pin base image by digest
FROM python:3.12-slim@sha256:a1b2c3d4e5f6...  # Not :3.12-slim

# Hadolint will catch unpinned images
```

```yaml
# GitHub Actions - pin actions by commit SHA
- uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683  # v4.2.2
- uses: docker/build-push-action@471d1a4e0e6d8a8b8b8b8b8b8b8b8b8b8b8b8b8b  # v5.3.0
```

---

## Malicious Package Detection

### Socket.dev Integration

```yaml
# .github/workflows/socket-scan.yml
- name: Socket Security Scan
  uses: socketdev/socket-action@v1
  with:
    api-token: ${{ secrets.SOCKET_API_TOKEN }}
    fail-on-issue: true
```

### Pre-Install Hooks

```json
// package.json
{
  "scripts": {
    "preinstall": "npx @socketdev/socket-cli scan --fail-on-issue",
    "postinstall": "npm audit --audit-level=high"
  }
}
```

### Custom Detection Rules

```yaml
# socket.yml
rules:
  - id: "suspicious-install-script"
    pattern: "scripts.install"
    message: "Package has install script - review for malicious behavior"
    severity: "medium"
  
  - id: "obfuscated-code"
    pattern: "eval\\(|Function\\(|new Function"
    message: "Obfuscated code detected"
    severity: "high"
    
  - id: "network-call-in-install"
    pattern: "fetch\\(|axios\\(|http\\."
    message: "Network call in install script"
    severity: "critical"
```

---

## CI/CD Pipeline Security

### GitHub Actions Hardening

```yaml
# .github/workflows/secure-ci.yml
name: Secure CI
on: [push, pull_request]

permissions: {}  # Default deny - grant minimum per job

jobs:
  test:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write  # For code scanning upload
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false  # Don't persist token
      
      - name: Run Tests
        run: npm test
        
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif

  build:
    needs: test
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
      attestations: write
      packages: write
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      
      - name: Build & Sign
        uses: slsa-framework/slsa-github-generator/.github/workflows/generator_container_slsa3.yml@v1.9.0
        with:
          image: ghcr.io/myorg/myapp
          registry-username: ${{ github.actor }}
          registry-password: ${{ secrets.GITHUB_TOKEN }}
```

### Branch Protection (Required)

```bash
# Via GitHub CLI
gh api repos/myorg/myrepo/branches/main/protection \
  --method PUT \
  --field required_status_checks='{"strict":true,"contexts":["test","build","security-scan"]}' \
  --field enforce_admins=true \
  --field required_pull_request_reviews='{"required_approving_review_count":2,"dismiss_stale_reviews":true}' \
  --field restrictions=null
```

---

## Runtime Supply Chain Security

### Admission Controllers (Kubernetes)

```yaml
# Kyverno policy - verify cosign signatures
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: verify-image-signatures
spec:
  validationFailureAction: Enforce
  rules:
  - name: verify-cosign
    match:
      any:
      - resources:
          kinds: ["Pod"]
    verifyImages:
    - image: "ghcr.io/myorg/*"
      key: |-
        -----BEGIN PUBLIC KEY-----
        ...
        -----END PUBLIC KEY-----
      # Or use keyless
      attestations:
      - predicateType: https://slsa.dev/provenance/v1
        conditions:
        - all:
          - key: "{{predicate.buildDefinition.buildType}}"
            operator: Equals
            value: "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_container_slsa3.yml"
```

### Runtime Monitoring (Falco)

```yaml
# Falco rule - detect unexpected process in container
- rule: Unexpected Process in Container
  desc: Detect processes not in original container image
  condition: >
    container and proc.name not in (expected_processes)
    and not proc.name in (known_legitimate)
  output: "Unexpected process %proc.name in container %container.id"
  priority: WARNING
  tags: [container, supply-chain]
```

---

## Incident Response for Supply Chain

### Compromised Dependency Playbook

```markdown
# SUPPLY_CHAIN_IR.md

## When Malicious Package Detected

### 1. Immediate (0-1 hour)
- [ ] Identify all affected repos (grep lockfiles)
- [ ] Block package in proxy/registry
- [ ] Revoke CI/CD credentials used in affected builds
- [ ] Quarantine affected artifacts

### 2. Assessment (1-4 hours)
- [ ] Determine blast radius (which environments)
- [ ] Analyze package behavior (what did it do?)
- [ ] Check for lateral movement
- [ ] Identify data exfiltration

### 3. Remediation (4-24 hours)
- [ ] Remove package from all lockfiles
- [ ] Find safe alternative
- [ ] Rebuild all affected artifacts
- [ ] Redeploy clean versions
- [ ] Rotate all secrets used in CI/CD

### 4. Recovery (24-72 hours)
- [ ] Verify clean deployments
- [ ] Monitor for anomalies
- [ ] Update dependency policy
- [ ] Postmortem
```

---

## Further Reading

- [SLSA Framework](https://slsa.dev/)
- [Sigstore/Cosign](https://www.sigstore.dev/)
- [Socket.dev](https://socket.dev/)
- [OWASP SCVS](https://owasp.org/www-project-software-component-verification-standard/)
- [NIST SSDF](https://csrc.nist.gov/projects/secure-software-development-framework)
- [CNCF Supply Chain Security](https://tag-security.cncf.io/)

---

*Your software is only as trustworthy as its weakest dependency. Sign everything. Verify everything. Pin everything. Automate verification in CI. Monitor runtime.*