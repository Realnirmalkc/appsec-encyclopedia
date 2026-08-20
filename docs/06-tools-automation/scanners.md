# Security Scanners & Tools

Comprehensive guide to security tools for every layer.

---

## Quick Comparison

| Category | Tool | Type | Languages | CI Integration | Cost |
|----------|------|------|-----------|----------------|------|
| **SAST** | Semgrep | Fast, rule-based | 30+ | Excellent | Free/Pro |
| **SAST** | CodeQL | Deep, query-based | 10+ | Excellent | Free OSS |
| **SAST** | SonarQube | Quality + Security | 25+ | Good | Free/Enterprise |
| **SAST** | SpotBugs+FindSecBugs | Java-focused | Java/Kotlin | Good | Free |
| **SAST** | Bandit | Python-focused | Python | Good | Free |
| **SAST** | Gosec | Go-focused | Go | Good | Free |
| **DAST** | OWASP ZAP | Active scanning | Web apps | Good | Free |
| **DAST** | Nuclei | Template-based | Web/API | Excellent | Free |
| **SCA** | Dependency Check | Multi-ecosystem | All | Excellent | Free |
| **SCA** | Trivy | Containers + SCA | All | Excellent | Free |
| **SCA** | Socket.dev | Malicious pkg detection | npm/PyPI | Good | Free/Pro |
| **Secrets** | TruffleHog | Git history + FS | All | Excellent | Free |
| **Secrets** | GitLeaks | Git commits | All | Good | Free |
| **Container** | Trivy | Image scanning | Docker | Excellent | Free |
| **Container** | Grype | SBOM + vuln | Docker | Good | Free |
| **IaC** | Checkov | Terraform, K8s, CFN | IaC | Excellent | Free |
| **IaC** | tfsec | Terraform-focused | Terraform | Good | Free |
| **K8s** | Kubescape | K8s security | K8s | Good | Free |
| **K8s** | kubeaudit | K8s manifests | K8s | Good | Free |

---

## SAST (Static Application Security Testing)

### Semgrep (Recommended - Fast, Easy Rules)

```bash
# Install
pip install semgrep

# Quick scan
semgrep --config=auto .

# CI-friendly SARIF output
semgrep --config=auto --sarif --output=semgrep.sarif .

# Custom rules
semgrep --config=path/to/rules.yaml .

# Rule example: Detect hardcoded secrets
rules:
  - id: hardcoded-secret
    pattern-either:
      - pattern: $X = "sk_live_..."
      - pattern: $X = "sk_test_..."
      - pattern: $X = "ghp_..."
      - pattern: $X = "xoxb-..."
    message: "Hardcoded secret detected"
    languages: [python, javascript, typescript, go, java]
    severity: ERROR
```

### CodeQL (Deep Analysis)

```bash
# Install CodeQL CLI
# https://github.com/github/codeql-cli-binaries/releases

# Create database
codeql database create /tmp/mydb --language=python --source-root=.

# Run queries
codeql database analyze /tmp/mydb \
  --format=sarif-latest \
  --output=codeql.sarif \
  codeql/python-queries:security-extended

# Multi-language
codeql database create /tmp/mydb --language=javascript,python,go --source-root=.
```

### SonarQube

```yaml
# sonar-project.properties
sonar.projectKey=myapp
sonar.sources=src
sonar.tests=tests
sonar.python.coverage.reportPaths=coverage.xml
sonar.exclusions=**/node_modules/**,**/venv/**,**/migrations/**

# Quality Gate (fail build on issues)
sonar.qualitygate.wait=true
```

```yaml
# .github/workflows/sonarqube.yml
- name: SonarQube Scan
  uses: SonarSource/sonarqube-scan-action@v4
  env:
    SONAR_TOKEN: ${{ secrets.SONAR_TOKEN }}
    SONAR_HOST_URL: ${{ secrets.SONAR_HOST_URL }}
```

---

## DAST (Dynamic Application Security Testing)

### OWASP ZAP

```bash
# Docker
docker run -t owasp/zap2docker-stable zap-baseline.py \
  -t https://app.example.com \
  -r report.html \
  -J report.json

# Full scan with auth
docker run -t owasp/zap2docker-stable zap-full-scan.py \
  -t https://app.example.com \
  -z "-config context.import=/zap/context.context" \
  -r report.html
```

```python
# zap-auth.py - Authentication script for ZAP
from zapv2 import ZAPv2

zap = ZAPv2(apikey='your-api-key', proxies={'http': 'http://localhost:8080', 'https': 'http://localhost:8080'})

# Login
zap.authentication.set_authentication_method('context_id', 'formBasedAuthentication', 'loginUrl=https://app.example.com/login&loginRequestData=email%3D{username}%26password%3D{password}')
zap.users.set_user_auth_credentials('context_id', 'user_id', 'username=test@example.com&password=secret')
zap.users.set_user_enabled('context_id', 'user_id', 'true')
zap.forcedUser.set_forced_user('context_id', 'user_id')
zap.forcedUser.set_forced_user_mode_enabled('true')

# Spider
zap.spider.scan('https://app.example.com')

# Active scan
zap.ascan.scan('https://app.example.com')
```

### Nuclei (Template-Based, Fast)

```bash
# Install
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

# Update templates
nuclei -update-templates

# Scan
nuclei -u https://app.example.com -t cves/ -t vulnerabilities/ -t misconfiguration/ -json -o nuclei.json

# Custom template
nuclei -u https://app.example.com -t custom-templates/ -json

# Rate limiting
nuclei -u https://app.example.com -rate-limit 10 -bulk-size 25
```

```yaml
# custom-templates/myapp-info-leak.yaml
id: myapp-info-leak
info:
  name: MyApp Information Disclosure
  author: security-team
  severity: medium
  tags: myapp, info-leak
http:
  - method: GET
    path:
      - "{{BaseURL}}/api/debug"
      - "{{BaseURL}}/actuator/env"
    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200
      - type: word
        words:
          - "password"
          - "secret"
          - "api_key"
        part: body
```

---

## SCA (Software Composition Analysis)

### Trivy (All-in-One)

```bash
# Install
brew install aquasecurity/trivy/trivy

# Filesystem scan
trivy fs --security-checks vuln,secret,config .

# Container image
trivy image --severity HIGH,CRITICAL myapp:latest

# SBOM generation
trivy image --format spdx-json --output sbom.spdx.json myapp:latest

# Kubernetes
trivy k8s --report summary cluster

# Git repository
trivy repo https://github.com/myorg/myrepo
```

### OWASP Dependency Check

```bash
# Gradle
./gradlew dependencyCheckAnalyze

# Maven
mvn org.owasp:dependency-check-maven:check

# CLI
dependency-check.sh --scan . --format JSON --out dependency-check.json

# Suppression file
# dependency-check-suppressions.xml
<?xml version="1.0"?>
<suppressions>
  <suppress>
    <notes>False positive - not reachable</notes>
    <cve>CVE-2021-44228</cve>
    <filePath>.*log4j.*</filePath>
  </suppress>
</suppressions>
```

### Socket.dev (Malicious Package Detection)

```bash
# Install
npm install -g @socketdev/socket

# Scan
socket scan

# CI
socket scan --json --output socket-report.json
```

```yaml
# socket.yml - Custom rules
rules:
  - id: "suspicious-lifecycle-script"
    pattern: "scripts.(preinstall|postinstall|install)"
    message: "Package has lifecycle script - review required"
    severity: "medium"
  
  - id: "obfuscated-code"
    pattern: "eval\(|new Function\(|Function\("
    message: "Obfuscated code detected"
    severity: "high"
```

---

## Secret Detection

### TruffleHog

```bash
# Install
brew install trufflesecurity/trufflehog/trufflehog

# Scan filesystem
trufflehog filesystem . --json --fail

# Scan git history
trufflehog git file://. --json --fail

# Scan specific commit range
trufflehog git file://. --since-commit=abc123 --json

# GitHub Actions
- name: TruffleHog
  uses: trufflesecurity/trufflehog@main
  with:
    path: ./
    extra_args: --json --fail
```

```yaml
# .trufflehog.yaml - Custom detectors
detectors:
  - name: "custom-api-key"
    keyword: "myapp-api-key"
    regex: "myapp_[a-zA-Z0-9]{32}"
    verify: |
      curl -H "Authorization: Bearer {{.Secret}}" https://api.myapp.com/verify
```

### GitLeaks

```bash
# Install
brew install gitleaks

# Scan
gitleaks detect --source . --verbose --report-format json --report-path gitleaks.json

# Pre-commit hook
gitleaks install --pre-commit
```

```toml
# .gitleaks.toml
[allowlist]
  description = "Test files with fake secrets"
  paths = ["tests/**/*", "*_test.go", "*_spec.py"]

[[rules]]
  id = "custom-pattern"
  description = "Custom API key format"
  regex = """myapp_[a-zA-Z0-9]{32}"""
  tags = ["key", "custom"]
```

---

## Container Security

### Grype (SBOM-Based)

```bash
# Install
curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin

# Scan image
grype myapp:latest -o json > grype.json

# Scan with SBOM
syft myapp:latest -o json | grype -o json

# Only fixable
grype myapp:latest --only-fixed
```

### Docker Scout

```bash
# Enable
docker scout enable

# Quick view
docker scout quickview myapp:latest

# Detailed
docker scout cves myapp:latest --format sarif > scout.sarif

# Policy
docker scout policy myapp:latest --policy-file policy.yaml
```

```yaml
# policy.yaml
version: 1
rules:
  - id: "no-critical"
    description: "No critical vulnerabilities allowed"
    conditions:
      - "vulnerability.severity == 'Critical'"
    action: "fail"
  
  - id: "no-unfixed-high"
    description: "No high vulnerabilities without fix"
    conditions:
      - "vulnerability.severity == 'High'"
      - "vulnerability.fixed_version == ''"
    action: "fail"
```

---

## IaC Security

### Checkov

```bash
# Install
pip install checkov

# Scan directory
checkov -d . --framework terraform,kubernetes,cloudformation --compact

# Skip checks
checkov -d . --skip-check CKV_AWS_21,CKV_K8S_13

# Output formats
checkov -d . -o json --output-file-path checkov.json
checkov -d . -o sarif --output-file-path checkov.sarif
```

```python
# custom_checks/ckv_custom_1.py
from checkov.common.models.enums import CheckCategories, CheckResult
from checkov.terraform.checks.resource.base_resource_check import BaseResourceCheck

class S3BucketEncryption(BaseResourceCheck):
    def __init__(self):
        name = "Ensure S3 bucket has encryption enabled"
        id = "CKV_CUSTOM_1"
        categories = [CheckCategories.ENCRYPTION]
        supported_resources = ["aws_s3_bucket"]
        super().__init__(name=name, id=id, categories=categories, supported_resources=supported_resources)

    def scan_resource_conf(self, conf):
        if "server_side_encryption_configuration" not in conf:
            return CheckResult.FAILED
        return CheckResult.PASSED

check = S3BucketEncryption()
```

### tfsec

```bash
# Install
brew install tfsec

# Scan
tfsec . --format json --out tfsec.json

# Include passed checks
tfsec . --include-passed
```

---

## Kubernetes Security

### Kubescape

```bash
# Install
curl -s https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh | bash

# Scan cluster
kubescape scan --format json --output kubescape.json

# Scan manifests
kubescape scan -f manifests/ --format json

# Framework
kubescape scan framework nsa --format json
```

### kubeaudit

```bash
# Install
go install github.com/Shopify/kubeaudit/cmd/kubeaudit@latest

# Audit
kubeaudit all -f manifests/ -o json
```

---

## CI/CD Integration Pattern

```yaml
# .github/workflows/security.yml
name: Security Scans
on:
  push:
    branches: [main]
  pull_request:
  schedule:
    - cron: '0 4 * * 1'  # Weekly Monday

jobs:
  sast:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      
      - name: Semgrep
        uses: returntocorp/semgrep@main
        with:
          config: auto
          generateSarif: true
      
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: semgrep.sarif
  
  sca:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      
      - name: Trivy FS
        uses: aquasecurity/trivy-action@master
        with:
          scan-type: 'fs'
          format: 'sarif'
          output: 'trivy-fs.sarif'
      
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: trivy-fs.sarif
  
  container:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      
      - name: Trivy Image
        uses: aquasecurity/trivy-action@master
        with:
          image-ref: 'ghcr.io/myorg/myapp:${{ github.sha }}'
          format: 'sarif'
          output: 'trivy-image.sarif'
      
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: trivy-image.sarif
  
  iac:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      
      - name: Checkov
        uses: bridgecrewio/checkov-action@master
        with:
          framework: terraform,kubernetes
          output_format: sarif
          output_file_path: checkov.sarif
      
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: checkov.sarif
  
  secrets:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      
      - name: TruffleHog
        uses: trufflesecurity/trufflehog@main
        with:
          path: ./
          extra_args: --json --fail
```

---

## Tool Selection Guide

```
START: What are you scanning?
│
├─ Source Code (SAST)
│   ├─ Need fast, customizable rules? → Semgrep
│   ├─ Need deep analysis, OSS? → CodeQL
│   ├─ Java/Kotlin? → SpotBugs + FindSecBugs
│   ├─ Python? → Bandit + Semgrep
│   ├─ Go? → Gosec + Semgrep
│   └─ Enterprise dashboard? → SonarQube
│
├─ Running Application (DAST)
│   ├─ Web app, authenticated? → ZAP
│   ├─ API, fast, template-based? → Nuclei
│   └─ Both? → ZAP + Nuclei
│
├─ Dependencies (SCA)
│   ├─ All-in-one (containers + deps)? → Trivy
│   ├─ Deep Java/Maven? → Dependency Check
│   ├─ Malicious package detection? → Socket.dev
│   └─ SBOM generation? → Syft + Grype
│
├─ Secrets
│   ├─ Git history + filesystem? → TruffleHog
│   └─ Pre-commit + CI? → GitLeaks + TruffleHog
│
├─ Containers
│   ├─ Vulnerabilities + config? → Trivy
│   ├─ SBOM-based? → Grype
│   └─ Docker ecosystem? → Docker Scout
│
├─ Infrastructure (IaC)
│   ├─ Multi-framework (TF, K8s, CFN)? → Checkov
│   └─ Terraform only? → tfsec
│
└─ Kubernetes
    ├─ Cluster + manifests? → Kubescape
    └─ Manifests only? → kubeaudit
```

---

## Further Reading

- [Semgrep Rules](https://semgrep.dev/r)
- [CodeQL Queries](https://github.com/github/codeql)
- [Nuclei Templates](https://github.com/projectdiscovery/nuclei-templates)
- [Trivy Docs](https://aquasecurity.github.io/trivy/)
- [Checkov Policies](https://www.checkov.io/)
- [Kubescape Controls](https://kubescape.io/docs/controls/)

---

*No single tool catches everything. Layer: SAST + DAST + SCA + Secrets + IaC + Runtime. Automate in CI. Triage in SARIF. Fix fast.*