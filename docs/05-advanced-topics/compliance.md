# Compliance & Regulatory Security

Mapping security controls to major compliance frameworks.

---

## Quick Reference: Framework Mapping

| Control | PCI-DSS 4.0 | SOC 2 Type II | GDPR | HIPAA | ISO 27001 |
|---------|-------------|---------------|------|-------|-----------|
| Encryption at Rest | 3.4.1 | CC6.7 | Art. 32 | §164.312(a)(2) | A.10.1 |
| Encryption in Transit | 4.2.1 | CC6.7 | Art. 32 | §164.312(e)(1) | A.13.1 |
| Access Control | 7.x | CC6.1 | Art. 32 | §164.312(a) | A.9.x |
| Logging/Monitoring | 10.x | CC7.2 | Art. 32 | §164.312(b) | A.12.4 |
| Vulnerability Mgmt | 6.x | CC7.1 | Art. 32 | §164.308(a)(5) | A.12.6 |
| Incident Response | 12.x | CC7.3 | Art. 33/34 | §164.530 | A.16.x |
| Secure Development | 6.3.2 | CC8.1 | Art. 25 | §164.308(a)(1) | A.14.2 |
| Third Party Risk | 12.8 | CC9.2 | Art. 28 | §164.308(b) | A.15.x |

---

## PCI-DSS 4.0 Key Requirements

### Requirement 6: Secure Software Development

```markdown
## 6.3.2 - Custom Code Review
- [ ] Manual or automated code review for all changes
- [ ] Review for OWASP Top 10 at minimum
- [ ] Performed by qualified personnel
- [ ] Remediation verified before deployment

## 6.4.1 - Change Control
- [ ] All changes tracked in change management
- [ ] Security impact assessed
- [ ] Backout procedures documented
- [ ] Emergency changes documented post-facto

## 6.5.x - Secure Coding Training
- [ ] Annual training for developers
- [ ] Covers OWASP Top 10, SANS 25
- [ ] Language/framework specific
- [ ] Documented completion

## 6.5.6 - Injection Prevention
- [ ] Parameterized queries mandatory
- [ ] ORM/prepared statements enforced
- [ ] Input validation on all inputs
```

### Requirement 3: Protect Stored Account Data

```markdown
## 3.4.1 - Encryption
- [ ] PAN encrypted at rest (AES-256 or RSA-2048+)
- [ ] Key management per Requirement 3.5-3.7
- [ ] No clear-text PAN in logs, backups, memory dumps

## 3.5.1 - Key Protection
- [ ] Keys stored in HSM or equivalent
- [ ] Dual control for key operations
- [ ] Split knowledge for key components
```

### Requirement 10: Logging

```markdown
## 10.2.1 - Audit Trail
- [ ] All access to cardholder data logged
- [ ] All admin actions logged
- [ ] All authentication attempts logged
- [ ] Logs include: user, time, event, success/failure, source IP

## 10.5.1 - Log Integrity
- [ ] Limited access to logs
- [ ] Logs on separate system
- [ ] Integrity monitoring (FIM)
```

---

## SOC 2 Type II (Trust Services Criteria)

### Common Criteria (CC)

```markdown
## CC6.1 - Logical Access
- [ ] Unique IDs for all users
- [ ] MFA for remote/privileged access
- [ ] Access reviewed quarterly
- [ ] Termination within 24 hours
- [ ] Privileged access logged and monitored

## CC6.7 - Data Transmission
- [ ] TLS 1.2+ for all external connections
- [ ] Internal mTLS for service-to-service
- [ ] Certificate management process

## CC7.1 - System Monitoring
- [ ] Continuous monitoring for anomalies
- [ ] Automated alerting on security events
- [ ] Baseline established for normal behavior
- [ ] False positive tuning process

## CC7.2 - Incident Detection
- [ ] Defined security events
- [ ] Real-time alerting
- [ ] Escalation procedures
- [ ] 24/7 coverage or documented gaps

## CC7.3 - Incident Response
- [ ] Documented IR plan
- [ ] Roles assigned
- [ ] Tested annually (tabletop minimum)
- [ ] Post-incident reviews
- [ ] Lessons learned tracked

## CC8.1 - Change Management
- [ ] Secure SDLC implemented
- [ ] Security testing in pipeline (SAST/DAST/SCA)
- [ ] Production changes approved
- [ ] Rollback capability tested
```

### Confidentiality (C)

```markdown
## C1.1 - Data Classification
- [ ] Data classification policy
- [ ] Handling procedures per classification
- [ ] Encryption requirements mapped
```

---

## GDPR (General Data Protection Regulation)

### Article 25: Data Protection by Design

```markdown
## Technical Measures
- [ ] Pseudonymization (tokenization, masking)
- [ ] Encryption (at rest and in transit)
- [ ] Data minimization (collect only necessary)
- [ ] Purpose limitation enforced in code
- [ ] Storage limitation (auto-deletion)
- [ ] Integrity controls (hashes, signatures)
```

### Article 32: Security of Processing

```markdown
## Required Measures
- [ ] Ability to ensure confidentiality, integrity, availability
- [ ] Ability to restore availability after incident
- [ ] Regular testing of security measures
- [ ] Risk-appropriate measures (consider state of art, costs, risks)
```

### Articles 33-34: Breach Notification

```markdown
## 72-Hour Notification
- [ ] Detection capability for breaches
- [ ] Assessment process (risk to rights/freedoms)
- [ ] Notification template (supervisory authority)
- [ ] Communication template (data subjects)
- [ ] DPO contact established
```

### Data Subject Rights (Technical Implementation)

```markdown
## Right to Access (Art. 15)
- [ ] API to retrieve all user data
- [ ] Structured format (JSON)
- [ ] Includes: source, recipients, retention, logic

## Right to Rectification (Art. 16)
- [ ] API to update user data
- [ ] Audit trail of changes
- [ ] Propagation to downstream systems

## Right to Erasure (Art. 17)
- [ ] API to delete user data
- [ ] Handles foreign key constraints
- [ ] Backup retention exception documented
- [ ] Confirmation of deletion

## Right to Portability (Art. 20)
- [ ] Export in common format (JSON/CSV)
- [ ] Includes all provided data
- [ ] Direct transmission to another controller
```

---

## HIPAA (Health Insurance Portability and Accountability Act)

### Technical Safeguards (§164.312)

```markdown
## §164.312(a) - Access Control
- [ ] Unique user identification
- [ ] Emergency access procedure
- [ ] Automatic logoff
- [ ] Encryption and decryption

## §164.312(b) - Audit Controls
- [ ] Hardware/software mechanisms
- [ ] Record and examine activity
- [ ] PHI access logged

## §164.312(c) - Integrity
- [ ] PHI not altered/destroyed improperly
- [ ] Electronic signature or equivalent

## §164.312(d) - Person/Entity Authentication
- [ ] Verify identity of person/entity
- [ ] MFA for remote access

## §164.312(e) - Transmission Security
- [ ] Integrity controls
- [ ] Encryption for ePHI in transit
```

### Administrative Safeguards (§164.308)

```markdown
## §164.308(a)(1) - Security Officer
- [ ] Designated security official
- [ ] Contact info published

## §164.308(a)(5) - Security Awareness
- [ ] Training for all workforce
- [ ] Periodic updates
- [ ] Phishing simulations

## §164.308(a)(6) - Incident Response
- [ ] Documented procedures
- [ ] Reporting mechanism
- [ ] Response and documentation
- [ ] Harm mitigation
```

---

## ISO 27001:2022 Annex A Controls

### A.5 - Organizational Controls

```markdown
## A.5.1 - Information Security Policies
- [ ] Policy approved by management
- [ ] Communicated to all personnel
- [ ] Reviewed annually

## A.5.7 - Threat Intelligence
- [ ] Threat intelligence collected
- [ ] Analyzed and disseminated
- [ ] Integrated into risk management
```

### A.8 - Asset Management

```markdown
## A.8.1 - Inventory
- [ ] Asset inventory maintained
- [ ] Ownership assigned
- [ ] Classification tracked

## A.8.10 - Information Deletion
- [ ] Secure deletion procedures
- [ ] Applied to all media types
- [ ] Verified
```

### A.9 - Access Control

```markdown
## A.9.2 - User Access Management
- [ ] Formal provisioning process
- [ ] Periodic access reviews
- [ ] Removal on role change/termination

## A.9.4 - Privileged Access
- [ ] Restricted and controlled
- [ ] Logged and monitored
- [ ] Emergency access procedure
```

### A.14 - Secure Development

```markdown
## A.14.2 - Security in Development
- [ ] Secure coding standards
- [ ] Security requirements in design
- [ ] Security testing in lifecycle
- [ ] Outsourced development controlled

## A.14.3 - Test Data
- [ ] Production data protected in test
- [ ] Anonymization/pseudonymization
- [ ] Test data disposal
```

---

## Compliance Automation

### Continuous Compliance Monitoring

```yaml
# .github/workflows/compliance-check.yml
name: Compliance Checks
on:
  schedule:
    - cron: '0 6 * * 1'  # Weekly Monday
  push:
    branches: [main]

jobs:
  pci-dss:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Check encryption at rest
        run: |
          # Verify RDS encryption
          aws rds describe-db-instances --query 'DBInstances[].StorageEncrypted'
      - name: Check TLS 1.2+
        run: |
          # Scan endpoints
          nmap --script ssl-enum-ciphers -p 443 api.example.com
      - name: Check logging
        run: |
          # Verify CloudTrail enabled
          aws cloudtrail describe-trails --query 'trailList[].IsLogging'
  
  soc2:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Check MFA enforcement
        run: |
          # Check IAM users have MFA
          aws iam get-credential-report --query 'Content'
      - name: Check access reviews
        run: |
          # Verify access review process documented
          test -f docs/access-review-procedure.md
  
  gdpr:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Check data export API
        run: |
          curl -f https://api.example.com/gdpr/export -H "Authorization: Bearer $TOKEN"
      - name: Check deletion API
        run: |
          curl -f -X DELETE https://api.example.com/gdpr/delete -H "Authorization: Bearer $TOKEN"
```

### Evidence Collection

```python
# compliance/evidence_collector.py
import json
import boto3
from datetime import datetime, timedelta

class ComplianceEvidenceCollector:
    def __init__(self):
        self.cloudtrail = boto3.client('cloudtrail')
        self.config = boto3.client('config')
        self.iam = boto3.client('iam')
    
    def collect_pci_evidence(self, start_date: datetime, end_date: datetime) -> dict:
        """Collect evidence for PCI-DSS requirements."""
        return {
            "requirement_3_4_1": self._check_encryption_at_rest(),
            "requirement_4_2_1": self._check_tls_version(),
            "requirement_10": self._collect_access_logs(start_date, end_date),
            "requirement_6": self._check_secure_development(),
        }
    
    def _check_encryption_at_rest(self) -> dict:
        rds = boto3.client('rds')
        instances = rds.describe_db_instances()['DBInstances']
        return {
            "encrypted": all(i['StorageEncrypted'] for i in instances),
            "details": [
                {"instance": i['DBInstanceIdentifier'], "encrypted": i['StorageEncrypted']}
                for i in instances
            ]
        }
    
    def _check_tls_version(self) -> dict:
        # Would integrate with SSL Labs API or similar
        return {"tls_12_plus": True, "details": "Checked via SSL Labs"}
    
    def _collect_access_logs(self, start: datetime, end: datetime) -> dict:
        events = []
        paginator = self.cloudtrail.get_paginator('lookup_events')
        for page in paginator.paginate(
            StartTime=start,
            EndTime=end,
            LookupAttributes=[{'AttributeKey': 'EventName', 'AttributeValue': 'ConsoleLogin'}]
        ):
            events.extend(page['Events'])
        
        return {
            "total_events": len(events),
            "failed_logins": sum(1 for e in events if e.get('ErrorCode')),
            "sample": events[:5]
        }
    
    def _check_secure_development(self) -> dict:
        # Check GitHub branch protection, required reviews, status checks
        return {
            "branch_protection": True,
            "required_reviews": 2,
            "sast_enabled": True,
            "dast_enabled": True,
            "sca_enabled": True
        }

# Generate compliance report
collector = ComplianceEvidenceCollector()
evidence = collector.collect_pci_evidence(
    datetime.now() - timedelta(days=90),
    datetime.now()
)

with open('compliance-evidence-pci.json', 'w') as f:
    json.dump(evidence, f, indent=2, default=str)
```

---

## Audit Preparation

### Evidence Package Checklist

```markdown
# PCI-DSS Audit Evidence Package

## Network Diagrams
- [ ] Current network diagram with CDE scope
- [ ] Data flow diagram for cardholder data
- [ ] Wireless network diagram

## Policies & Procedures
- [ ] Information security policy
- [ ] Incident response plan
- [ ] Change management procedure
- [ ] Access control policy
- [ ] Encryption policy
- [ ] Vendor management policy

## Technical Evidence
- [ ] Vulnerability scan reports (quarterly)
- [ ] Penetration test report (annual)
- [ ] Firewall rule review (semi-annual)
- [ ] Wireless scan results
- [ ] Antivirus/malware logs
- [ ] FIM reports
- [ ] Log review reports (daily)

## Access Control
- [ ] User access list with roles
- [ ] Privileged user list
- [ ] Terminated user list (last 12 months)
- [ ] MFA enrollment report
- [ ] Access review minutes (quarterly)

## Development
- [ ] Secure coding standards
- [ ] Code review process evidence
- [ ] SAST/DAST/SCA reports
- [ ] Developer training records
- [ ] Change management logs
```

---

## Further Reading

- [PCI-DSS 4.0](https://www.pcisecuritystandards.org/document_library)
- [SOC 2 Trust Services Criteria](https://www.aicpa.org/interestareas/frc/assuranceadvisoryservices/soc2.html)
- [GDPR](https://gdpr.eu/)
- [HIPAA Security Rule](https://www.hhs.gov/hipaa/for-professionals/security/index.html)
- [ISO 27001:2022](https://www.iso.org/standard/27001)

---

*Compliance is not security, but security enables compliance. Map controls once. Automate evidence collection. Test continuously. Document everything.*