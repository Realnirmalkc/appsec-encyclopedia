# AI Prompt Library: Incident Response

Structured prompts for AI-assisted incident response, forensics, and post-incident analysis.

---

## Quick Start

```bash
# Generate incident response plan
cat prompt.md | llm -s "You are an incident commander" -f json

# Analyze incident data
llm -s "$(cat analyze-incident-prompt.md)" -f json < logs.json
```

---

## Prompt 1: Incident Response Plan Generation

**ID:** `PROMPT-IR-PLAN-v1`
**Use:** Generate comprehensive incident response plan

```markdown
You are an incident commander creating an IR plan.

## Organization
- **Name:** {{ORG_NAME}}
- **Industry:** {{INDUSTRY}}
- **Size:** {{EMPLOYEE_COUNT}} employees
- **Compliance:** {{COMPLIANCE}} (PCI-DSS, HIPAA, GDPR, SOC2, etc.)
- **Current Maturity:** {{MATURITY}} (none, basic, intermediate, advanced)

## Assets to Protect
{{CRITICAL_ASSETS}} (crown jewels: customer DB, source code, payment systems, etc.)

## Current Capabilities
- **SIEM:** {{SIEM}} (Splunk, Elastic, Sentinel, none)
- **EDR:** {{EDR}} (CrowdStrike, SentinelOne, Defender, none)
- **Network Monitoring:** {{NETWORK_MON}}
- **Forensics:** {{FORENSICS_CAPABILITY}}
- **Team:** {{TEAM_SIZE}} analysts, {{ON_CALL}} on-call

## Plan Structure

### Phase 0: Preparation
- IR team roles & responsibilities
- Communication plans (internal, external, legal, PR)
- Tool access & credentials
- Runbook library
- Tabletop exercise schedule

### Phase 1: Detection & Analysis
- Alert sources & triage process
- Severity classification (P1-P4)
- Initial investigation playbooks
- Evidence preservation procedures

### Phase 2: Containment
- Short-term containment (network isolation, account disable)
- Long-term containment (patching, config changes)
- System backup & imaging

### Phase 3: Eradication
- Root cause removal
- Malware removal
- Vulnerability patching
- Credential rotation

### Phase 4: Recovery
- System restoration priority
- Validation & testing
- Monitoring enhancement
- Gradual traffic restoration

### Phase 5: Post-Incident
- Root cause analysis (5 Whys)
- Lessons learned
- Action item tracking
- Plan updates

## Output Format

```json
{
  "ir_plan": {
    "version": "2.0",
    "last_updated": "2024-01-15",
    "roles": [
      {"role": "Incident Commander", "primary": "CISO", "backup": "Security Lead", "responsibilities": ["Overall coordination", "Executive communication", "Go/no-go decisions"]},
      {"role": "Technical Lead", "primary": "Senior Analyst", "backup": "Analyst 2", "responsibilities": ["Technical investigation", "Containment execution", "Forensics coordination"]},
      {"role": "Communications", "primary": "Comms Lead", "backup": "PR", "responsibilities": ["Stakeholder updates", "Customer communication", "Regulatory notification"]},
      {"role": "Legal/Compliance", "primary": "Legal Counsel", "backup": "DPO", "responsibilities": ["Legal obligations", "Evidence handling", "Regulatory reporting"]}
    ],
    "severity_matrix": {
      "P1_Critical": {"definition": "Active breach of crown jewels, ransomware, widespread compromise", "response_time": "15 min", "escalation": "CISO + CEO immediately", "comms": "Every 30 min"},
      "P2_High": {"definition": "Confirmed vulnerability exploitation, limited data access", "response_time": "1 hour", "escalation": "Security Lead + Legal", "comms": "Every 2 hours"},
      "P3_Medium": {"definition": "Suspicious activity, failed exploitation attempts", "response_time": "4 hours", "escalation": "On-call analyst", "comms": "Daily"},
      "P4_Low": {"definition": "Policy violations, informational alerts", "response_time": "24 hours", "escalation": "None", "comms": "Weekly summary"}
    },
    "playbooks": [
      {"id": "PB-001", "title": "Ransomware Response", "trigger": "Encrypted files + ransom note", "phase": "Containment", "steps": ["Isolate affected segments", "Identify variant", "Check backups", "Engage negotiator if needed", "Restore from clean backups"]},
      {"id": "PB-002", "title": "Credential Theft", "trigger": "Phishing success, credential stuffing hit", "phase": "Containment", "steps": ["Force password reset", "Revoke sessions", "Enable MFA", "Check for lateral movement", "Monitor for reuse"]},
      {"id": "PB-003", "title": "Data Exfiltration", "trigger": "DLP alert, unusual egress, threat intel", "phase": "Analysis", "steps": ["Identify data scope", "Determine exit vector", "Contain egress", "Assess regulatory impact", "Notify if required"]},
      {"id": "PB-004", "title": "Supply Chain Compromise", "trigger": "Malicious dependency, CI/CD breach", "phase": "Analysis", "steps": ["Identify compromised artifact", "Revoke build credentials", "Audit all deployments", "Rebuild from clean source", "Rotate all secrets"]}
    ],
    "communication_templates": {
      "internal_initial": "Subject: SECURITY INCIDENT - {{SEVERITY}} - {{SYSTEM}}\n\nIncident declared at {{TIME}}. \nImpact: {{IMPACT}}\nActions: {{ACTIONS}}\nNext update: {{NEXT_UPDATE}}",
      "customer_notification": "Subject: Important Security Update\n\nWe detected {{WHAT}} on {{DATE}}. \nData involved: {{DATA}}\nActions taken: {{ACTIONS}}\nWhat you should do: {{CUSTOMER_ACTIONS}}",
      "regulatory_72h": "GDPR Article 33 notification template..."
    },
    "evidence_handling": {
      "chain_of_custody": "All evidence logged with: collector, time, hash, storage location",
      "imaging": "Forensic images via FTK Imager / dd / Guymager",
      "storage": "Encrypted, access-controlled, tamper-evident",
      "retention": "Per legal hold, minimum 3 years"
    }
  }
}
```

## Instructions

- Tailor to organization size and maturity
- Include specific tool commands where possible
- Define clear decision points
- Address regulatory notification timelines
- Include both technical and business communications
- Plan for evidence admissibility
```

---

## Prompt 2: Incident Triage & Classification

**ID:** `PROMPT-IR-TRIAGE-v1`
**Use:** Rapidly triage and classify incoming alerts

```markdown
You are a SOC analyst triaging an alert.

## Alert Data
{{ALERT_JSON}} (raw SIEM/EDR/alert output)

## Context
- **Asset Criticality:** {{ASSET_CRITICALITY}} (crown jewel / high / medium / low)
- **Threat Intel:** {{THREAT_INTEL}} (known IOCs, campaign attribution)
- **Recent Incidents:** {{RECENT_INCIDENTS}}
- **Current Activity:** {{CURRENT_IR_STATUS}} (any active incidents)

## Triage Decision Tree

1. **Is this a true positive?**
   - Benign administrative activity?
   - Known false positive pattern?
   - Legitimate security tool behavior?

2. **What's the severity?**
   - Active exploitation? (P1)
   - Successful compromise indicators? (P2)
   - Reconnaissance/suspicious? (P3)
   - Policy violation/informational? (P4)

3. **What's the scope?**
   - Single host? Multiple?
   - Lateral movement indicators?
   - Data access/exfiltration signs?

4. **Immediate actions required?**
   - Containment needed now?
   - Evidence preservation urgent?
   - Credentials at risk?

## Output Format

```json
{
  "triage": {
    "alert_id": "ALT-2024-001234",
    "timestamp": "2024-01-15T14:32:00Z",
    "decision": "ESCALATE_TO_INCIDENT",
    "severity": "P2_High",
    "confidence": 85,
    "reasoning": "Multiple failed logins followed by successful login from new geo, then unusual file access. Matches credential stuffing → account takeover pattern.",
    "true_positive_indicators": [
      "Geo-impossible login (NY → Singapore in 2h)",
      "Password spray pattern (50 accounts, 1 success)",
      "Post-login: accessed admin panel, downloaded user list"
    ],
    "false_positive_indicators": [],
    "scope": {
      "accounts_affected": 1,
      "hosts_affected": 0,
      "data_accessed": "User list (500 records, no PII)",
      "lateral_movement": "None detected yet"
    },
    "immediate_actions": [
      "Disable compromised account",
      "Revoke all sessions for account",
      "Force MFA re-enrollment",
      "Check for same IP hitting other accounts",
      "Preserve authentication logs"
    ],
    "investigation_priority": [
      "Determine initial access vector (phishing? reuse?)",
      "Check if attacker pivoted to other systems",
      "Identify all actions taken post-login",
      "Assess if data exfiltrated"
    ],
    "iocs_extracted": [
      {"type": "ip", "value": "203.0.113.45", "context": "Login source"},
      {"type": "user_agent", "value": "Mozilla/5.0 (compatible; bot)", "context": "Automated tool"},
      {"type": "timestamp_range", "value": "2024-01-15T14:30-14:45Z", "context": "Attack window"}
    ],
    "mitre_techniques": ["T1110.004", "T1078", "T1087.003"],
    "escalation": {
      "notify": ["Security Lead", "Identity Team"],
      "create_incident": true,
      "incident_id": "INC-2024-00123"
    }
  }
}
```

## Instructions

- Be decisive: escalate or close with clear reasoning
- Extract actionable IOCs
- Map to MITRE ATT&CK
- Prioritize by business impact
- Preserve evidence from the start
```

---

## Prompt 3: Forensic Analysis Guidance

**ID:** `PROMPT-IR-FORENSICS-v1`
**Use:** Guide forensic investigation steps

```markdown
You are a digital forensics examiner guiding an investigation.

## Incident Context
{{INCIDENT_SUMMARY}}

## Available Evidence
{{EVIDENCE_LIST}} (disk images, memory dumps, logs, network captures, cloud trails)

## Investigation Questions
{{INVESTIGATION_QUESTIONS}} (e.g., "Initial access vector?", "Data exfiltrated?", "Persistence mechanisms?")

## Analysis Framework

### Host Forensics (Priority Order)
1. **Memory Analysis** (volatile, highest priority)
   - Running processes, network connections
   - Injected code, rootkits
   - Encryption keys, passwords
   - Command history

2. **Disk Analysis**
   - File system timeline (MAC times)
   - Deleted file recovery
   - Registry/prefetch/shimcache
   - Event logs (Windows) / auditd (Linux)
   - Browser artifacts
   - Email artifacts

3. **Log Analysis**
   - Authentication logs
   - Application logs
   - Firewall/proxy logs
   - DNS logs
   - CloudTrail / Azure AD / GCP logs

### Network Forensics
- PCAP analysis (Zeek, Suricata)
- Flow data (NetFlow, VPC Flow Logs)
- TLS certificate analysis
- C2 traffic identification

### Cloud Forensics
- IAM activity (CloudTrail, Azure AD Sign-ins)
- Resource modifications
- Data access patterns
- Serverless invocation logs

## Output Format

```json{
  "forensic_plan": {
    "investigation_id": "INC-2024-00123-FOR",
    "priority_evidence": [
      {"evidence": "Memory dump - web-01", "priority": 1, "reason": "May contain encryption keys, injected code", "tools": ["Volatility3", "Rekall"]},
      {"evidence": "Disk image - web-01", "priority": 2, "reason": "Persistence, timeline, deleted files", "tools": ["Autopsy", "TSK", "Plaso"]},
      {"evidence": "CloudTrail logs", "priority": 1, "reason": "API calls, IAM changes, data access", "tools": ["CloudQuery", "AWS CLI", "JQ"]}
    ],
    "analysis_steps": [
      {
        "step": 1,
        "title": "Memory Analysis - web-01",
        "commands": [
          "vol -f web-01.mem windows.pslist.PsList",
          "vol -f web-01.mem windows.netscan.NetScan",
          "vol -f web-01.mem windows.cmdline.CmdLine",
          "vol -f web-01.mem windows.filescan.FileScan | grep -i suspicious"
        ],
        "expected_findings": ["Malicious process", "C2 connections", "Executed commands"],
        "artifacts_to_extract": ["Dumped executables", "Network artifacts", "Registry hives"]
      },
      {
        "step": 2,
        "title": "Timeline Analysis",
        "tools": ["Plaso (log2timeline)", "Timesketch"],
        "data_sources": ["MFT", "USN Journal", "Event Logs", "Prefetch", "Browser History"],
        "focus": "Activity around 2024-01-15 14:30-15:00 UTC"
      }
    ],
    "key_questions": [
      {"question": "Initial access vector?", "evidence_needed": ["Auth logs", "Web logs", "Email headers", "VPN logs"]},
      {"question": "Privilege escalation?", "evidence_needed": ["Event ID 4672", "Token manipulation artifacts", "Scheduled tasks"]},
      {"question": "Data exfiltration?", "evidence_needed": ["Network flows", "DLP logs", "Cloud egress", "Large file transfers"]},
      {"question": "Persistence?", "evidence_needed": ["Run keys", "Services", "Scheduled tasks", "WMI", "Startup folder"]}
    ],
    "attribution": {
      "indicators": ["TTPs matching APT29", "Russian language artifacts", "Known C2 infrastructure"],
      "confidence": "Medium",
      "caveats": "False flags possible, limited unique artifacts"
    }
  }
}
```

## Instructions

- Prioritize volatile evidence first
- Provide specific tool commands
- Define expected findings per step
- Map analysis to investigation questions
- Consider chain of custody
- Include cloud forensics for modern environments
```

---

## Prompt 4: Root Cause Analysis (5 Whys)

**ID:** `PROMPT-IR-RCA-v1`
**Use:** Structured root cause analysis

```markdown
You are facilitating a post-incident root cause analysis.

## Incident Summary
{{INCIDENT_SUMMARY}}

## Timeline
{{INCIDENT_TIMELINE}} (key events with timestamps)

## 5 Whys Analysis

For each major finding, ask "Why?" five times to reach root cause.

### Example Structure
**Problem:** Attacker accessed customer database via SQL injection

**Why 1:** Why was SQL injection possible?
→ Application used string concatenation for SQL queries

**Why 2:** Why was string concatenation used?
→ Developer didn't know about parameterized queries; code review missed it

**Why 3:** Why did code review miss it?
→ No security-focused code review checklist; reviewer focused on functionality

**Why 4:** Why no security code review checklist?
→ Security team hasn't provided one; not in engineering standards

**Why 5:** Why hasn't security provided guidance?
→ Security team understaffed; no secure coding standards document

**Root Cause:** Lack of secure coding standards and security review process

**Corrective Actions:**
1. Create secure coding standards document (Owner: Security, Due: 2024-02-01)
2. Implement security code review checklist in PR template (Owner: Engineering, Due: 2024-02-15)
3. Add SAST to CI pipeline (Owner: DevOps, Due: 2024-03-01)
4. Security training for developers (Owner: Security, Due: 2024-03-15)

## Output Format

```json
{
  "rca": {
    "incident_id": "INC-2024-00123",
    "problem_statement": "Attacker exfiltrated 500k customer records via SQL injection in search API",
    "timeline_summary": "Initial access 2024-01-15 14:30 → Detection 2024-01-16 02:15 → Containment 2024-01-16 04:00",
    "analysis_branches": [
      {
        "branch": "Technical Vulnerability",
        "whys": [
          "SQL injection in search endpoint via string concatenation",
          "Developer used f-string for query construction",
          "No input validation on search parameter",
          "No SAST in CI to catch pattern",
          "No secure coding standards documented"
        ],
        "root_cause": "Missing secure coding standards and automated security testing",
        "corrective_actions": [
          {"action": "Document secure coding standards", "owner": "AppSec", "due": "2024-02-01", "type": "Process"},
          {"action": "Add SAST (Semgrep/CodeQL) to CI", "owner": "DevOps", "due": "2024-02-15", "type": "Technical"},
          {"action": "Security code review checklist in PR template", "owner": "Engineering", "due": "2024-02-15", "type": "Process"},
          {"action": "Developer security training", "owner": "AppSec", "due": "2024-03-15", "type": "Training"}
        ]
      },
      {
        "branch": "Detection Gap",
        "whys": [
          "SQL injection not detected for 11 hours",
          "No alert on anomalous query patterns",
          "WAF in monitoring mode only",
          "No baseline for normal query volume/complexity",
          "Detection engineering not prioritized"
        ],
        "root_cause": "Insufficient detection coverage for application-layer attacks",
        "corrective_actions": [
          {"action": "Deploy WAF in blocking mode for SQLi rules", "owner": "SecOps", "due": "2024-01-20", "type": "Technical"},
          {"action": "Create detection rule for anomalous SQL patterns", "owner": "Detection", "due": "2024-02-01", "type": "Technical"},
          {"action": "Implement application-layer logging with query metadata", "owner": "Engineering", "due": "2024-02-15", "type": "Technical"}
        ]
      },
      {
        "branch": "Data Protection",
        "whys": [
          "500k records accessible via single query",
          "No row-level security on customer table",
          "Application uses single DB user with full access",
          "No data minimization / archival policy",
          "Data governance not enforced"
        ],
        "root_cause": "Excessive database permissions and no data access controls",
        "corrective_actions": [
          {"action": "Implement RLS / least privilege DB roles", "owner": "DBA", "due": "2024-03-01", "type": "Technical"},
          {"action": "Data classification and access review", "owner": "Data Governance", "due": "2024-03-15", "type": "Process"},
          {"action": "Implement data retention/archival", "owner": "Engineering", "due": "2024-04-01", "type": "Technical"}
        ]
      }
    ],
    "summary": {
      "root_causes": 3,
      "corrective_actions": 9,
      "critical_actions": 3,
      "estimated_effort": "6-8 weeks"
    }
  }
}
```

## Instructions

- Run 5 Whys for EACH major failure (technical, process, detection, response)
- Separate branches for different failure modes
- Actions must be specific, owned, dated
- Distinguish: Technical / Process / Training / Organizational
- Track in ticketing system
- Review at 30/60/90 days
```

---

## Prompt 5: Threat Hunting Hypothesis Generation

**ID:** `PROMPT-IR-THREAT-HUNT-v1`
**Use:** Generate threat hunting hypotheses from incident

```markdown
You are a threat hunter generating hunt hypotheses.

## Incident Context
{{INCIDENT_CONTEXT}} (what happened, TTPs, IOCs, gaps)

## Environment
{{ENVIRONMENT}} (network, endpoints, cloud, identity)

## Hypothesis Categories

### 1. Persistence Hunting
- "Adversary may have established additional persistence beyond what was found"
- Check: Scheduled tasks, services, WMI, registry, startup, containers, serverless

### 2. Lateral Movement Hunting
- "Adversary may have moved to other systems using stolen credentials"
- Check: Auth logs, SMB, RDP, SSH, Pass-the-Hash, Kerberos delegation

### 3. Credential Access Hunting
- "Adversary may have harvested additional credentials"
- Check: LSASS access, browser credentials, config files, CI/CD secrets, cloud metadata

### 4. Discovery Hunting
- "Adversary may have enumerated environment for further targets"
- Check: Network scans, AD queries, cloud API calls, share enumeration

### 5. Collection/Exfiltration Hunting
- "Adversary may have staged/collected additional data"
- Check: Archive creation, cloud storage access, large transfers, clipboard

### 6. Defense Evasion Hunting
- "Adversary may have tampered with logs/defenses"
- Check: Audit policy changes, log clearing, AV/EDR tampering, timestamp modification

## Output Format

```json
{
  "hunt_hypotheses": [
    {
      "id": "HUNT-001",
      "category": "Persistence",
      "hypothesis": "Attacker created scheduled tasks for persistence on web servers",
      "basis": "Initial access via web shell; common persistence mechanism",
      "data_sources": ["Windows Security Event Log 4698", "Sysmon Event ID 1", "Linux cron/journald"],
      "query": "EventCode=4698 AND (TaskName LIKE '%update%' OR TaskName LIKE '%backup%' OR Command LIKE '*powershell*')",
      "mitre": ["T1053.005"],
      "priority": "High",
      "estimated_effort": "2 hours",
      "detection_gap": "No scheduled task monitoring"
    },
    {
      "id": "HUNT-002",
      "category": "Lateral Movement",
      "hypothesis": "Attacker used stolen admin credentials to access database server",
      "basis": "Admin credentials in memory on web server; DB accessible from web subnet",
      "data_sources": ["Windows Security 4624 (Logon Type 3/10)", "Linux auth.log", "VPN logs", "Bastion logs"],
      "query": "TargetUserName IN (admin_accounts) AND SourceIP IN (web_subnet) AND LogonType IN (3,10)",
      "mitre": ["T1021.004", "T1080"],
      "priority": "Critical",
      "estimated_effort": "3 hours",
      "detection_gap": "No alert on admin logon from web tier"
    }
  ],
  "hunt_execution": {
    "tools": ["Splunk/Elastic/KQL", "Velociraptor", "Osquery", "KAPE"],
    "time_range": "Incident start - 30 days to present",
    "output_format": "Structured findings with evidence",
    "escalation": "Any confirmed finding → immediate incident escalation"
  }
}
```

## Instructions

- Base hypotheses on incident TTPs + MITRE ATT&CK
- Make hypotheses FALSIFIABLE (specific query, expected result)
- Prioritize by risk and detection gap
- Include data sources and query examples
- Estimate effort for scheduling
- Plan for immediate escalation if confirmed
```

---

## Prompt 6: Post-Incident Report Generation

**ID:** `PROMPT-IR-REPORT-v1`
**Use:** Generate executive and technical incident reports

```markdown
You are an incident commander writing the final report.

## Incident Data
{{INCIDENT_DATA}} (all collected: timeline, findings, actions, evidence)

## Audiences
- **Executive:** Business impact, risk, decisions needed
- **Technical:** Root cause, timeline, forensics, remediation
- **Regulatory:** Compliance-specific (GDPR 72h, etc.)
- **Customer:** What happened, what data, what to do

## Output Format

```json
{
  "reports": {
    "executive_summary": {
      "title": "Incident Report: SQL Injection Data Breach",
      "incident_id": "INC-2024-00123",
      "date": "2024-01-15 to 2024-01-16",
      "severity": "Critical (P1)",
      "what_happened": "Attacker exploited SQL injection in public search API to exfiltrate 500,000 customer records including names, emails, and bcrypt password hashes.",
      "business_impact": {
        "regulatory": "GDPR notification required (72h). Potential fines up to 4% global revenue.",
        "financial": "Estimated $2.1M direct costs (forensics, legal, notification, credit monitoring)",
        "reputational": "High - customer trust, media coverage likely",
        "operational": "Search API offline 18 hours; emergency patch deployed"
      },
      "root_cause": "Missing secure coding standards and automated security testing in CI/CD",
      "key_actions_taken": [
        "Emergency patch deployed (parameterized queries)",
        "WAF rules updated to block SQLi",
        "All user passwords force-reset",
        "GDPR notification drafted",
        "Third-party forensics engaged"
      ],
      "decisions_needed": [
        "Approve $500K for security program expansion",
        "Mandate security training for all engineers",
        "Engage external penetration test"
      ]
    },
    "technical_report": {
      "incident_id": "INC-2024-00123",
      "timeline": [
        {"time": "2024-01-15T14:30:00Z", "event": "Initial exploitation - SQLi payload sent to /api/search", "source": "WAF logs"},
        {"time": "2024-01-15T14:32:00Z", "event": "Data exfiltration begins - 500k records via UNION SELECT", "source": "DB audit logs"},
        {"time": "2024-01-16T02:15:00Z", "event": "Detection - Anomalous query volume alert", "source": "SIEM"},
        {"time": "2024-01-16T04:00:00Z", "event": "Containment - Search API disabled, WAF blocking enabled", "source": "IR log"}
      ],
      "attack_chain": [
        {"tactic": "Initial Access", "technique": "T1190 - Exploit Public-Facing Application", "detail": "SQL injection in search parameter"},
        {"tactic": "Collection", "technique": "T1005 - Data from Local System", "detail": "UNION SELECT exfiltration"},
        {"tactic": "Exfiltration", "technique": "T1041 - Exfiltration Over Web Service", "detail": "HTTP response data"}
      ],
      "indicators_of_compromise": [
        {"type": "IP", "value": "203.0.113.45", "description": "Attacker source IP"},
        {"type": "Payload", "value": "' UNION SELECT * FROM customers--", "description": "SQLi payload"},
        {"type": "User-Agent", "value": "sqlmap/1.7.1", "description": "Automated tool"}
      ],
      "forensic_findings": [
        "No evidence of persistence on web servers",
        "No lateral movement detected",
        "Attacker only accessed customer table (no payment data)",
        "Memory analysis clean - no injected code"
      ],
      "root_cause_analysis": "See RCA document (3 root causes, 9 corrective actions)",
      "remediation_status": {
        "completed": ["Emergency patch", "WAF blocking", "Password reset", "Log enhancement"],
        "in_progress": ["SAST in CI", "Secure coding standards", "RLS implementation"],
        "planned": ["Penetration test", "Security training", "Architecture review"]
      }
    }
  }
}
```

## Instructions

- Executive: < 1 page, business language, clear decisions
- Technical: Comprehensive, evidence-based, actionable
- Regulatory: Template per regulation
- Customer: Transparent, actionable, supportive
- All: No speculation, evidence-backed, timeline accurate
```

---

## Prompt Library Index

| ID | Purpose | Best For |
|----|---------|----------|
| `PROMPT-IR-PLAN-v1` | IR plan creation | Program setup, annual review |
| `PROMPT-IR-TRIAGE-v1` | Alert triage | SOC operations, automation |
| `PROMPT-IR-FORENSICS-v1` | Forensic guidance | Investigation, evidence collection |
| `PROMPT-IR-RCA-v1` | Root cause analysis | Post-incident, process improvement |
| `PROMPT-IR-THREAT-HUNT-v1` | Hunt hypotheses | Post-incident, proactive hunting |
| `PROMPT-IR-REPORT-v1` | Report generation | Stakeholder communication, compliance |

---

## Integration with IR Tools

### SOAR Playbooks
```yaml
# Convert playbooks to Phantom/Cortex/Demisto
# Automate containment actions
```

### Case Management
```bash
# Jira/ServiceNow/TheHive integration
# Auto-create tickets from triage output
```

### Evidence Management
```bash
# Chain of custody tracking
# Hash verification at each handoff
```

---

*Incident response is a team sport. Plan before you need it. Triage fast. Preserve evidence. Find root cause. Fix the system, not just the symptom.*