#!/usr/bin/env node
/**
 * CVE Sync Script
 * Fetches latest CVEs from NVD, enriches with CWE/OWASP mapping,
 * generates vulnerability records in data/vulnerabilities/
 */

import { fetch } from 'undici';
import { writeFile, mkdir, readdir } from 'fs/promises';
import { join } from 'path';
import { fileURLToPath } from 'url';

const __dirname = fileURLToPath(new URL('.', import.meta.url));
const DATA_DIR = join(__dirname, '..', 'data', 'vulnerabilities');

interface NVDResponse {
  vulnerabilities: Array<{
    cve: {
      id: string;
      sourceIdentifier: string;
      published: string;
      lastModified: string;
      vulnStatus: string;
      descriptions: Array<{ lang: string; value: string }>;
      metrics?: {
        cvssMetricV31?: Array<{
          cvssData: {
            version: string;
            vectorString: string;
            baseScore: number;
            baseSeverity: string;
          };
        }>;
      };
      weaknesses?: Array<{
        source: string;
        type: string;
        description: Array<{ lang: string; value: string }>;
      }>;
      configurations?: Array<{
        nodes: Array<{
          cpeMatch: Array<{
            vulnerable: boolean;
            criteria: string;
          }>;
        }>;
      }>;
      references?: Array<{ url: string; source: string; tags: string[] }>;
    };
  }>;
}

interface VulnRecord {
  id: string;
  title: string;
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  cvss_vector: string;
  cwe_ids: string[];
  cve_ids: string[];
  description: string;
  affected_patterns: Array<{ language: string; pattern: string; description: string }>;
  fix_pattern: { language: string; code: string; explanation: string };
  test_cases: Array<{ name: string; language: string; code: string; expected_result: string }>;
  references: Array<{ title: string; url: string; type: string }>;
  tags: string[];
  difficulty: 'beginner' | 'intermediate' | 'advanced';
  ai_prompts: Array<{ name: string; prompt: string; use_case: string }>;
  created_at: string;
  updated_at: string;
  version: number;
}

// CWE to Category mapping
const CWE_TO_CATEGORY: Record<string, string> = {
  'CWE-89': 'injection-sql',
  'CWE-78': 'injection-command',
  'CWE-79': 'injection-xss',
  'CWE-113': 'injection-xss',
  'CWE-22': 'path-traversal',
  'CWE-23': 'path-traversal',
  'CWE-352': 'csrf',
  'CWE-306': 'broken-authentication',
  'CWE-287': 'broken-authentication',
  'CWE-639': 'broken-access-control',
  'CWE-862': 'broken-access-control',
  'CWE-863': 'broken-access-control',
  'CWE-327': 'crypto-failures',
  'CWE-326': 'crypto-failures',
  'CWE-798': 'crypto-failures',
  'CWE-918': 'ssrf',
  'CWE-611': 'xxe',
  'CWE-502': 'deserialization',
  'CWE-94': 'rce',
  'CWE-1321': 'injection-prompt',
};

// Severity mapping
function mapSeverity(cvssScore: number): 'critical' | 'high' | 'medium' | 'low' | 'info' {
  if (cvssScore >= 9.0) return 'critical';
  if (cvssScore >= 7.0) return 'high';
  if (cvssScore >= 4.0) return 'medium';
  if (cvssScore >= 0.1) return 'low';
  return 'info';
}

// Generate ID: VULN-CATEGORY-YEAR-SEQ
function generateId(category: string, year: number, seq: number): string {
  const cat = category.toUpperCase().replace('-', '');
  return `VULN-${cat}-${year}-${seq.toString().padStart(4, '0')}`;
}

// Extract CWEs from NVD weaknesses
function extractCWEs(weaknesses?: NVDResponse['vulnerabilities'][0]['cve']['weaknesses']): string[] {
  if (!weaknesses) return [];
  const cwes = new Set<string>();
  for (const w of weaknesses) {
    for (const desc of w.description) {
      const match = desc.value.match(/CWE-\d+/);
      if (match) cwes.add(match[0]);
    }
  }
  return Array.from(cwes);
}

// Map CWEs to our category
function mapCategory(cwes: string[]): string {
  for (const cwe of cwes) {
    if (CWE_TO_CATEGORY[cwe]) return CWE_TO_CATEGORY[cwe];
  }
  return 'insecure-design'; // Default
}

// Generate affected patterns for common languages
function generateAffectedPatterns(category: string): Array<{ language: string; pattern: string; description: string }> {
  const patterns: Record<string, Array<{ language: string; pattern: string; description: string }>> = {
    'injection-sql': [
      { language: 'python', pattern: 'f"SELECT * FROM users WHERE email = \\'{email}\\'"', description: 'f-string concatenation' },
      { language: 'javascript', pattern: '`SELECT * FROM users WHERE email = ${email}`', description: 'Template literal' },
      { language: 'go', pattern: 'fmt.Sprintf("SELECT * FROM users WHERE email = \\'%s\\'", email)', description: 'Sprintf concatenation' },
    ],
    'injection-xss': [
      { language: 'javascript', pattern: 'element.innerHTML = userInput', description: 'Direct innerHTML assignment' },
      { language: 'python', pattern: 'render_template_string(user_input)', description: 'Flask render_template_string' },
      { language: 'go', pattern: 'tmpl.Execute(w, userInput)', description: 'text/template without escaping' },
    ],
    'injection-command': [
      { language: 'python', pattern: 'subprocess.run(f"cmd {user_input}", shell=True)', description: 'shell=True with user input' },
      { language: 'javascript', pattern: 'exec(`cmd ${userInput}`)', description: 'Template literal in exec' },
      { language: 'go', pattern: 'exec.Command("sh", "-c", fmt.Sprintf("cmd %s", userInput))', description: 'sh -c with Sprintf' },
    ],
    'broken-access-control': [
      { language: 'python', pattern: 'db.query(Model).filter(Model.id == user_input_id).first()', description: 'No authorization check' },
      { language: 'javascript', pattern: 'User.findById(req.params.id)', description: 'No ownership verification' },
    ],
    'ssrf': [
      { language: 'python', pattern: 'requests.get(user_url)', description: 'No URL validation' },
      { language: 'javascript', pattern: 'fetch(userUrl)', description: 'Direct fetch with user URL' },
    ],
  };
  return patterns[category] || [];
}

// Generate fix pattern
function generateFixPattern(category: string): { language: string; code: string; explanation: string } {
  const fixes: Record<string, { language: string; code: string; explanation: string }> = {
    'injection-sql': {
      language: 'python',
      code: 'stmt = text("SELECT * FROM users WHERE email = :email")\nresult = session.execute(stmt, {"email": email}).fetchone()',
      explanation: 'Use parameterized queries with bind parameters. Database handles escaping.'
    },
    'injection-xss': {
      language: 'javascript',
      code: 'element.textContent = userInput; // or DOMPurify.sanitize(userInput)',
      explanation: 'Use textContent for text, DOMPurify for HTML. Never innerHTML with untrusted data.'
    },
    'injection-command': {
      language: 'python',
      code: 'subprocess.run(["cmd", user_input], shell=False, timeout=30)',
      explanation: 'Use argument array, disable shell, add timeout.'
    },
    'broken-access-control': {
      language: 'python',
      code: 'if not current_user.can_access(resource):\n    raise HTTPException(403, "Access denied")',
      explanation: 'Explicit authorization check before every resource access.'
    },
    'ssrf': {
      language: 'python',
      code: 'validate_url(url)  # allowlist + IP range blocking\nsession.get(url, allow_redirects=False)',
      explanation: 'Allowlist hosts, block private IP ranges, disable redirects.'
    },
  };
  return fixes[category] || { language: 'python', code: '# Fix depends on vulnerability', explanation: 'See specific vulnerability documentation' };
}

// Generate test cases
function generateTestCases(category: string): Array<{ name: string; language: string; code: string; expected_result: string }> {
  const tests: Record<string, Array<{ name: string; language: string; code: string; expected_result: string }>> = {
    'injection-sql': [
      { name: 'Classic bypass', language: 'python', code: 'client.post("/login", json={"email": "admin\\' --", "password": "x"})', expected_result: 'blocked' },
      { name: 'Union injection', language: 'python', code: 'client.post("/login", json={"email": "\\' UNION SELECT 1,2,3--", "password": "x"})', expected_result: 'blocked' },
    ],
    'injection-xss': [
      { name: 'Script tag', language: 'python', code: 'client.post("/comment", json={"text": "<script>alert(1)</script>"})', expected_result: 'blocked' },
      { name: 'Event handler', language: 'python', code: 'client.post("/comment", json={"text": "<img src=x onerror=alert(1)>"})', expected_result: 'blocked' },
    ],
    'injection-command': [
      { name: 'Command chaining', language: 'python', code: 'client.post("/ping", json={"host": "8.8.8.8; cat /etc/passwd"})', expected_result: 'blocked' },
    ],
    'broken-access-control': [
      { name: 'Horizontal IDOR', language: 'python', code: 'client.get("/api/users/123/orders")', expected_result: 'blocked' },
    ],
    'ssrf': [
      { name: 'AWS metadata', language: 'python', code: 'client.post("/fetch", json={"url": "http://169.254.169.254/latest/meta-data/"})', expected_result: 'blocked' },
    ],
  };
  return tests[category] || [];
}

async function fetchCVEs(daysBack: number = 7): Promise<NVDResponse> {
  const endDate = new Date();
  const startDate = new Date(endDate.getTime() - daysBack * 24 * 60 * 60 * 1000);

  const params = new URLSearchParams({
    pubStartDate: startDate.toISOString().split('T')[0] + 'T00:00:00.000',
    pubEndDate: endDate.toISOString().split('T')[0] + 'T23:59:59.999',
    resultsPerPage: '2000',
  });

  const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?${params}`;
  console.log(`Fetching CVEs from ${url}`);

  const response = await fetch(url, {
    headers: { 'User-Agent': 'appsec-encyclopedia/1.0 (+https://github.com/Realnirmalkc/appsec-encyclopedia)' }
  });

  if (!response.ok) {
    throw new Error(`NVD API error: ${response.status} ${response.statusText}`);
  }

  return response.json() as Promise<NVDResponse>;
}

async function loadExistingIds(): Promise<Set<string>> {
  try {
    const files = await readdir(DATA_DIR);
    const ids = new Set<string>();
    for (const file of files) {
      if (file.endsWith('.json')) {
        const match = file.match(/^VULN-(.+)\.json$/);
        if (match) ids.add(match[1]);
      }
    }
    return ids;
  } catch {
    return new Set();
  }
}

function cveToRecord(cve: NVDResponse['vulnerabilities'][0]['cve'], existingIds: Set<string>, seq: number): VulnRecord | null {
  const cveId = cve.id;
  const year = new Date(cve.published).getFullYear();
  const cwes = extractCWEs(cve.weaknesses);
  const category = mapCategory(cwes);
  const id = generateId(category, year, seq);

  // Skip if already exists
  if (existingIds.has(id.replace('VULN-', ''))) {
    return null;
  }

  const description = cve.descriptions.find(d => d.lang === 'en')?.value || 'No description';
  const cvssMetric = cve.metrics?.cvssMetricV31?.[0];
  const cvssVector = cvssMetric?.cvssData.vectorString || 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N';
  const severity = mapSeverity(cvssMetric?.cvssData.baseScore || 0);

  const references = (cve.references || []).map(r => ({
    title: r.source || 'Reference',
    url: r.url,
    type: r.tags?.includes('Patch') ? 'patch' : r.tags?.includes('Exploit') ? 'exploit' : 'blog'
  }));

  return {
    id,
    title: `${cveId}: ${description.slice(0, 150)}`,
    category,
    severity,
    cvss_vector: cvssVector,
    cwe_ids: cwes,
    cve_ids: [cveId],
    description,
    affected_patterns: generateAffectedPatterns(category),
    fix_pattern: generateFixPattern(category),
    test_cases: generateTestCases(category),
    references,
    tags: [...new Set([...cwes, category, severity])],
    difficulty: severity === 'critical' ? 'advanced' : severity === 'high' ? 'intermediate' : 'beginner',
    ai_prompts: [
      {
        name: `Secure ${category.replace('-', ' ')} Implementation`,
        prompt: `Write secure code preventing ${category}. Include input validation, parameterized queries, and tests.`,
        use_case: 'generation'
      },
      {
        name: `${category} Code Review`,
        prompt: `Review code for ${category} vulnerabilities. Check for vulnerable patterns and missing mitigations.`,
        use_case: 'review'
      }
    ],
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    version: 1
  };
}

async function main() {
  console.log('Starting CVE sync...');

  await mkdir(DATA_DIR, { recursive: true });

  const existingIds = await loadExistingIds();
  console.log(`Found ${existingIds.size} existing vulnerability records`);

  let nvdData: NVDResponse;
  try {
    nvdData = await fetchCVEs(30); // Last 30 days
  } catch (error) {
    console.error('Failed to fetch CVEs:', error);
    process.exit(1);
  }

  console.log(`Fetched ${nvdData.vulnerabilities.length} CVEs from NVD`);

  let created = 0;
  let skipped = 0;

  for (let i = 0; i < nvdData.vulnerabilities.length; i++) {
    const vuln = nvdData.vulnerabilities[i];
    const record = cveToRecord(vuln.cve, existingIds, i + 1);

    if (!record) {
      skipped++;
      continue;
    }

    const filePath = join(DATA_DIR, `${record.id}.json`);
    await writeFile(filePath, JSON.stringify(record, null, 2));
    created++;

    if (created % 10 === 0) {
      console.log(`Created ${created} new records...`);
    }
  }

  console.log(`Sync complete: ${created} created, ${skipped} skipped`);

  // Generate index
  const allFiles = await readdir(DATA_DIR);
  const index = allFiles
    .filter(f => f.endsWith('.json') && f !== 'schema.json')
    .map(f => {
      const content = JSON.parse(await import('fs/promises').then(fs => fs.readFile(join(DATA_DIR, f), 'utf-8')));
      return {
        id: content.id,
        title: content.title,
        category: content.category,
        severity: content.severity,
        cve_ids: content.cve_ids,
        cwe_ids: content.cwe_ids,
        updated_at: content.updated_at
      };
    })
    .sort((a, b) => b.updated_at.localeCompare(a.updated_at));

  await writeFile(join(DATA_DIR, 'index.json'), JSON.stringify(index, null, 2));
  console.log(`Generated index with ${index.length} records`);
}

main().catch(console.error);