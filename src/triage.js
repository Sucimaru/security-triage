// Pure triage logic: finding -> Jira priority / labels / estimate.
// No Forge imports here, so it can be unit-tested with plain `node --test`.

// CVSS v3.1 severity bands (FIRST.org)
export function severityFromCvss(cvss) {
  if (cvss == null || Number.isNaN(Number(cvss))) return 'Unknown';
  const s = Number(cvss);
  if (s <= 0) return 'None';
  if (s < 4.0) return 'Low';
  if (s < 7.0) return 'Medium';
  if (s < 9.0) return 'High';
  return 'Critical';
}

// Severity -> Jira priority + default labels + rough estimate (story points)
const SEVERITY_MAP = {
  Critical: { priority: 'Highest', labels: ['security', 'critical'], estimate: 8 },
  High: { priority: 'High', labels: ['security', 'high'], estimate: 5 },
  Medium: { priority: 'Medium', labels: ['security', 'medium'], estimate: 3 },
  Low: { priority: 'Low', labels: ['security', 'low'], estimate: 2 },
  None: { priority: 'Lowest', labels: ['security', 'info'], estimate: 1 },
  Unknown: { priority: 'Medium', labels: ['security', 'needs-triage'], estimate: 3 },
};

// CWE -> likely owning area, used for assignee suggestion + component label.
const CWE_AREAS = {
  79: 'frontend', // XSS
  89: 'backend', // SQL injection
  78: 'backend', // OS command injection
  22: 'backend', // Path traversal
  352: 'frontend', // CSRF
  434: 'backend', // Unrestricted file upload
  862: 'backend', // Missing authorization
  863: 'backend', // Incorrect authorization
  798: 'platform', // Hard-coded credentials
  502: 'backend', // Deserialization of untrusted data
  918: 'backend', // SSRF
  20: 'backend', // Improper input validation
  200: 'platform', // Exposure of sensitive information
  295: 'platform', // Improper certificate validation
  347: 'platform', // Improper verification of cryptographic signature
};

// Normalize a CWE input to its numeric id: 89, "89", "CWE-89",
// " cwe-89 " all become 89. Anything unparseable becomes null.
export function normalizeCweId(cweId) {
  if (cweId == null) return null;
  const s = String(cweId).trim().replace(/^cwe-/i, '');
  if (s === '' || Number.isNaN(Number(s))) return null;
  return Number(s);
}

export function areaFromCwe(cweId) {
  const id = normalizeCweId(cweId);
  if (id == null) return 'security';
  return CWE_AREAS[id] || 'security';
}

export function cweLabel(cweId) {
  const id = normalizeCweId(cweId);
  return id == null ? null : `CWE-${id}`;
}

export function cveLabel(cveId) {
  return cveId ? String(cveId).toUpperCase() : null;
}

// Full triage of one finding object:
// { title, description, cvss?, severity?, cwe?, cve?, scanner?, component?, url? }
export function triageFinding(finding = {}) {
  const severity = finding.severity || severityFromCvss(finding.cvss);
  const base = SEVERITY_MAP[severity] || SEVERITY_MAP.Unknown;
  const area = areaFromCwe(finding.cwe);
  const labels = [...base.labels, area];
  const cwe = cweLabel(finding.cwe);
  const cve = cveLabel(finding.cve);
  if (cwe) labels.push(cwe.toLowerCase());
  if (cve) labels.push(cve.toLowerCase());
  if (finding.scanner) labels.push(`scanner:${String(finding.scanner).toLowerCase().replace(/\s+/g, '-')}`);

  return {
    severity,
    priority: base.priority,
    labels: [...new Set(labels)],
    estimate: base.estimate,
    area,
    summary: `[${severity}] ${finding.title || 'Security finding'}`,
    // JQL fragment used to find similar open issues before creating a new one
    similarJql: cwe
      ? `project = CURRENT AND labels = "${cwe.toLowerCase()}" AND status NOT IN (Done, Closed, Resolved)`
      : `project = CURRENT AND labels = security AND status NOT IN (Done, Closed, Resolved)`,
  };
}

// Build the Jira issue body (ADF) for a triaged finding.
export function issueDescriptionAdf(finding, triage) {
  const rows = [
    ['Severity', triage.severity],
    ['CVSS', finding.cvss != null ? String(finding.cvss) : 'n/a'],
    ['CWE', cweLabel(finding.cwe) || 'n/a'],
    ['CVE', finding.cve || 'n/a'],
    ['Scanner', finding.scanner || 'manual'],
    ['Area', triage.area],
    ['Source', finding.url || 'n/a'],
  ];
  return {
    type: 'doc',
    version: 1,
    content: [
      { type: 'paragraph', content: [{ type: 'text', text: finding.description || finding.title || 'Security finding reported via Security Triage.' }] },
      {
        type: 'table',
        content: rows.map(([k, v]) => ({
          type: 'tableRow',
          content: [
            { type: 'tableCell', content: [{ type: 'paragraph', content: [{ type: 'text', text: k, marks: [{ type: 'strong' }] }] }] },
            { type: 'tableCell', content: [{ type: 'paragraph', content: [{ type: 'text', text: v }] }] },
          ],
        })),
      },
    ],
  };
}
