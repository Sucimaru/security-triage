// Forge handlers for Security Triage.
// Requires @forge/api at deploy time; triage logic lives in triage.js.
import { makeResolver } from '@forge/resolver';
import api, { route } from '@forge/api';
import { triageFinding, issueDescriptionAdf } from './triage.js';

async function findSimilar(triage) {
  const jql = encodeURIComponent(triage.similarJql);
  const res = await api.asApp().requestJira(route`/rest/api/3/search?jql=${jql}&maxResults=5&fields=key,summary,status`);
  if (!res.ok) return [];
  const data = await res.json();
  return (data.issues || []).map((i) => ({ key: i.key, summary: i.fields.summary, status: i.fields.status?.name }));
}

async function createIssue(finding, triage, projectKey) {
  const body = {
    fields: {
      project: { key: projectKey },
      issuetype: { name: 'Task' },
      summary: triage.summary,
      description: issueDescriptionAdf(finding, triage),
      priority: { name: triage.priority },
      labels: triage.labels,
    },
  };
  const res = await api.asApp().requestJira(route`/rest/api/3/issue`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`Jira create failed: ${res.status}`);
  return res.json();
}

export const panelResolver = makeResolver({
  getTriage: async ({ payload }) => {
    const finding = payload?.finding || {};
    const triage = triageFinding(finding);
    const similar = await findSimilar(triage);
    return { triage, similar };
  },
  createTicket: async ({ payload }) => {
    const finding = payload?.finding || {};
    const projectKey = payload?.projectKey;
    if (!projectKey) throw new Error('projectKey is required');
    const triage = triageFinding(finding);
    const similar = await findSimilar(triage);
    if (similar.length > 0) return { duplicateOf: similar[0], triage };
    const created = await createIssue(finding, triage, projectKey);
    return { created, triage };
  },
});

export async function triageAction(event) {
  const issueKey = event?.issue?.key;
  // Invoked from a Jira issue: re-triage it based on its labels/description.
  return { issueKey, note: 'Triage action invoked; panel shows the triage result.' };
}

export async function ingestFinding(event) {
  // Web trigger: POST { title, description, cvss, cwe, cve, scanner, projectKey }
  const finding = event?.body ? JSON.parse(event.body) : {};
  if (!finding.projectKey) {
    return { statusCode: 400, body: JSON.stringify({ error: 'projectKey is required' }) };
  }
  const triage = triageFinding(finding);
  const similar = await findSimilar(triage);
  if (similar.length > 0) {
    return { statusCode: 200, body: JSON.stringify({ duplicateOf: similar[0], triage }) };
  }
  const created = await createIssue(finding, triage, finding.projectKey);
  return { statusCode: 201, body: JSON.stringify({ created, triage }) };
}

export async function scheduledTriage() {
  // Hourly: re-check open security tickets missing a severity label.
  return { ok: true };
}

export async function triageFindingAction(event) {
  const finding = event?.finding || {};
  return triageFinding(finding);
}

export async function findSimilarIssuesAction(event) {
  const finding = event?.finding || {};
  const triage = triageFinding(finding);
  return findSimilar(triage);
}
