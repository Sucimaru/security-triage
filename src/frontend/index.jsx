// Security Triage — UI Kit panel (Forge).
// Calls the backend resolver (getTriage / createTicket) defined in src/index.js.
import React, { useState } from 'react';
import ForgeReconciler, {
  Text,
  Heading,
  Button,
  Textfield,
  Stack,
  SectionMessage,
  Label,
  useProductContext,
} from '@forge/react';
import { invoke } from '@forge/bridge';

// @forge/react Textfield onChange passes a FormEvent (current docs);
// UI Kit 2 beta passed the value directly. Accept both.
const fieldValue = (e) => (typeof e === 'string' ? e : e?.target?.value ?? '');

const App = () => {
  const context = useProductContext();
  const issueKey = context?.extension?.issue?.key || '';
  const [title, setTitle] = useState('');
  const [cvss, setCvss] = useState('');
  const [cwe, setCwe] = useState('');
  const [projectKey, setProjectKey] = useState('');
  const [result, setResult] = useState(null);
  const [created, setCreated] = useState(null);
  const [error, setError] = useState(null);

  const finding = { title, cvss: cvss ? parseFloat(cvss) : null, cwe: cwe || null };

  const onTriase = async () => {
    setError(null);
    setCreated(null);
    try {
      const res = await invoke('getTriage', { finding });
      setResult(res);
    } catch (e) {
      setError(`Gagal triase: ${e.message}`);
    }
  };

  const onCreate = async () => {
    setError(null);
    if (!projectKey) {
      setError('Isi Project Key dulu (mis. SEC).');
      return;
    }
    try {
      const res = await invoke('createTicket', { finding, projectKey });
      if (res.duplicateOf) {
        setResult(res);
        setCreated(null);
      } else {
        setCreated(res.created);
        setResult(res);
      }
    } catch (e) {
      setError(`Gagal buat tiket: ${e.message}`);
    }
  };

  return (
    <Stack space="space.200">
      <Heading as="h3">Security Triage</Heading>
      {issueKey ? <Text>Issue: {issueKey}</Text> : null}
      <Label labelFor="finding-title">Judul temuan</Label>
      <Textfield id="finding-title" value={title} onChange={(e) => setTitle(fieldValue(e))} />
      <Label labelFor="finding-cvss">CVSS (0–10)</Label>
      <Textfield id="finding-cvss" value={cvss} onChange={(e) => setCvss(fieldValue(e))} />
      <Label labelFor="finding-cwe">CWE (mis. CWE-89)</Label>
      <Textfield id="finding-cwe" value={cwe} onChange={(e) => setCwe(fieldValue(e))} />
      <Label labelFor="finding-project">Project Key Jira</Label>
      <Textfield id="finding-project" value={projectKey} onChange={(e) => setProjectKey(fieldValue(e))} />
      <Button onClick={onTriase}>Triase temuan</Button>
      <Button onClick={onCreate} appearance="primary">Buat tiket Jira</Button>
      {error ? <SectionMessage title="Error" appearance="error"><Text>{error}</Text></SectionMessage> : null}
      {result?.triage ? (
        <Stack space="space.100">
          <Text>Severity: {result.triage.severity} — Prioritas: {result.triage.priority}</Text>
          <Text>Label: {(result.triage.labels || []).join(', ')}</Text>
          {result.triage.estimate ? <Text>Estimasi: {result.triage.estimate} story points</Text> : null}
          {result.duplicateOf ? (
            <SectionMessage title="Kemungkinan duplikat" appearance="warning">
              <Text>Serupa dengan {result.duplicateOf.key}: {result.duplicateOf.summary}</Text>
            </SectionMessage>
          ) : null}
          {result.similar && result.similar.length > 0 ? (
            <Text>Issue serupa: {result.similar.map((s) => s.key).join(', ')}</Text>
          ) : null}
        </Stack>
      ) : null}
      {created ? (
        <SectionMessage title="Tiket dibuat" appearance="success">
          <Text>{created.key} — {created.fields?.summary || ''}</Text>
        </SectionMessage>
      ) : null}
    </Stack>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
