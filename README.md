# Security Triage, Codegeist 2026 (Forge app for Jira)

Security Triage turns a security finding into a triaged Jira ticket in one click. Open any issue, enter the finding with its CVSS score and CWE, and the app returns severity, Jira priority, a story point estimate, and labels. It checks for similar open issues first, so the same finding is never filed twice. One more click creates the ticket, fully labelled.

Findings can also arrive automatically through a webhook, so scanners can file them without a human in the loop. A Rovo agent, "Security Triage", does the same triage from Rovo Chat using two reusable actions: `triage-finding` and `find-similar-issues`.

## Links

- Devpost submission: https://devpost.com/software/security-triage
- Demo video (1:17, real app, real ticket): https://youtu.be/5eeC__GSO-8
- Privacy policy: [PRIVACY.md](PRIVACY.md). The app stores no personal data outside Jira.

Category: Software Teams. Bonus claimed: Best Rovo Agents. This app has no MCP module and does not claim the MCP bonus.

## Try it

The production installation link for judges is in the "Try it out" section of the Devpost page above.

1. Open the installation link and install Security Triage on your Jira site (production version).
2. Open any Jira issue and find the "Security Triage" panel.
3. Enter a finding, for example title "SQL injection in login form", CVSS 9.8, CWE "CWE-89", and the project key of your project, then triage it.
4. Create the ticket from the panel. Try the same finding twice to see the duplicate check.
5. In Rovo Chat, ask the "Security Triage" agent to triage a finding.

## How it works

1. A finding arrives through the Jira panel, the Rovo agent, or the web trigger (`POST /ingest`).
2. `triageFinding()` in `src/triage.js` maps CVSS and CWE to severity, Jira priority, labels, and a story point estimate. It is a pure function, covered by unit tests in `test/`.
3. The app searches for similar open issues with JQL (CWE and component) before creating anything.
4. If no similar issue exists, it creates a new Jira ticket with the triage result and labels.

## Structure

- `manifest.yml`: Forge modules (Jira issue panel, issue action, scheduled trigger, web trigger, Rovo agent with two actions).
- `src/index.js`: resolver and handlers for the panel, actions, webhook, and scheduled trigger.
- `src/triage.js`: CVSS and CWE mapping to severity, priority, labels, and estimates.
- `src/frontend/index.jsx`: UI Kit panel with the triage form.
- `test/`: unit tests for the triage engine.

## Status

Production version 2.0.0 is deployed and installed on a live demo site. The full flow was verified end to end there: a SQL injection finding with CVSS 9.8 becomes a Critical ticket, highest priority, 8 story points. The demo video shows that real flow.

Built on Atlassian Forge with Node.js 22.
