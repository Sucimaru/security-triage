# Privacy Policy for Security Triage

Last updated: 28 November 2026

Security Triage is a Forge app for Jira, built as an entry for the Codegeist 2026 hackathon by Sucimaru.

## What the app does

Security Triage helps teams triage security findings inside Jira. You type a finding (title, description, CVSS score, CWE, CVE, scanner name), and the app calculates a severity, priority, and story point estimate, checks for similar open issues, and can create a Jira ticket for the finding.

## What data the app collects and stores

The app does not collect, copy, or store personal data in its own systems.

- The finding details you enter are processed in memory to produce the triage result. They are not saved by the app itself.
- When you choose to create a ticket, the app sends the finding to the Jira REST API of the site where the app is installed. That ticket, including its summary, description, priority, and labels, lives in your Jira site, under your Atlassian account and your site's own data controls.
- The app does not use Forge storage to persist user data, does not store Atlassian account IDs, does not cache personal data, and does not send data to any third party service.
- The app sets no tracking cookies and runs no analytics.

## Data retention

Because the app stores nothing itself, there is nothing for it to retain or delete. Tickets created in Jira follow your Jira site's own retention rules. Uninstalling the app removes its access to your site.

## Contact

Questions about this policy: sucimaru97@gmail.com
