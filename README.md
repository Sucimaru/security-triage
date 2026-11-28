# Security Triage — Codegeist 2026 (Forge app)

Atlassian Forge app: ubah temuan keamanan (dari scanner/SAST/DAST/bug bounty)
menjadi tiket Jira yang sudah di-triase — severity, CWE/CVSS, prioritas,
label, assignee suggestion, dan konteks issue serupa.

## Target
- Kategori: **Software Teams**
- Bonus: **Best MCP App** + **Best Rovo Agents**
- Deadline submit: **20 Des 2026** (resmi 23 Des 04:00 WITA)
- Demo: video < 5 menit + installation link

## Cara kerja
1. Temuan masuk lewat **web trigger** (`POST /ingest`) atau dari panel Jira.
2. `triageFinding()` memetakan severity/CWE/CVSS ke prioritas Jira,
   label, dan estimasi — lihat `src/triage.js` (pure, unit-testable).
3. App mencari issue serupa via JQL (CWE + komponen), lalu membuat
   issue Jira baru (atau menautkan ke issue yang sudah ada) dengan
   deskripsi lengkap + konteks.
4. **Rovo agent** "Security Triage" bisa dipanggil dari Rovo Chat:
   "triase temuan ini" → agent memanggil action `triage-finding`.
5. **MCP (bonus, setelah deploy pertama):** action `triage-finding` dan
   `find-similar-issues` di manifest sudah siap sebagai Rovo actions;
   ekspos sebagai MCP server menyusul setelah app ter-deploy (butuh
   endpoint remote yang hidup).

## Struktur
- `manifest.yml` — modul Forge (panel, action, function, trigger, Rovo agent)
- `src/index.js` — resolver + handler utama
- `src/triage.js` — mapping severity/CWE/CVSS → prioritas/label (pure)
- `src/frontend/index.jsx` — panel UI Kit (form triase + buat tiket via resolver)
- `src/index.js` — resolver + handler utama

## Status (19 Nov 2026 ~17:21 WITA)
- Forge CLI 15.1.0 TERINSTALL 19 Nov ~14:24 (fault VM hilang; wrapper
  `~/workspace/tools/codegeist/forge.sh` + chown shim; `forge --version` → 15.1.0).
- Dependensi app terinstall (`npm install` jalan: @forge/api, @forge/resolver,
  @forge/ui 1.11.4, react 18).
- Panel UI Kit ditulis (`src/frontend/index.jsx`, bundle esbuild OK, invoke
  getTriage/createTicket cocok dengan resolver). Manifest resource diarahkan
  ke UI Kit (sebelumnya `static/main/build` yang tidak ada — deploy pasti gagal).
- Semua 6 handler manifest ada sebagai export di `src/index.js`; logika triase
  lolos 4/4 kasus uji ulang.
- `forge lint` hanya mentok "Not logged in" — validasi manifest penuh baru bisa
  setelah login.
- SISA: token API Atlassian (Suci) → `forge login` → `forge deploy` → install
  ke dev site → video demo < 5 menit → submit Devpost (target 20 Des).

## Perintah (setelah CLI + token siap)
```
forge deploy
forge install --site <dev-site>.atlassian.net --product jira
forge tunnel   # untuk dev + testing panel
```
