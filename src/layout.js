// Same visual language as praxis.md (indigo primary, Material-ish cards/
// pills, Roboto + Material Symbols) — trimmed to just what this small
// server-rendered app needs, not the whole app's stylesheet.
const CSS = `
:root {
  color-scheme: light;
  --primary: #4f46e5;
  --on-primary: #ffffff;
  --primary-container: #e4e1ff;
  --on-primary-container: #1c1a4d;
  --bg: #f3f2f7;
  --on-surface: #1c1b1f;
  --on-surface-variant: #49454f;
  --surface: #ffffff;
  --border: #e1dfe8;
  --success: #146c2e;
  --success-container: #d7f4de;
  --warning: #7a4100;
  --warning-container: #ffddb3;
  --shadow-1: 0 1px 2px rgba(0,0,0,.08), 0 1px 3px rgba(0,0,0,.08);
}
@media (prefers-color-scheme: dark) {
  :root {
    color-scheme: dark;
    --primary: #b4a9ff;
    --on-primary: #1c1330;
    --primary-container: #362f6e;
    --on-primary-container: #e4e1ff;
    --bg: #121016;
    --on-surface: #e7e0e8;
    --on-surface-variant: #cac4d0;
    --surface: #1d1b22;
    --border: #34313b;
    --success: #7ddc94;
    --success-container: #143820;
    --warning: #ffb877;
    --warning-container: #5c3600;
  }
}
* { box-sizing: border-box; }
html, body { margin: 0; min-height: 100%; }
body { font-family: "Roboto", "Segoe UI", system-ui, sans-serif; background: var(--bg); color: var(--on-surface); }
.wrap { max-width: 640px; margin: 0 auto; padding: 48px 20px; }
h1 { font-size: 24px; font-weight: 700; margin: 0 0 8px; }
h2 { font-size: 16px; font-weight: 600; margin: 0 0 12px; }
p { line-height: 1.5; color: var(--on-surface-variant); }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 20px 24px; box-shadow: var(--shadow-1); margin-bottom: 20px; }
.btn-primary, a.btn-primary { display: inline-flex; align-items: center; gap: 8px; background: var(--primary); color: var(--on-primary); border: none; border-radius: 9999px; padding: 10px 20px; font-weight: 700; font-size: 14px; text-decoration: none; cursor: pointer; }
.btn-outline, a.btn-outline { display: inline-flex; align-items: center; gap: 8px; background: transparent; color: var(--primary); border: 1px solid var(--border); border-radius: 9999px; padding: 9px 18px; font-weight: 500; font-size: 14px; text-decoration: none; cursor: pointer; }
.badge { display: inline-block; font-size: 11px; font-weight: 700; padding: 3px 10px; border-radius: 9999px; background: var(--primary-container); color: var(--on-primary-container); }
.badge-success { background: var(--success-container); color: var(--success); }
.app-list, ul.allowlist { list-style: none; padding: 0; margin: 0; display: flex; flex-direction: column; gap: 8px; }
.app-list a { display: flex; align-items: center; gap: 10px; padding: 10px 14px; border: 1px solid var(--border); border-radius: 10px; text-decoration: none; color: var(--on-surface); font-weight: 500; }
.app-list a:hover { background: var(--primary-container); color: var(--on-primary-container); }
ul.allowlist li { display: flex; align-items: center; justify-content: space-between; padding: 8px 12px; border: 1px solid var(--border); border-radius: 8px; }
ul.allowlist button { background: transparent; border: 1px solid var(--border); border-radius: 9999px; padding: 4px 12px; font-size: 12px; color: var(--on-surface-variant); cursor: pointer; }
form.inline { display: flex; gap: 8px; margin-top: 8px; }
input[type=email] { flex: 1; padding: 8px 12px; border: 1px solid var(--border); border-radius: 8px; background: var(--surface); color: var(--on-surface); font-size: 14px; }
.muted { color: var(--on-surface-variant); font-size: 13px; }
.profile-summary { display: flex; align-items: center; gap: 16px; margin-bottom: 16px; }
.avatar-preview, .avatar-placeholder { width: 64px; height: 64px; border-radius: 50%; object-fit: cover; flex-shrink: 0; background: var(--primary-container); }
.avatar-preview-sm { width: 40px; height: 40px; }
.avatar-placeholder { display: flex; align-items: center; justify-content: center; font-size: 40px !important; color: var(--on-primary-container); }
form label { display: block; font-size: 13px; color: var(--on-surface-variant); margin-bottom: 10px; }
.steps { list-style: none; padding: 0; margin: 0; counter-reset: step; display: flex; flex-direction: column; gap: 16px; }
.steps li { display: flex; gap: 14px; }
.steps li > div { min-width: 0; flex: 1; display: flex; flex-direction: column; gap: 8px; }
.steps li::before { counter-increment: step; content: counter(step); flex-shrink: 0; width: 28px; height: 28px; border-radius: 50%; background: var(--primary-container); color: var(--on-primary-container); font-weight: 700; font-size: 13px; display: flex; align-items: center; justify-content: center; }
.steps p { margin: 0; }
.callout-warning { background: var(--warning-container); color: var(--warning); border-radius: 10px; padding: 14px 18px; font-size: 13px; margin-bottom: 20px; }
.callout-warning p { color: inherit; margin: 0; }
.callout-warning p + p { margin-top: 8px; }
.callout-success { background: var(--success-container); color: var(--success); border-radius: 10px; padding: 14px 18px; font-size: 13px; margin-bottom: 20px; }
.callout-success p { color: inherit; margin: 0; }
code, pre { font-family: "Roboto Mono", ui-monospace, monospace; font-size: 12.5px; }
pre { background: var(--bg); border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; overflow-x: auto; margin: 8px 0 0; }
code { background: var(--bg); border-radius: 4px; padding: 1px 5px; }
pre code { background: none; padding: 0; }
form label input[type=text], form label input[type=file], form label textarea { display: block; width: 100%; margin-top: 4px; padding: 8px 12px; border: 1px solid var(--border); border-radius: 8px; background: var(--surface); color: var(--on-surface); font-size: 14px; box-sizing: border-box; }
form label textarea { font-family: "Roboto Mono", ui-monospace, monospace; font-size: 12.5px; resize: vertical; }
form label input[type=file] { padding: 6px; }
.material-symbols-outlined { font-family: "Material Symbols Outlined"; font-weight: normal; font-style: normal; font-size: 20px; line-height: 1; vertical-align: middle; }
.wizard-progress { display: flex; align-items: center; gap: 4px; margin-bottom: 4px; flex-wrap: wrap; }
.wizard-progress button { background: transparent; border: none; cursor: pointer; padding: 4px; }
.wizard-progress .dot { display: flex; align-items: center; justify-content: center; width: 26px; height: 26px; border-radius: 50%; background: var(--border); color: var(--on-surface-variant); font-weight: 700; font-size: 12px; flex-shrink: 0; }
.wizard-progress button.active .dot { background: var(--primary); color: var(--on-primary); }
.wizard-progress button.done .dot { background: var(--success-container); color: var(--success); }
.wizard-progress .sep { width: 14px; height: 1px; background: var(--border); flex-shrink: 0; }
.wizard-counter { margin: 0 0 16px; }
.wizard-step { display: none; }
.wizard-step.active { display: block; }
.wizard-nav { display: flex; justify-content: space-between; margin-top: 4px; }
.verify-box { background: var(--primary-container); color: var(--on-primary-container); border-radius: 10px; padding: 14px 18px; margin-top: 16px; }
.verify-box p { color: inherit; margin: 6px 0 0; }
.verify-box strong { font-size: 13px; }
.copy-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-top: 8px; }
.copy-row code { flex: 1; min-width: 0; }
.copy-row .copy-btn { flex-shrink: 0; padding: 5px 14px; font-size: 12px; }
.tabs { display: flex; gap: 4px; border-bottom: 1px solid var(--border); margin-bottom: 16px; }
.tabs .tab-btn { background: transparent; border: none; border-bottom: 2px solid transparent; padding: 8px 14px; font-weight: 500; font-size: 14px; color: var(--on-surface-variant); cursor: pointer; text-transform: capitalize; }
.tabs .tab-btn.active { color: var(--primary); border-bottom-color: var(--primary); }
.tab-panel { display: none; }
.tab-panel.active { display: block; }
`;

export function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

export function layout(title, bodyHtml) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)} — metroon</title>
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Roboto:wght@400;500;700&display=swap">
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:opsz,wght,FILL,GRAD@20,400,0,0&display=block">
<style>${CSS}</style>
</head>
<body>
<main class="wrap">${bodyHtml}</main>
</body>
</html>`;
}
