// Same visual language as praxis.md (azure primary on neutral grey, IBM Plex,
// 8px controls / 12px cards, Material Symbols) — trimmed to just what this
// small server-rendered app needs, not the whole app's stylesheet.
const CSS = `
:root {
  color-scheme: light;
  --primary: #0079b8;
  --on-primary: #ffffff;
  --primary-container: #cbe7f8;
  --on-primary-container: #002f49;
  --bg: #ececed;
  --on-surface: #1b1b1d;
  --on-surface-variant: #5b5b60;
  --surface: #ffffff;
  --border: #dcdcde;
  --success: #146c2e;
  --success-container: #d7f4de;
  --warning: #4a1c00;
  --warning-container: #ffe0cc;
  --selection: #ff5e00;
  --shadow-1: 0 1px 2px rgba(0,0,0,.06), 0 1px 3px rgba(0,0,0,.10);
}
@media (prefers-color-scheme: dark) {
  :root {
    color-scheme: dark;
    --primary: #55b6ea;
    --on-primary: #00344f;
    --primary-container: #004b70;
    --on-primary-container: #cbe7f8;
    --bg: #161618;
    --on-surface: #e6e6e8;
    --on-surface-variant: #a9a9b0;
    --surface: #1e1e21;
    --border: #313135;
    --success: #6edf8f;
    --success-container: #143820;
    --warning: #ffdcc7;
    --warning-container: #7a3200;
    --shadow-1: 0 1px 2px rgba(0,0,0,.4), 0 1px 3px rgba(0,0,0,.4);
  }
}
* { box-sizing: border-box; }
html, body { margin: 0; min-height: 100%; }
::selection { background: var(--selection); color: #fff; }
body { font-family: "IBM Plex Sans", "Segoe UI", system-ui, sans-serif; font-size: 14px; background: var(--bg); color: var(--on-surface); }
.wrap { max-width: 640px; margin: 0 auto; padding: 48px 20px; }
h1 { font-family: "IBM Plex Serif", Georgia, serif; font-size: 24px; font-weight: 600; margin: 0 0 8px; }
h2 { font-size: 16px; font-weight: 600; margin: 0 0 12px; }
p { line-height: 1.5; color: var(--on-surface-variant); }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 20px 24px; box-shadow: var(--shadow-1); margin-bottom: 20px; }
.btn-primary, a.btn-primary { display: inline-flex; align-items: center; gap: 8px; background: var(--primary); color: var(--on-primary); border: none; border-radius: 8px; padding: 8px 16px; font-weight: 600; font-size: 13px; font-family: inherit; text-decoration: none; cursor: pointer; }
.btn-primary:hover, a.btn-primary:hover { filter: brightness(1.05); }
.btn-outline:hover, a.btn-outline:hover { background: color-mix(in srgb, var(--primary) 10%, transparent); border-color: var(--primary); }
.btn-primary:focus-visible, .btn-outline:focus-visible, a.btn-primary:focus-visible, a.btn-outline:focus-visible, .tab-btn:focus-visible { outline: none; box-shadow: 0 0 0 3px color-mix(in srgb, var(--primary) 30%, transparent); }
.btn-outline, a.btn-outline { display: inline-flex; align-items: center; gap: 8px; background: transparent; color: var(--primary); border: 1px solid var(--border); border-radius: 8px; padding: 8px 16px; font-weight: 500; font-size: 13px; font-family: inherit; text-decoration: none; cursor: pointer; }
.badge { display: inline-block; font-size: 11px; font-weight: 700; padding: 3px 10px; border-radius: 9999px; background: var(--primary-container); color: var(--on-primary-container); }
.badge-success { background: var(--success-container); color: var(--success); }
.app-list, ul.allowlist { list-style: none; padding: 0; margin: 0; display: flex; flex-direction: column; gap: 8px; }
.app-list a { display: flex; align-items: center; gap: 10px; padding: 10px 14px; border: 1px solid var(--border); border-radius: 10px; text-decoration: none; color: var(--on-surface); font-weight: 500; }
.app-list a:hover { background: var(--primary-container); color: var(--on-primary-container); }
ul.allowlist li { display: flex; align-items: center; justify-content: space-between; padding: 8px 12px; border: 1px solid var(--border); border-radius: 8px; }
ul.allowlist button { background: transparent; border: 1px solid var(--border); border-radius: 8px; padding: 4px 12px; font-size: 12px; color: var(--on-surface-variant); cursor: pointer; }
form.inline { display: flex; gap: 8px; margin-top: 8px; }
input[type=email] { flex: 1; padding: 6px 8px; border: 1px solid var(--border); border-radius: 8px; background: var(--surface); color: var(--on-surface); font-size: 14px; }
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
code, pre { font-family: "IBM Plex Mono", ui-monospace, "SF Mono", Consolas, monospace; font-size: 12.5px; }
pre { background: var(--bg); border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; overflow-x: auto; margin: 8px 0 0; }
code { background: var(--bg); border-radius: 4px; padding: 1px 5px; }
pre code { background: none; padding: 0; }
form label input[type=text], form label input[type=file], form label textarea { display: block; width: 100%; margin-top: 4px; padding: 6px 8px; font-family: inherit; border: 1px solid var(--border); border-radius: 8px; background: var(--surface); color: var(--on-surface); font-size: 14px; box-sizing: border-box; }
form label textarea { font-family: "IBM Plex Mono", ui-monospace, monospace; font-size: 12.5px; resize: vertical; }
form label input[type=file] { padding: 6px; }
input:focus, textarea:focus { outline: none; border-color: var(--primary); box-shadow: 0 0 0 3px color-mix(in srgb, var(--primary) 22%, transparent); }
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
.agorae-home { position: fixed; top: 12px; left: 12px; width: 40px; height: 40px; padding: 8px; border-radius: 50%; color: var(--primary); background: var(--surface); box-shadow: var(--shadow-1, 0 1px 3px rgba(0,0,0,.2)); display: inline-flex; z-index: 10; }
.agorae-home:hover, .agorae-home:focus-visible { background: var(--primary-container); outline: none; }
.agorae-home svg { width: 100%; height: 100%; }
.tab-panel { display: none; }
.tab-panel.active { display: block; }
`;

export const AGORAE_HOME = `<a class="agorae-home" href="https://agorae.dedyn.io" title="agorae — voltar à página inicial" aria-label="agorae"><svg viewBox="0 0 32 32" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><circle cx="16" cy="5" r="2.3" fill="#ff5e00"/><circle cx="23.78" cy="8.22" r="2.3" fill="currentColor"/><circle cx="27" cy="16" r="2.3" fill="currentColor"/><circle cx="23.78" cy="23.78" r="2.3" fill="currentColor"/><circle cx="16" cy="27" r="2.3" fill="currentColor"/><circle cx="8.22" cy="23.78" r="2.3" fill="currentColor"/><circle cx="5" cy="16" r="2.3" fill="currentColor"/><circle cx="8.22" cy="8.22" r="2.3" fill="currentColor"/></svg></a>`;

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
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,<svg viewBox='0 0 32 32' xmlns='http://www.w3.org/2000/svg'><circle cx='16' cy='5' r='2.3' fill='%23ff5e00'/><circle cx='23.78' cy='8.22' r='2.3' fill='%230079b8'/><circle cx='27' cy='16' r='2.3' fill='%230079b8'/><circle cx='23.78' cy='23.78' r='2.3' fill='%230079b8'/><circle cx='16' cy='27' r='2.3' fill='%230079b8'/><circle cx='8.22' cy='23.78' r='2.3' fill='%230079b8'/><circle cx='5' cy='16' r='2.3' fill='%230079b8'/><circle cx='8.22' cy='8.22' r='2.3' fill='%230079b8'/></svg>">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600;700&family=IBM+Plex+Mono:wght@400;500&family=IBM+Plex+Serif:wght@500;600&display=swap">
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:opsz,wght,FILL,GRAD@20,400,0,0&display=block">
<style>${CSS}</style>
</head>
<body>
${AGORAE_HOME}
<main class="wrap">${bodyHtml}</main>
</body>
</html>`;
}
