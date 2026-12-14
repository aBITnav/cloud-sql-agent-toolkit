//! Embedded zero-dependency Web Console (`GET /ui`) for Human-in-the-Loop Write Approvals and
//! Live AI Database Firewall Audit inspection.
//!
//! Shipped directly inside the ~15 MB distroless `cloud-sql-mcp` binary with zero external CDN
//! scripts, enabling SREs and DBAs to review staged `propose_write` SQL, lock-lint badges,
//! backup/PITR checks, dry-run row impact, and click Approve / Reject / Execute (SHA-256 bound).

/// Render the self-contained single-page HTML console served at `GET /ui`.
pub fn render_console_html() -> &'static str {
    r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Cloud SQL Guard — HITL Approval &amp; Firewall Console</title>
<style>
  :root {
    --bg: #0b1020; --surface: rgba(20, 28, 52, 0.85); --border: rgba(148, 163, 184, 0.18);
    --text: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8; --ok: #10b981;
    --warn: #f59e0b; --err: #ef4444; --radius: 14px;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: radial-gradient(circle at top right, #172554 0%, var(--bg) 55%);
    color: var(--text); min-height: 100vh; padding: 24px;
  }
  header {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 16px; max-width: 1180px; margin: 0 auto 24px;
    padding: 18px 22px; background: var(--surface); border: 1px solid var(--border);
    border-radius: var(--radius); backdrop-filter: blur(12px);
  }
  h1 { margin: 0; font-size: 1.25rem; letter-spacing: -0.01em; }
  .sub { color: var(--muted); font-size: 0.85rem; margin-top: 4px; }
  .auth-bar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  input, button {
    border-radius: 10px; border: 1px solid var(--border); padding: 8px 12px;
    font-size: 0.875rem; background: rgba(15, 23, 42, 0.9); color: var(--text);
  }
  button { cursor: pointer; font-weight: 600; transition: opacity 0.15s; }
  button:hover { opacity: 0.88; }
  .btn-primary { background: #0284c7; border-color: #38bdf8; }
  .btn-ok { background: #059669; border-color: #10b981; }
  .btn-err { background: #dc2626; border-color: #ef4444; }
  main { max-width: 1180px; margin: 0 auto; display: grid; gap: 20px; }
  .card {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: var(--radius); padding: 18px 20px; backdrop-filter: blur(12px);
  }
  .card h2 { margin: 0 0 12px; font-size: 1.05rem; }
  .proposal {
    border: 1px solid var(--border); border-radius: 12px; padding: 14px;
    margin-bottom: 12px; background: rgba(15, 23, 42, 0.65);
  }
  .meta { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 10px; }
  .badge {
    font-size: 0.75rem; font-weight: 600; padding: 3px 9px; border-radius: 999px;
    background: rgba(56, 189, 248, 0.14); color: var(--accent); border: 1px solid rgba(56, 189, 248, 0.35);
  }
  .badge.ok { background: rgba(16, 185, 129, 0.15); color: #34d399; border-color: rgba(16, 185, 129, 0.4); }
  .badge.warn { background: rgba(245, 158, 11, 0.15); color: #fbbf24; border-color: rgba(245, 158, 11, 0.4); }
  .badge.err { background: rgba(239, 68, 68, 0.15); color: #f87171; border-color: rgba(239, 68, 68, 0.4); }
  pre {
    margin: 8px 0; padding: 12px; border-radius: 10px; overflow-x: auto;
    background: #020617; border: 1px solid var(--border); font-size: 0.84rem;
  }
  .actions { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 10px; }
  table { width: 100%; border-collapse: collapse; font-size: 0.84rem; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; }
  #msg { color: var(--accent); font-size: 0.85rem; margin-top: 6px; }
</style>
</head>
<body>
<header>
  <div>
    <h1>Cloud SQL Guard — HITL Approval &amp; Firewall Console</h1>
    <div class="sub">Zero-sidecar mTLS 1.3 · SHA-256 hash-bound writes · Live AI Firewall audit stream</div>
  </div>
  <div class="auth-bar">
    <input id="token" type="password" placeholder="Bearer / OIDC JWT token" size="26" />
    <input id="approver" type="text" placeholder="Approver email (e.g. sre@acme.com)" size="24" />
    <button class="btn-primary" onclick="refreshAll()">Refresh</button>
  </div>
</header>
<main>
  <section class="card">
    <h2>Staged HITL Write Proposals</h2>
    <div id="msg"></div>
    <div id="proposals">Loading proposals…</div>
  </section>
  <section class="card">
    <h2>Live AI Database Firewall Audit Stream</h2>
    <table>
      <thead><tr><th>Time</th><th>Agent</th><th>Action</th><th>Decision</th><th>Tables</th><th>Rows</th><th>Duration</th></tr></thead>
      <tbody id="audit-body"><tr><td colspan="7">Loading audit events…</td></tr></tbody>
    </table>
  </section>
</main>
<script>
const tokEl = document.getElementById('token');
const appEl = document.getElementById('approver');
tokEl.value = sessionStorage.getItem('csql_token') || '';
appEl.value = sessionStorage.getItem('csql_approver') || '';
tokEl.onchange = () => sessionStorage.setItem('csql_token', tokEl.value);
appEl.onchange = () => sessionStorage.setItem('csql_approver', appEl.value);

function headers() {
  const h = { 'Content-Type': 'application/json' };
  if (tokEl.value.trim()) h['Authorization'] = 'Bearer ' + tokEl.value.trim();
  return h;
}
function setMsg(text) { document.getElementById('msg').textContent = text; }

async function act(id, action, sha) {
  const approver = appEl.value.trim() || 'console-reviewer';
  const body = action === 'approve'
    ? { approver, sql_sha256: sha }
    : action === 'reject'
      ? { reviewer: approver, reason: 'Rejected via HITL console' }
      : { sql_sha256: sha };
  const r = await fetch(`/v1/approvals/${encodeURIComponent(id)}/${action}`, {
    method: 'POST', headers: headers(), body: JSON.stringify(body)
  });
  const data = await r.json();
  setMsg(`${action.toUpperCase()} ${id}: HTTP ${r.status} ${JSON.stringify(data).slice(0, 180)}`);
  await refreshAll();
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
}

async function refreshAll() {
  try {
    const pRes = await fetch('/v1/approvals', { headers: headers() });
    const pJson = await pRes.json();
    const list = pJson.proposals || [];
    const el = document.getElementById('proposals');
    if (!pRes.ok) { el.innerHTML = `<div class="badge err">HTTP ${pRes.status}: ${esc(pJson.error || 'auth required')}</div>`; }
    else if (!list.length) { el.textContent = 'No staged write proposals.'; }
    else {
      el.innerHTML = list.map(p => {
        const cls = p.status === 'executed' || p.status === 'approved' ? 'ok' : p.status === 'rejected' || p.status === 'expired' ? 'err' : 'warn';
        const backup = p.backup_report ? (p.backup_report.safe ? '<span class="badge ok">Backup/PITR OK</span>' : '<span class="badge err">Backup Unsafe</span>') : '';
        const lint = p.lint_report ? (p.lint_report.passed ? '<span class="badge ok">Lock Lint Pass</span>' : '<span class="badge err">Lock Hazards</span>') : '';
        const dry = p.dry_run ? `<span class="badge">Dry-Run Rows: ${esc(p.dry_run.rows_affected ?? 0)}</span>` : '';
        return `<div class="proposal">
          <div class="meta">
            <strong>${esc(p.id)}</strong>
            <span class="badge ${cls}">${esc(p.status)}</span>
            <span class="badge">by ${esc(p.proposed_by)}</span>
            ${lint}${backup}${dry}
          </div>
          <div class="sub">Reason: ${esc(p.reason)} · SHA-256: <code>${esc(p.sql_sha256)}</code></div>
          <pre>${esc(p.sql)}</pre>
          <div class="actions">
            ${p.status === 'pending_approval' ? `<button class="btn-ok" onclick="act('${esc(p.id)}','approve','${esc(p.sql_sha256)}')">Approve</button><button class="btn-err" onclick="act('${esc(p.id)}','reject','${esc(p.sql_sha256)}')">Reject</button>` : ''}
            ${p.status === 'approved' ? `<button class="btn-primary" onclick="act('${esc(p.id)}','execute','${esc(p.sql_sha256)}')">Execute (SHA-256 Verified)</button>` : ''}
          </div>
        </div>`;
      }).join('');
    }
  } catch (e) { setMsg('Error loading proposals: ' + e); }

  try {
    const aRes = await fetch('/v1/audit', { headers: headers() });
    const aJson = await aRes.json();
    const rows = aJson.events || [];
    const tbody = document.getElementById('audit-body');
    if (!aRes.ok) { tbody.innerHTML = `<tr><td colspan="7">HTTP ${aRes.status}: ${esc(aJson.error || 'auth required')}</td></tr>`; }
    else if (!rows.length) { tbody.innerHTML = '<tr><td colspan="7">No audit events recorded yet.</td></tr>'; }
    else {
      tbody.innerHTML = rows.slice().reverse().slice(0, 50).map(ev => `<tr>
        <td>${esc(ev.timestamp)}</td>
        <td>${esc(ev.agent)}</td>
        <td>${esc(ev.action)}</td>
        <td><span class="badge ${ev.decision === 'allow' ? 'ok' : 'err'}">${esc(ev.decision)}</span></td>
        <td>${esc((ev.tables || []).join(', '))}</td>
        <td>${esc(ev.rows_returned)}</td>
        <td>${esc(ev.duration_ms)} ms</td>
      </tr>`).join('');
    }
  } catch (_) {}
}
refreshAll();
</script>
</body>
</html>"#
}
