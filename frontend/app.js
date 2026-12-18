const form = document.querySelector('#analysisForm');
const button = document.querySelector('#submitButton');
const errorBox = document.querySelector('#formError');
const statusText = document.querySelector('#statusText');
const emptyState = document.querySelector('#emptyState');
const results = document.querySelector('#results');

function setHealth(ok) {
  document.querySelector('#healthDot').className = ok ? 'ok' : 'bad';
  document.querySelector('#healthText').textContent = ok ? 'runtime conectado' : 'runtime indisponível';
}

async function health() {
  try { const response = await fetch('/api/health'); setHealth(response.ok); }
  catch (_) { setHealth(false); }
}

function text(value) { return value === null || value === undefined || value === '' ? '—' : String(value); }

function render(data) {
  const finding = (data.findings || [])[0] || {};
  const verification = finding.verification_level || 'recon_only';
  const fallback = finding.fallback_used || '—';
  document.querySelector('#badges').innerHTML = `<span class="badge ${verification}">${verification.replaceAll('_', ' ')}</span><span class="badge fallback">fallback ${fallback}</span><span class="badge state">${text(finding.state)}</span>`;
  document.querySelector('#summary').innerHTML = `<div><span>nível</span><strong>${verification}</strong></div><div><span>motivo</span><strong>${text(finding.verification_level_reason)}</strong></div><div><span>net USD</span><strong>${text((finding.economic_impact || {}).net_usd)}</strong></div>`;
  document.querySelector('#findingOutput').textContent = JSON.stringify(finding, null, 2);
  document.querySelector('#reportOutput').textContent = data.report || 'Relatório indisponível.';
  document.querySelector('#reconOutput').textContent = JSON.stringify({ recon: data.recon, runtime: data.runtime }, null, 2);
  emptyState.hidden = true; results.hidden = false;
}

form.addEventListener('submit', async (event) => {
  event.preventDefault(); errorBox.textContent = '';
  const programId = document.querySelector('#programId').value.trim();
  if (!programId) { errorBox.textContent = 'Program ID é obrigatório.'; return; }
  const payload = { program_id: programId,
    protocol: document.querySelector('#protocol').value.trim(),
    architecture: document.querySelector('#architecture').value,
    repo_url: document.querySelector('#repoUrl').value.trim(),
    source_url: document.querySelector('#sourceUrl').value.trim(),
    dry_run: document.querySelector('#dryRun').checked };
  button.disabled = true; button.querySelector('span').textContent = 'Executando…'; statusText.textContent = 'Recon enriquecendo fontes e preparando verify…';
  try {
    const response = await fetch('/api/analyze', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload) });
    const data = await response.json();
    if (!response.ok || !data.ok) throw new Error(data.message || data.error || 'O runtime não concluiu a análise.');
    render(data); statusText.textContent = 'Análise concluída pelo CLI.'; setHealth(true);
  } catch (error) { errorBox.textContent = error.message; statusText.textContent = 'A análise falhou; veja o erro acima.'; }
  finally { button.disabled = false; button.querySelector('span').textContent = 'Executar análise'; }
});

health();
