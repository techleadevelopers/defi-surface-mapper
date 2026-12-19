const form = document.querySelector('#analysisForm');
const button = document.querySelector('#submitButton');
const errorBox = document.querySelector('#formError');
const statusText = document.querySelector('#statusText');
const emptyState = document.querySelector('#emptyState');
const results = document.querySelector('#results');
const progressOutput = document.querySelector('#progressOutput');

function setHealth(ok) {
  document.querySelector('#healthDot').className = ok ? 'ok' : 'bad';
  document.querySelector('#healthText').textContent = ok ? 'runtime conectado' : 'runtime indisponível';
}

async function health() {
  try { const response = await fetch('/api/health'); setHealth(response.ok); }
  catch (_) { setHealth(false); }
}

function addProgress(event) {
  if (event.type !== 'progress') return;
  const previous = progressOutput.querySelector('.progress-line.active');
  if (previous) previous.classList.remove('active');

  const line = document.createElement('span');
  line.className = 'progress-line active';
  const icon = String(event.icon || '');
  const message = String(event.message || '');
  if (icon && message.startsWith(icon)) {
    const iconNode = document.createElement('span');
    iconNode.className = 'progress-icon';
    iconNode.textContent = icon;
    line.appendChild(iconNode);
    line.appendChild(document.createTextNode(message.slice(icon.length)));
  } else {
    line.textContent = message;
  }
  progressOutput.appendChild(line);
  progressOutput.scrollTop = progressOutput.scrollHeight;
  statusText.textContent = message || 'Executando autonomous…';
}

function renderComplete(event) {
  const finding = event.finding || {};
  const verification = finding.verification_level || 'recon_only';
  const fallback = finding.fallback_used || '—';
  document.querySelector('#badges').innerHTML = `<span class="badge ${verification}">${verification.replaceAll('_', ' ')}</span><span class="badge fallback">fallback ${fallback}</span><span class="badge state">${event.scan_state || 'not_assessed'}</span>`;
  document.querySelector('#summary').innerHTML = `<div><span>nível</span><strong>${verification}</strong></div><div><span>severidade</span><strong>${event.severity || 'INFO'}</strong></div><div><span>confirmed exploits</span><strong>${event.confirmed_exploits ?? 0}</strong></div>`;
  document.querySelector('#findingOutput').textContent = JSON.stringify(finding, null, 2);
  document.querySelector('#reportOutput').textContent = event.report || 'Relatório indisponível.';
  emptyState.hidden = true; results.hidden = false;
}

async function runAutonomous(payload) {
  const response = await fetch('/api/autonomous/runs', {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload)
  });
  const started = await response.json();
  if (!response.ok) throw new Error(started.message || started.error || 'Não foi possível iniciar o runtime.');
  const stream = new EventSource(`/api/autonomous/runs/${encodeURIComponent(started.run_id)}/events`);
  return new Promise((resolve, reject) => {
    stream.onmessage = (message) => {
      const event = JSON.parse(message.data);
      addProgress(event);
      if (event.type === 'complete') {
        const active = progressOutput.querySelector('.progress-line.active');
        if (active) active.classList.remove('active');
        renderComplete(event);
      }
      if (event.type === 'error') { stream.close(); reject(new Error(event.error)); }
      if (event.type === 'complete') { stream.close(); resolve(event); }
    };
    stream.onerror = () => { stream.close(); reject(new Error('Stream do runtime foi interrompido.')); };
  });
}

form.addEventListener('submit', async (event) => {
  event.preventDefault(); errorBox.textContent = ''; progressOutput.textContent = '';
  const programId = document.querySelector('#programId').value.trim();
  if (!programId) { errorBox.textContent = 'Program ID é obrigatório.'; return; }
  const payload = {
    program_id: programId,
    protocol: document.querySelector('#protocol').value.trim(),
    architecture: document.querySelector('#architecture').value,
    repo_url: document.querySelector('#repoUrl').value.trim(),
    source_url: document.querySelector('#sourceUrl').value.trim(),
    verify_library_name: document.querySelector('#verifyLibrary').value.trim(),
    verify_manifest_path: document.querySelector('#verifyManifest').value.trim(),
    step_delay_ms: Number(document.querySelector('#stepDelay').value || 1000),
    dry_run: document.querySelector('#dryRun').checked
  };
  button.disabled = true; button.querySelector('span').textContent = 'Executando…';
  statusText.textContent = 'Iniciando autonomous no runtime oficial…';
  try {
    const finalEvent = await runAutonomous(payload);
    statusText.textContent = finalEvent.ok ? 'Autonomous concluído.' : 'Autonomous terminou com bloqueios.';
    setHealth(true);
  } catch (error) {
    errorBox.textContent = error.message; statusText.textContent = 'O runtime falhou; veja o erro acima.';
  } finally { button.disabled = false; button.querySelector('span').textContent = 'Executar análise'; }
});

health();
