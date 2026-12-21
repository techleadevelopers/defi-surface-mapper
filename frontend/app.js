const form = document.querySelector('#analysisForm');
const shell = document.querySelector('#appShell');
const submitButton = document.querySelector('#submitButton');
const errorBox = document.querySelector('#formError');
const setupGhost = document.querySelector('#setupGhost');
const contextBar = document.querySelector('#contextBar');
const contextProgram = document.querySelector('#contextProgram');
const contextMeta = document.querySelector('#contextMeta');
const contextNewAnalysis = document.querySelector('#contextNewAnalysis');
const runtimeView = document.querySelector('#runtimeView');
const stageRail = document.querySelector('#stageRail');
const errorBanner = document.querySelector('#errorBanner');
const runtimeError = document.querySelector('#runtimeError');
const progressCounter = document.querySelector('#progressCounter');
const progressStageLabel = document.querySelector('#progressStageLabel');
const exportButton = document.querySelector('#exportButton');
const techniqueSummary = document.querySelector('#techniqueSummary');
const techniqueSummaryCount = document.querySelector('#techniqueSummaryCount');
const techniqueSummaryList = document.querySelector('#techniqueSummaryList');
const proofButton = document.querySelector('#proofButton');
const proofOverlay = document.querySelector('#forkProofOverlay');
const proofClose = document.querySelector('#proofClose');
const proofCloseBottom = document.querySelector('#proofCloseBottom');
const proofExport = document.querySelector('#proofExport');
const proofEnvironment = document.querySelector('#proofEnvironment');
const proofTotals = document.querySelector('#proofTotals');
const proofTechniques = document.querySelector('#proofTechniques');

const architectureLabels = {
  token_contract: 'Contrato de token',
  amm: 'Bolsa automática (AMM)',
  lending_cdp: 'Empréstimo / CDP',
  stake_pool: 'Pool de staking',
  bridge: 'Ponte (bridge)',
  launchpad: 'Launchpad',
};

const techniqueStatusLabels = {
  confirmed: 'confirmada',
  inconclusive: 'inconclusiva',
  not_executable: 'não executável',
  rejected: 'rejeitada',
  execution_error: 'erro de execução',
};

const stages = [
  ['discovery', 'Discovery', 'RPC e identidade'],
  ['bytecode_intake', 'Bytecode', 'program account'],
  ['static_analysis', 'Superfícies', 'controle e risco'],
  ['ai_analysis', 'Hipóteses', 'análise assistida'],
  ['fork_validation', 'Validação', 'fork / execução'],
  ['scan_complete', 'Conclusão', 'gates e severidade'],
];

let stream = null;
let currentPayload = null;
let finalEvent = null;
let currentStage = null;
let completed = false;

function setHealth(ok) {
  const dot = document.querySelector('#healthDot');
  const text = document.querySelector('#healthText');
  if (dot) dot.className = ok ? 'ok' : 'bad';
  if (text) text.textContent = 'API';
}

async function health() {
  try {
    const response = await fetch('/api/health');
    setHealth(response.ok);
  } catch (_) {
    setHealth(false);
  }
}

function value(input, fallback = '—') {
  return input === undefined || input === null || input === '' ? fallback : String(input);
}

function values(input) {
  if (Array.isArray(input)) return input.filter(Boolean).map(String);
  return input ? [String(input)] : [];
}

function resetStages() {
  stageRail.textContent = '';
  stages.forEach(([key]) => {
    const dot = document.createElement('span');
    dot.className = 'stage-dot';
    dot.dataset.stage = key;
    dot.title = key;
    stageRail.appendChild(dot);
  });
}

function updateStage(stage) {
  if (!stage) return;
  if (currentStage && currentStage !== stage) {
    const previous = stageRail.querySelector(`[data-stage="${currentStage}"]`);
    if (previous) {
      previous.classList.remove('active');
      previous.classList.add('done');
    }
  }
  const item = stageRail.querySelector(`[data-stage="${stage}"]`);
  if (item) item.classList.add('active');
  currentStage = stage;
  const index = stages.findIndex(([key]) => key === stage);
  if (progressCounter) progressCounter.textContent = `Etapa ${index >= 0 ? index + 1 : '—'} de ${stages.length}`;
  if (progressStageLabel) progressStageLabel.textContent = index >= 0 ? stages[index][1] : stage;
}

function addProgress(event) {
  if (event.type !== 'progress') return;
  updateStage(event.stage);
}

function showExecution(payload) {
  currentPayload = payload;
  completed = false;
  shell.dataset.uiState = 'execution';
  form.hidden = true;
  if (setupGhost) setupGhost.hidden = true;
  if (contextBar) contextBar.hidden = false;
  if (contextProgram) contextProgram.textContent = value(payload.program_id);
  if (contextMeta) contextMeta.textContent = [architectureLabels[payload.architecture] || 'Não disponível', payload.protocol].filter(Boolean).join(' · ');
  runtimeView.hidden = false;
  if (errorBanner) errorBanner.hidden = true;
  currentStage = null;
  resetStages();
  if (techniqueSummary) techniqueSummary.hidden = true;
  if (techniqueSummaryList) techniqueSummaryList.textContent = '';
  if (proofButton) proofButton.hidden = true;
  if (proofOverlay) proofOverlay.hidden = true;
  if (progressCounter) progressCounter.textContent = 'Etapa 1 de 6';
  if (progressStageLabel) progressStageLabel.textContent = 'Aguardando eventos';
}

function showSetup() {
  if (stream) {
    stream.close();
    stream = null;
  }
  completed = false;
  shell.dataset.uiState = 'setup';
  form.hidden = false;
  if (setupGhost) setupGhost.hidden = false;
  if (contextBar) contextBar.hidden = true;
  runtimeView.hidden = true;
  if (proofOverlay) proofOverlay.hidden = true;
  if (errorBanner) errorBanner.hidden = true;
  errorBox.textContent = '';
  submitButton.disabled = false;
  submitButton.querySelector('span').textContent = 'Executar análise';
  document.querySelector('#programId').focus();
}

function renderFinding(event) {
  const finding = event.finding || {};
  const techniques = Array.isArray(finding.techniques_applied) ? finding.techniques_applied : [];
  if (techniqueSummary && techniqueSummaryList) {
    techniqueSummaryList.textContent = '';
    techniques.forEach(item => {
      const row = document.createElement('div');
      row.className = 'technique-summary-row';
      const label = document.createElement('span');
      label.textContent = item.label || 'Verificação de segurança';
      const status = document.createElement('strong');
      const state = item.status || 'not_executable';
      status.className = `technique-summary-status ${state}`;
      status.textContent = techniqueStatusLabels[state] || 'não disponível';
      const reason = document.createElement('small');
      reason.textContent = item.reason ? String(item.reason).replaceAll('_', ' ') : 'Motivo não disponível';
      row.append(label, status, reason);
      techniqueSummaryList.appendChild(row);
    });
    techniqueSummaryCount.textContent = `${techniques.length} ${techniques.length === 1 ? 'técnica' : 'técnicas'}`;
    techniqueSummary.hidden = !techniques.length;
  }

  finalEvent = event;
  if (proofButton) proofButton.hidden = false;
  completed = true;
  if (errorBanner) errorBanner.hidden = true;

  if (currentStage) {
    const current = stageRail.querySelector(`[data-stage="${currentStage}"]`);
    if (current) {
      current.classList.remove('active');
      current.classList.add('done');
    }
  }
}

function humanReason(value) {
  if (value === undefined || value === null || value === '') return 'Não disponível';
  const labels = { handler_stub_or_unavailable: 'adaptador real ausente', real_transaction_receipt_missing: 'comprovante real ausente', fork_local_unavailable: 'fork local indisponível', mandatory_onchain_gates_failed: 'pré condições on chain não atendidas' };
  return labels[value] || String(value).replaceAll('_', ' ');
}

function forkReceipt() {
  const finding = finalEvent?.finding || {};
  return finding.fork_receipt || finding.simulation?.fork_receipt || {
    environment: 'Cópia local do fork', network: 'mainnet beta', reference_slot: null,
    techniques: finding.techniques_applied || [], totals: {}, transactions: []
  };
}

function renderForkProof() {
  const receipt = forkReceipt();
  const totals = receipt.totals || {};
  if (proofEnvironment) proofEnvironment.textContent = `Ambiente: ${receipt.environment || 'Cópia local do fork'} · Rede: ${receipt.network || 'mainnet beta'} · Bloco de referência: ${receipt.reference_slot ?? 'Não disponível'} · Arquivo: ${finalEvent?.finding_path || 'findings_program.jsonl'}`;
  if (proofTotals) proofTotals.textContent = `Tentados ${totals.attempted || 0} · Confirmados ${totals.confirmed || 0} · Inconclusivos ${totals.inconclusive || 0} · Não executáveis ${totals.not_executable || 0} · Não aplicáveis ${totals.not_applicable || 0} · Transações ${totals.transactions_executed || 0}`;
  if (proofTechniques) {
    proofTechniques.textContent = '';
    (receipt.techniques || []).forEach(item => {
      const row = document.createElement('article');
      row.className = 'proof-technique';
      const status = item.status === 'confirmed' ? 'confirmado' : item.status === 'inconclusive' ? 'inconclusivo' : 'não executável';
      const tx = item.fork_tx || 'Nenhuma transação';
      const state = item.state_before || item.state_after || item.state_diff ? 'capturado' : 'Não disponível';
      row.innerHTML = `<strong>${item.label || 'Verificação de segurança'}</strong><span>${status}</span><small>Motivo: ${humanReason(item.reason)} · Hash: ${tx} · Slot: ${item.slot ?? 'Não disponível'} · Estado antes/depois: ${state} · Invariantes: ${(item.invariants_checked || []).join(', ') || 'Nenhuma'} · Logs: ${(item.logs || []).length || 0}</small>`;
      proofTechniques.appendChild(row);
    });
  }
  proofOverlay.hidden = false;
}

function showRuntimeError(message) {
  if (completed) return;
  if (runtimeError) runtimeError.textContent = value(message, 'Falha desconhecida no runtime.');
  if (errorBanner) errorBanner.hidden = false;
  if (completed) return;
  const detail = value(message, 'Falha desconhecida no stream do runtime.');
  if (runtimeError) runtimeError.textContent = detail;
  if (errorBanner) errorBanner.hidden = false;
}

async function runAutonomous(payload) {
  const signals = await visitorSignals();
  const response = await fetch('/api/autonomous/runs', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...signals },
    body: JSON.stringify(payload),
  });
  const started = await response.json();
  if (!response.ok) {
    throw new Error(started.message || started.error || 'Não foi possível iniciar o runtime.');
  }

  stream = new EventSource(`/api/autonomous/runs/${encodeURIComponent(started.run_id)}/events`);
  return new Promise((resolve, reject) => {
    stream.onmessage = message => {
      const event = JSON.parse(message.data);
      addProgress(event);
      if (event.type === 'complete') {
        completed = true;
        stream.close();
        stream = null;
        renderFinding(event);
        resolve(event);
      }
      if (event.type === 'error') {
        stream.close();
        stream = null;
        showRuntimeError(event.error);
        reject(new Error(event.error));
      }
    };
    stream.onerror = () => {
      if (completed) return;
      if (stream) {
        stream.close();
        stream = null;
      }
      showRuntimeError('Stream do runtime foi interrompido.');
      reject(new Error('Stream do runtime foi interrompido.'));
    };
  });
}

function readPayload() {
  return {
    program_id: document.querySelector('#programId').value.trim(),
    protocol: document.querySelector('#protocol').value.trim(),
    architecture: document.querySelector('#architecture').value,
    repo_url: document.querySelector('#repoUrl').value.trim(),
    source_url: document.querySelector('#sourceUrl').value.trim(),
    verify_library_name: document.querySelector('#verifyLibrary').value.trim(),
    verify_manifest_path: document.querySelector('#verifyManifest').value.trim(),
    step_delay_ms: Number(document.querySelector('#stepDelay').value || 1000),
    dry_run: document.querySelector('#dryRun').checked,
  };
}

async function startAnalysis(payload) {
  if (!payload.program_id) {
    errorBox.textContent = 'Program ID é obrigatório.';
    document.querySelector('#programId').focus();
    return;
  }
  showExecution(payload);
  submitButton.disabled = true;
  submitButton.querySelector('span').textContent = 'Executando…';
  try {
    await runAutonomous(payload);
    setHealth(true);
  } catch (error) {
    showRuntimeError(error.message);
  } finally {
    submitButton.disabled = false;
    submitButton.querySelector('span').textContent = 'Executar análise';
  }
}

form.addEventListener('submit', event => {
  event.preventDefault();
  errorBox.textContent = '';
  startAnalysis(readPayload());
});

if (contextNewAnalysis) contextNewAnalysis.addEventListener('click', showSetup);

document.querySelector('#retryButton')?.addEventListener('click', () => {
  if (currentPayload) {
    if (errorBanner) errorBanner.hidden = true;
    startAnalysis(currentPayload);
  }
});

exportButton?.addEventListener('click', () => {
  if (!finalEvent || !finalEvent.finding) return;
  const blob = new Blob([`${JSON.stringify(finalEvent.finding, null, 2)}\n`], { type: 'application/json' });
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = (finalEvent.finding_path || `finding-${currentPayload?.program_id || 'scan'}.jsonl`).replace(/\.jsonl$/, '.json');
  link.click();
  URL.revokeObjectURL(link.href);
});

proofButton?.addEventListener('click', renderForkProof);
function closeProof() { if (proofOverlay) proofOverlay.hidden = true; }
proofClose?.addEventListener('click', closeProof);
proofCloseBottom?.addEventListener('click', closeProof);
proofExport?.addEventListener('click', () => {
  if (!finalEvent?.finding) return;
  const blob = new Blob([`${JSON.stringify(finalEvent.finding, null, 2)}\n`], {type: 'application/json'});
  const link = document.createElement('a'); link.href = URL.createObjectURL(blob);
  link.download = (finalEvent.finding_path || `findings_${currentPayload?.program_id || 'scan'}.jsonl`).replace(/\.jsonl$/, '.json');
  link.click(); URL.revokeObjectURL(link.href);
});

resetStages();
health();
// Visitor signals are privacy-light: only a one-way digest leaves the browser.
// They help protect expensive analysis endpoints and are not used for login.
async function visitorSignals() {
  const canvas = document.createElement('canvas');
  const ctx = canvas.getContext('2d');
  if (ctx) { ctx.textBaseline = 'top'; ctx.font = '14px Arial'; ctx.fillText('dehunt-visitor', 2, 2); }
  let webgl = '';
  try { webgl = canvas.getContext('webgl')?.getParameter(7936) || ''; } catch (_) {}
  const raw = [canvas.toDataURL(), webgl, `${screen.width}x${screen.height}`, navigator.language,
    navigator.platform, navigator.userAgent].join('|');
  const bytes = new TextEncoder().encode(raw);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  const fingerprint = Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
  return {'X-Visitor-Fingerprint': fingerprint, 'X-Visitor-Viewport': `${innerWidth}x${innerHeight}`};
}
