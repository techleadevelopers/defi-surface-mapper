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
const progressOutput = document.querySelector('#progressOutput');
const stageRail = document.querySelector('#stageRail');
const logsDetails = document.querySelector('#logsDetails');
const logCount = document.querySelector('#logCount');
const findingReport = document.querySelector('#findingReport');
const errorBanner = document.querySelector('#errorBanner');
const runtimeError = document.querySelector('#runtimeError');
const progressCounter = document.querySelector('#progressCounter');
const progressStageLabel = document.querySelector('#progressStageLabel');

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
let eventCount = 0;
let completed = false;

function setHealth(ok) {
  const dot = document.querySelector('#healthDot');
  const text = document.querySelector('#healthText');
  if (dot) dot.className = ok ? 'ok' : 'bad';
  if (text) text.textContent = ok ? 'runtime conectado' : 'runtime indisponível';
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
  eventCount += 1;
  const previous = progressOutput.querySelector('.progress-line.active');
  if (previous) previous.classList.remove('active');
  updateStage(event.stage);
  const line = document.createElement('div');
  line.className = 'progress-line active';
  const message = value(event.message, 'Executando runtime…');
  const icon = event.icon ? String(event.icon) : '';
  if (icon && message.startsWith(icon)) {
    const iconNode = document.createElement('span');
    iconNode.className = 'progress-icon';
    iconNode.textContent = icon;
    line.append(iconNode, document.createTextNode(message.slice(icon.length)));
  } else {
    line.textContent = message;
  }
  progressOutput.appendChild(line);
  progressOutput.scrollTop = progressOutput.scrollHeight;
  logCount.textContent = `${eventCount} ${eventCount === 1 ? 'evento' : 'eventos'}`;
}

function showExecution(payload) {
  currentPayload = payload;
  completed = false;
  shell.dataset.uiState = 'execution';
  form.hidden = true;
  if (setupGhost) setupGhost.hidden = true;
  if (contextBar) contextBar.hidden = false;
  if (contextProgram) contextProgram.textContent = value(payload.program_id);
  if (contextMeta) contextMeta.textContent = [payload.architecture, payload.protocol].filter(Boolean).join(' · ');
  runtimeView.hidden = false;
  findingReport.hidden = true;
  if (errorBanner) errorBanner.hidden = true;
  progressOutput.textContent = '';
  eventCount = 0;
  logCount.textContent = '0 eventos';
  currentStage = null;
  resetStages();
  logsDetails.open = true;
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
  findingReport.hidden = true;
  if (errorBanner) errorBanner.hidden = true;
  errorBox.textContent = '';
  submitButton.disabled = false;
  submitButton.querySelector('span').textContent = 'Executar análise';
  document.querySelector('#programId').focus();
}

function metric(label, content) {
  const item = document.createElement('div');
  item.className = 'metric';
  item.innerHTML = '<span></span><strong></strong>';
  item.querySelector('span').textContent = label;
  item.querySelector('strong').textContent = value(content);
  return item;
}

function evidence(label, content, tone = '') {
  const item = document.createElement('div');
  item.className = `evidence-item ${tone}`;
  item.innerHTML = '<span></span><strong></strong>';
  item.querySelector('span').textContent = label;
  item.querySelector('strong').textContent = value(content, 'não avaliado');
  return item;
}

function renderEvidence(finding) {
  const idl = finding.idl_metadata && typeof finding.idl_metadata === 'object' ? finding.idl_metadata : {};
  const compatibility = idl.compatibility && typeof idl.compatibility === 'object' ? idl.compatibility : {};
  const provenance = finding.evidence_provenance && typeof finding.evidence_provenance === 'object' ? finding.evidence_provenance : {};
  const planner = finding.autonomous_sequence_plan && typeof finding.autonomous_sequence_plan === 'object' ? finding.autonomous_sequence_plan : {};
  const onchain = finding.onchain_observation && typeof finding.onchain_observation === 'object' ? finding.onchain_observation : {};
  const rpc = onchain.rpc_summary && typeof onchain.rpc_summary === 'object' ? onchain.rpc_summary : {};
  const accounts = Array.isArray(onchain.accounts) ? onchain.accounts.filter(item => item && item.exists === true).length : null;

  const items = [
    ['Discovery', finding.program_ids || finding.resolution_source ? 'disponível' : 'não avaliado'],
    ['Provenance', provenance.status || 'não avaliado'],
    ['IDL compatibility', compatibility.status ? `${compatibility.status}${compatibility.reason ? ` · ${compatibility.reason}` : ''}` : 'não avaliado'],
    ['Planner', planner.status || 'não avaliado'],
    ['Onchain', accounts === null ? 'não avaliado' : `${accounts} accounts exists=true`],
    ['RPC checks', rpc.successful_checks === undefined ? 'não avaliado' : `ok=${rpc.successful_checks} · failed=${rpc.failed_checks || 0}`],
  ];

  const grid = document.querySelector('#evidenceGrid');
  grid.textContent = '';
  items.forEach(([label, content]) => {
    grid.appendChild(evidence(label, content, content === 'não avaliado' ? 'muted' : 'available'));
  });
}

function renderBlocking(finding) {
  const gates = finding.verification_gates && typeof finding.verification_gates === 'object' ? finding.verification_gates : {};
  const provenance = finding.evidence_provenance && typeof finding.evidence_provenance === 'object' ? finding.evidence_provenance : {};
  const reasons = [...new Set([...values(gates.blocking_reasons), ...values(provenance.reasons)])];

  const box = document.querySelector('#blockingBox');
  box.hidden = !reasons.length;
  const list = document.querySelector('#blockingReasons');
  list.textContent = '';

  reasons.forEach(reason => {
    const badge = document.createElement('span');
    badge.className = 'reason-badge';
    badge.textContent = reason;
    list.appendChild(badge);
  });
}

function renderFinding(event) {
  const finding = event.finding || {};
  const state = value(event.scan_state || finding.scan_state, 'not_assessed');
  const confidence = typeof finding.hypothesis_quality === 'number'
    ? `${Math.round(finding.hypothesis_quality * 100)}/100`
    : '0/100';

  const metrics = document.querySelector('#findingMetrics');
  metrics.textContent = '';
  metrics.append(
    metric('Severity', value(event.severity || finding.severity, 'INFO').toUpperCase()),
    metric('State', state),
    metric('Confidence', confidence),
    metric('Exploits confirmados', event.confirmed_exploits ?? finding.confirmed_exploits ?? 0)
  );

  const statePill = document.querySelector('#findingState');
  statePill.textContent = state.replaceAll('_', ' ');
  statePill.className = `status-pill ${state}`;

  renderEvidence(finding);
  renderBlocking(finding);

  finalEvent = event;
  completed = true;
  findingReport.hidden = false;
  logsDetails.open = false;
  if (errorBanner) errorBanner.hidden = true;

  if (currentStage) {
    const current = stageRail.querySelector(`[data-stage="${currentStage}"]`);
    if (current) {
      current.classList.remove('active');
      current.classList.add('done');
    }
  }
}

function showRuntimeError(message) {
  if (completed) return;
  const detail = value(message, 'Falha desconhecida no stream do runtime.');
  if (runtimeError) runtimeError.textContent = detail;
  if (errorBanner) errorBanner.hidden = false;
}

async function runAutonomous(payload) {
  const response = await fetch('/api/autonomous/runs', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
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

document.querySelector('#reportNewAnalysis').addEventListener('click', showSetup);
if (contextNewAnalysis) contextNewAnalysis.addEventListener('click', showSetup);

document.querySelector('#retryButton')?.addEventListener('click', () => {
  if (currentPayload) {
    if (errorBanner) errorBanner.hidden = true;
    startAnalysis(currentPayload);
  }
});

document.querySelector('#exportButton').addEventListener('click', () => {
  if (!finalEvent || !finalEvent.finding) return;
  const blob = new Blob([`${JSON.stringify(finalEvent.finding, null, 2)}\n`], { type: 'application/jsonl' });
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = finalEvent.finding_path || `finding-${currentPayload?.program_id || 'scan'}.jsonl`;
  link.click();
  URL.revokeObjectURL(link.href);
});

resetStages();
health();
