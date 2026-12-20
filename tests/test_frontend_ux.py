from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
INDEX = (ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
APP = (ROOT / "frontend" / "app.js").read_text(encoding="utf-8")
CSS = (ROOT / "frontend" / "styles.css").read_text(encoding="utf-8")


def test_setup_is_single_focus_and_advanced_fields_are_collapsed():
    assert 'id="analysisForm" class="card setup-card"' in INDEX
    assert 'id="runtimeView" class="card runtime-stage" hidden' in INDEX
    assert 'id="setupGhost" class="setup-ghost"' in INDEX
    assert 'Aguardando alvo para iniciar o scan.' in INDEX
    assert '<details class="advanced-fields">' in INDEX
    for field in ("programId", "architecture", "repoUrl"):
        assert f'id="{field}"' in INDEX
    assert 'id="protocol"' in INDEX
    assert 'id="verifyLibrary"' in INDEX
    assert 'id="verifyManifest"' in INDEX
    assert 'id="stepDelay"' in INDEX
    assert 'id="sourceUrl"' in INDEX
    assert 'id="dryRun"' in INDEX
    assert "O finding, as evidências e o caminho de fallback aparecerão aqui." not in INDEX


def test_execution_collapses_setup_and_keeps_stepper_and_terminal_primary():
    assert "shell.dataset.uiState = 'execution'" in APP
    assert "form.hidden = true" in APP
    assert "contextBar.hidden = false" in APP
    assert "runtimeView.hidden = false" in APP
    assert "logsDetails.open = true" in APP
    assert 'id="stageRail"' in INDEX
    assert 'id="progressOutput" class="progress-feed" role="log"' in INDEX
    assert 'id="progressCounter"' in INDEX
    assert 'id="retryButton"' in INDEX
    assert "showRuntimeError(event.error)" in APP
    assert '"status": "running"' in (ROOT / "defi_recon" / "frontend.py").read_text(encoding="utf-8")
    assert "Runtime calculando" in (ROOT / "defi_recon" / "frontend.py").read_text(encoding="utf-8")


def test_complete_promotes_structured_report_and_collapses_logs():
    assert "findingReport.hidden = false" in APP
    assert "logsDetails.open = false" in APP
    assert "renderEvidence(finding)" in APP
    assert "renderBlocking(finding)" in APP
    assert 'id="findingMetrics"' in INDEX
    assert 'id="evidenceGrid"' in INDEX
    assert 'id="blockingReasons"' in INDEX
    assert 'id="exportButton"' in INDEX
    assert 'id="reportNewAnalysis"' in INDEX
    assert "new Blob([`${JSON.stringify(finalEvent.finding, null, 2)}\\n`]" in APP


def test_new_analysis_returns_to_setup_and_accessibility_contract_remains():
    assert "function showSetup()" in APP
    assert "form.hidden = false" in APP
    assert "runtimeView.hidden = true" in APP
    assert "document.querySelector('#programId').focus()" in APP
    assert 'aria-live="polite"' in INDEX
    assert '@media (prefers-reduced-motion:reduce)' in CSS
