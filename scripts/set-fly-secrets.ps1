[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$App = "defi-recon",
    [string]$EnvFile = ".env"
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command fly -ErrorAction SilentlyContinue)) {
    throw "flyctl não foi encontrado no PATH. Instale-o e execute fly auth login."
}
if (-not (Test-Path -LiteralPath $EnvFile)) {
    throw "Arquivo não encontrado: $EnvFile"
}

# Only credentials and private endpoints are uploaded. Operational settings,
# local paths, commands and feature flags remain in fly.toml or the image.
$secretNames = @(
    "SOLANA_RPC_URL", "SOLANA_RPC_URL_1", "SOLANA_RPC_URL_2", "SOLANA_RPC_URL_3",
    "SOLANA_RPC_URL_4", "SOLANA_RPC_URL_5", "SOLANA_RPC_URL_6", "SOLANA_RPC_URL_7",
    "HELIUS_API_KEY", "HELIUS_LOGS_WS_URL", "GITHUB_TOKEN", "SOLSCAN_API_KEY",
    "GEMINI_API_KEY", "GROQ_API_KEY", "OPENROUTER_API_KEY", "MISTRAL_API_KEY",
    "SAMBANOVA_API_KEY", "GITHUB_MODELS_API_KEY", "DUNE_API_KEY", "BITQUERY_API_KEY",
    "DATABASE_URL"
)

$values = @{}
foreach ($line in Get-Content -LiteralPath $EnvFile) {
    if ($line -match '^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$') {
        $name = $Matches[1]
        if ($name -notin $secretNames) { continue }
        $value = $Matches[2].Trim()
        if ($value.Length -ge 2 -and $value.StartsWith('"') -and $value.EndsWith('"')) {
            $value = $value.Substring(1, $value.Length - 2)
        }
        if ($value.Length -gt 0) { $values[$name] = $value }
    }
}

if ($values.Count -eq 0) {
    throw "Nenhum secret preenchido foi encontrado em $EnvFile"
}

$assignments = @($values.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" })
Write-Host ("Enviando {0} secrets para Fly app '{1}' (valores ocultos)." -f $assignments.Count, $App)

if ($PSCmdlet.ShouldProcess($App, "fly secrets set $($values.Keys -join ', ')")) {
    & fly secrets set --app $App @assignments
    if ($LASTEXITCODE -ne 0) { throw "fly secrets set falhou com exit code $LASTEXITCODE" }
}
