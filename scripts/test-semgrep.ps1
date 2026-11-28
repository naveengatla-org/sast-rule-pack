# Runs `semgrep --test` on Windows without a known race in Semgrep's settings file.
# Semgrep's parallel workers rewrite ~/.semgrep/settings.yml with os.replace(); on Windows a
# concurrent read then fails with PermissionError and silently drops test files.
# Pointing SEMGREP_SETTINGS_FILE at a directory makes Semgrep skip the read and the write.
# shortcut: Windows-only workaround; not needed on Linux/CI, remove when Semgrep fixes the race.
param([string]$Path = "semgrep")

$dir = Join-Path $env:TEMP "semgrep-settings-workaround"
New-Item -ItemType Directory -Force (Join-Path $dir "settings.yml") | Out-Null
$env:SEMGREP_SETTINGS_FILE = Join-Path $dir "settings.yml"
$env:PYTHONUTF8 = "1"  # Semgrep's console output crashes on the default Windows code page
try {
    & "$PSScriptRoot\..\.venv\Scripts\semgrep.exe" --test --metrics=off $Path
    $code = $LASTEXITCODE
} finally {
    Get-ChildItem $dir -Filter "settings*.yml" -File | Remove-Item -Force
}
exit $code
