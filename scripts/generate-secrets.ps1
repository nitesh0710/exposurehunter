# Windows equivalent of generate-secrets.sh: writes .env from .env.example with random secrets.
# Usage (PowerShell, from the repo root):  powershell -ExecutionPolicy Bypass -File scripts\generate-secrets.ps1
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
if (Test-Path ".env") { Write-Host ".env already exists; not overwriting"; exit 1 }

function Rand([int]$bytes) {
  $b = New-Object byte[] $bytes
  [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
  return ([Convert]::ToBase64String($b)).Replace("+", "-").Replace("/", "_").TrimEnd("=")
}
function Fernet {
  $b = New-Object byte[] 32
  [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
  return ([Convert]::ToBase64String($b)).Replace("+", "-").Replace("/", "_")
}

$admin = (Rand 18) + "Aa1!"
(Get-Content ".env.example") `
  -replace "^POSTGRES_PASSWORD=.*", ("POSTGRES_PASSWORD=" + (Rand 24)) `
  -replace "^REDIS_PASSWORD=.*", ("REDIS_PASSWORD=" + (Rand 24)) `
  -replace "^SECRET_KEY=.*", ("SECRET_KEY=" + (Rand 48)) `
  -replace "^ENCRYPTION_KEY=.*", ("ENCRYPTION_KEY=" + (Fernet)) `
  -replace "^BOOTSTRAP_ADMIN_PASSWORD=.*", ("BOOTSTRAP_ADMIN_PASSWORD=" + $admin) |
  Set-Content -Encoding ascii ".env"
Write-Host "Wrote .env. First admin password: $admin"
Write-Host "Set BOOTSTRAP_ADMIN_EMAIL in .env, and COOKIE_SECURE=false if you use plain http://localhost."
