<#
Publish the current workspace to a GitHub repository using the GitHub CLI.

Usage (PowerShell):
  ./scripts/publish_to_github.ps1 -Owner djcoraanco -Repo korrith -Visibility private

What it does:
- Ensures `git` is initialized and commits changes (if no commits exist).
- Creates a sensible `.gitignore` if missing.
- Searches the tree for common secret patterns and reports any hits.
- Creates the repo with `gh repo create <owner>/<repo>` and pushes `main`.

Important security note: the script WILL NOT remove detected secrets automatically.
If secrets are found, stop and remove them (or move them out) before pushing.
#>

param(
  [Parameter(Mandatory=$true)] [string] $Owner,
  [Parameter(Mandatory=$true)] [string] $Repo,
  [ValidateSet('public','private')] [string] $Visibility = 'private'
)

function Abort([string]$msg){ Write-Error $msg; exit 1 }

Push-Location -LiteralPath (Resolve-Path -Path "..").ProviderPath 2>$null | Out-Null
try {
  if (-not (Get-Command git -ErrorAction SilentlyContinue)) { Abort "git not found in PATH." }
  if (-not (Get-Command gh -ErrorAction SilentlyContinue)) { Abort "gh (GitHub CLI) not found in PATH. Install from https://cli.github.com/." }

  # Ensure repo root
  $root = Resolve-Path -Path '.'
  Write-Host "Repo root: $root"

  # Create .gitignore if missing
  $gi = Join-Path $root '.gitignore'
  if (-not (Test-Path $gi)) {
    Write-Host "Creating basic .gitignore"
    @"
node_modules/
.env
.env.*
.next/
dist/
build/
*.pem
*.key
.DS_Store
"@ | Out-File -FilePath $gi -Encoding utf8
  }

  # Search for common secret patterns
  Write-Host "Scanning for likely secrets (this is a heuristic; inspect results)" -ForegroundColor Yellow
  $patterns = 'ANTHROPIC_API_KEY','sk-','BEGIN PRIVATE KEY','BEGIN RSA PRIVATE KEY','PRIVATE KEY','-----BEGIN PRIVATE KEY','password=','AUTH_TOKEN','KORRITH_SIGNER_CREDENTIAL'
  $hits = @()
  foreach ($p in $patterns) {
    try { $r = Select-String -Path "**/*" -Pattern $p -SimpleMatch -NotMatch 'node_modules' -ErrorAction SilentlyContinue } catch { $r = $null }
    if ($r) { $hits += $r }
  }
  if ($hits.Count -gt 0) {
    Write-Host "Potential secrets found:" -ForegroundColor Red
    $hits | Select-Object Path, LineNumber, Line | Format-Table -AutoSize
    Write-Host "Remove or rotate these secrets before pushing. Aborting." -ForegroundColor Red
    exit 2
  }

  # Initialize git if needed
  $isRepo = git rev-parse --is-inside-work-tree 2>$null
  if ($LASTEXITCODE -ne 0) {
    Write-Host "Initializing new git repository"
    git init
    git checkout -b main
  }

  # Stage and commit
  git add --all
  if ((git rev-parse --verify HEAD 2>$null) -ne $null) {
    Write-Host "Committing changes"
    git commit -m "chore: repository sync" --allow-empty -q
  } else {
    Write-Host "Creating initial commit"
    git commit -m "chore: initial import" --allow-empty -q
  }

  # Create repo with gh and push
  $full = "$Owner/$Repo"
  Write-Host "Creating GitHub repo $full ($Visibility) and pushing main branch"
  gh repo create $full --$Visibility --source=. --remote=origin --push

  Write-Host "Done. Repository created and pushed to origin/$((git rev-parse --abbrev-ref HEAD).Trim())"
} finally { Pop-Location }
