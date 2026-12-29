<#
.SYNOPSIS
  NEXUS Secure SSH - Windows client setup (Windows 10/11, PowerShell 5.1+).

.DESCRIPTION
  1. Checks PowerShell, Windows OpenSSH client, ssh-agent, Tailscale.
  2. Creates an Ed25519 key WITH a passphrase (refuses a key without one). The private key never leaves this PC.
  3. Restricts the private key file to the current user (icacls).
  4. Pins the server host key in known_hosts (StrictHostKeyChecking yes stays on).
  5. Writes the "nexus-server" entry in %USERPROFILE%\.ssh\config.
  6. Loads the key into ssh-agent (optional) and prints the PUBLIC key + this PC's Tailscale IP to send to the admin.
  Run it in a normal (non-admin) PowerShell. Only enabling the ssh-agent service needs an elevated PowerShell.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Setup-NexusSSH.ps1 -ServerTailscaleIP "100.x.y.z" -ServerUser "user" `
    -ServerHostKey "ssh-ed25519 AAAA..." -ExpectedFingerprint "SHA256:..."
  (Bypass applies to this one process only; the system policy is not changed.)
  ssh nexus-server
#>
[CmdletBinding()]
param(
  # Tailscale IPv4 of the server
  [Parameter(Mandatory = $true)][string]$ServerTailscaleIP,
  [Parameter(Mandatory = $true)][string]$ServerUser,
  [string]$HostAlias = "nexus-server",
  # On the server: cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub
  [Parameter(Mandatory = $true)][string]$ServerHostKey,
  # On the server: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub   (the SHA256:... part)
  [Parameter(Mandatory = $true)][string]$ExpectedFingerprint
)
# "Continue", not "Stop": in Windows PowerShell 5.1 any stderr output of a native program (ssh -V, ssh-keygen,
# ssh-add, tailscale) becomes a terminating error under "Stop". Every step below checks its own result.
$ErrorActionPreference = "Continue"
function Ok($m)   { Write-Host "[ OK ] $m" -ForegroundColor Green }
function Warn($m) { Write-Host "[WARN] $m" -ForegroundColor Yellow }
function Fail($m) { Write-Host "[FAIL] $m" -ForegroundColor Red }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$sshDir = Join-Path $env:USERPROFILE ".ssh"
$key = Join-Path $sshDir "id_ed25519"

Write-Host "`n=== NEXUS Secure SSH - Windows setup ===`n"
# ---------------------------------------------------------------- 1. prerequisites
Ok "PowerShell $($PSVersionTable.PSVersion)"
$ssh = Get-Command ssh.exe -ErrorAction SilentlyContinue
if (-not $ssh) {
  Fail "OpenSSH Client not found. Install it (elevated PowerShell):"
  Write-Host "     Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0"
  exit 1
}
Ok "OpenSSH client: $(cmd.exe /c "ssh -V 2>&1")"

$ts = Get-Command tailscale.exe -ErrorAction SilentlyContinue
if (-not $ts -and (Test-Path "$env:ProgramFiles\Tailscale\tailscale.exe")) { $ts = Get-Item "$env:ProgramFiles\Tailscale\tailscale.exe" }
$myTsIp = $null
if ($ts) {
  $tsPath = if ($ts.Source) { $ts.Source } else { $ts.FullName }
  $myTsIp = (& $tsPath ip -4 2>$null | Where-Object { $_ -is [string] } | Select-Object -First 1)
  if ($myTsIp) { Ok "Tailscale connected, this PC: $myTsIp" } else { Warn "Tailscale installed but not logged in. Open Tailscale and log in to the NEXUS tailnet." }
} else {
  Warn "Tailscale not found. Install from https://tailscale.com/download/windows and log in with the NEXUS tailnet account."
}

$agent = Get-Service ssh-agent -ErrorAction SilentlyContinue
if ($agent -and $agent.StartType -eq "Disabled") {
  if ($isAdmin) { Set-Service ssh-agent -StartupType Automatic; Start-Service ssh-agent; Ok "ssh-agent enabled" }
  else { Warn "ssh-agent is disabled. Optional: in an elevated PowerShell run: Set-Service ssh-agent -StartupType Automatic; Start-Service ssh-agent" }
} elseif ($agent) { if ($agent.Status -ne "Running") { try { Start-Service ssh-agent } catch {} }; Ok "ssh-agent: $((Get-Service ssh-agent).Status)" }

# ---------------------------------------------------------------- 2. key
if (-not (Test-Path $sshDir)) { New-Item -ItemType Directory -Path $sshDir | Out-Null }
if (Test-Path $key) {
  Ok "Existing key found: $key (reused)"
} else {
  Write-Host "`nCreating Ed25519 key. ENTER A STRONG PASSPHRASE when asked (required).`n"
  & ssh-keygen.exe -t ed25519 -a 100 -C "$($env:USERNAME)@$($env:COMPUTERNAME)-nexus" -f $key
  if ($LASTEXITCODE -ne 0) { Fail "ssh-keygen failed"; exit 1 }
}
# Check the private key header: OpenSSH keys store the KDF name; "none" = no passphrase, "bcrypt" = protected.
# (Not "ssh-keygen -P ''": Windows PowerShell 5.1 drops empty arguments to native programs.)
function Test-KeyEncrypted([string]$Path) {
  $b64 = (Get-Content $Path | Where-Object { $_ -notmatch '^-----' }) -join ''
  $txt = [Text.Encoding]::ASCII.GetString([Convert]::FromBase64String($b64))
  return $txt.Contains('bcrypt')
}
if (-not (Test-KeyEncrypted $key)) {
  Fail "The private key has NO passphrase. Add one now:"
  & ssh-keygen.exe -p -f $key
  if (-not (Test-KeyEncrypted $key)) { Fail "Still no passphrase - aborting."; exit 1 }
}
Ok "Private key is passphrase-protected"

# ---------------------------------------------------------------- 3. permissions
& icacls.exe $key /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null
Ok "Private key access limited to $($env:USERNAME)"

# ---------------------------------------------------------------- 4. known_hosts (host key pinning)
$kh = Join-Path $sshDir "known_hosts"
$entry = "$ServerTailscaleIP $ServerHostKey"
$tmp = New-TemporaryFile; Set-Content -Path $tmp.FullName -Value $entry -Encoding ascii
$fp = ((& ssh-keygen.exe -lf $tmp.FullName) -split " ")[1]; Remove-Item $tmp.FullName
if ($fp -ne $ExpectedFingerprint) { Fail "Host key fingerprint mismatch ($fp) - script altered? Aborting."; exit 1 }
$existing = if (Test-Path $kh) { Get-Content $kh } else { @() }
$conflict = $existing | Where-Object { $_ -match "^$([regex]::Escape($ServerTailscaleIP))[ ,]" -and $_ -notmatch [regex]::Escape(($ServerHostKey -split " ")[1]) }
if ($conflict) { Warn "known_hosts already has a DIFFERENT key for $ServerTailscaleIP. Investigate before connecting (possible MITM or reinstalled server)." }
if (-not ($existing -contains $entry)) { Add-Content -Path $kh -Value $entry -Encoding ascii }
Ok "Server host key pinned ($ExpectedFingerprint)"

# ---------------------------------------------------------------- 5. ssh config
$cfg = Join-Path $sshDir "config"
$block = @"

Host $HostAlias
    HostName $ServerTailscaleIP
    User $ServerUser
    IdentityFile ~/.ssh/id_ed25519
    IdentitiesOnly yes
    ServerAliveInterval 30
    ServerAliveCountMax 3
    StrictHostKeyChecking yes
    HostKeyAlgorithms ssh-ed25519
    ForwardAgent no
    ForwardX11 no
"@
$cur = if (Test-Path $cfg) { Get-Content $cfg -Raw } else { "" }
if ($cur -match "(?m)^Host\s+$([regex]::Escape($HostAlias))\s*$") {
  Warn "Host $HostAlias already in $cfg - left unchanged. Compare with:`n$block"
} else {
  if (Test-Path $cfg) { Copy-Item $cfg "$cfg.bak-$(Get-Date -Format yyyyMMddHHmmss)" }
  Add-Content -Path $cfg -Value $block -Encoding ascii
  Ok "Added Host $HostAlias to $cfg"
}

# ---------------------------------------------------------------- 6. agent + output
if ((Get-Service ssh-agent -ErrorAction SilentlyContinue).Status -eq "Running") {
  Write-Host "`nLoading key into ssh-agent (enter passphrase):"; & ssh-add.exe $key
}
$pub = Get-Content "$key.pub"
$pubfp = & ssh-keygen.exe -lf "$key.pub"
try { Set-Clipboard -Value $pub; $clip = " (copied to clipboard)" } catch { $clip = "" }
Write-Host "`n================= SEND THESE TO THE SERVER ADMIN =================" -ForegroundColor Cyan
Write-Host "PUBLIC key$clip  (never send id_ed25519 without .pub):"
Write-Host $pub
Write-Host "Fingerprint: $pubfp"
Write-Host "Windows Tailscale IP: $(if ($myTsIp) { $myTsIp } else { '(log in to Tailscale first)' })"
Write-Host "==================================================================`n"
Write-Host "On the server:  /opt/nexus-security/scripts/add_authorized_key.sh '<public key>'"
Write-Host "Then connect:   ssh $HostAlias      or   ssh $ServerUser@$ServerTailscaleIP"
if ($myTsIp) {
  $t = Test-NetConnection -ComputerName $ServerTailscaleIP -Port 22 -WarningAction SilentlyContinue
  if ($t.TcpTestSucceeded) { Ok "TCP 22 reachable over Tailscale" } else { Warn "TCP 22 not reachable yet (Tailscale ACL grant for this PC missing?)" }
}
