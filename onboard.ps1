# HomeHub onboarding for a Windows computer (T-033). Lives in the owner's APPROVAL repository (GitHub Pages), never
# on the hub. His approval page builds the line that downloads this file, compares its SHA-256 (computed by the page)
# and only then runs it, as HIS user (not "Run as administrator"). Safe to run again: a second run = "check this
# computer".
#   1. Python (stage 0, per user) when no Python 3.9+ is here: the helper needs it. winget, the official package.
#   2. The helper from the approval site, run only when its SHA-256 is the one the page computed.
#   3. First time only: the helper's set-up with the one-time set-up code (in $env:HOMEHUB_SETUP_TOKEN, never an
#      argument); it pins the approval passkeys the page printed (you type the org's name).
#   4. `homehub.py install`: the helper takes the PLATFORM install list only with your passkey's authorization (checked
#      on this computer), installs what is missing for this user (winget, per user), queues admin items, opens each
#      sign-in and sends the hub a report (words only). T-034: ONE Bitwarden sign-in (the Bitwarden CLI is on the
#      platform list) can stand in for the Tailscale and GitHub sign-ins: the helper reads two items from your vault
#      folder "Project registry" and puts each into that tool's own store, then locks Bitwarden again (Claude Code:
#      /login). T-036: also your phone's SSH PUBLIC key (item "Project registry phone SSH key"): no pasting.
#   5. Offers the ADMIN COPY of the helper (C:\ProgramData\HomeHub-helper-admin, admin-only; T-036: its own name - the
#      old C:\ProgramData\HomeHub was the old hub's data folder) + its admin-only Windows task "HomeHub admin helper"
#      (T-037: it takes the actions you SIGN on your approval page - pause NordVPN, admin items, helper update /
#      restart - checked with its own pinned keys, no SSH needed) + OpenSSH (key only, only on the Tailscale
#      interface; the fallback). That one step asks Windows for admin rights: the UAC prompt is yours to click.
# It never asks for or reads a password, and runs nothing the hub sends.
param(
  [Parameter(Mandatory = $true)][string]$Page,
  [Parameter(Mandatory = $true)][string]$HelperSha,
  [string]$Hub = "",
  [string]$Machine = "",
  [string]$Approver = "",
  [string]$Keys = "",
  [switch]$NoSsh
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$Helper = "homehub_helper.py"
$Dir = Join-Path $env:APPDATA "homehub-helper"
$Launcher = Join-Path $Dir "homehub.py"
$PyId = "Python.Python.3.12"
$TailscaleNet = "'100.64.0.0/10', 'fd7a:115c:a1e0::/48'"   # Tailscale's own address ranges (IPv4 + IPv6)
$WingetFlags = @("--exact", "--silent", "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity", "--source", "winget")

$TsKey = ""   # T-034: the Tailscale key file from Bitwarden (admin-only folder); deleted on every way out
function Say([string]$t) { Write-Host $t }
function Clear-TsKey { if ($script:TsKey) { Remove-Item -LiteralPath $script:TsKey -Force -ErrorAction SilentlyContinue } }
function Fail([string]$t) { Clear-TsKey; Write-Host "Not done: $t" -ForegroundColor Red; exit 1 }
$AdminName = "HomeHub-helper-admin"   # T-036: the admin folder's own name (the helper's ADMIN_NAME)
$AdminTask = "HomeHub admin helper"   # T-037: the admin-only Windows task that runs the admin copy
$UserTask = "HomeHub helper"          # T-031: your own task (the helper's TASK), at sign-in, as you

# every value from the line is checked before use (the line is the owner's, but a mistake must stop here)
if ($Page -notmatch '^https://[a-z0-9](?:[a-z0-9-]{0,38})\.github\.io/(?:[A-Za-z0-9._-]{1,100}/)?$' -and
    $Page -notmatch '^http://127\.0\.0\.1:[0-9]{1,5}/$') { Fail "the approval page's address isn't one this script takes." }
if ($HelperSha -notmatch '^[0-9a-fA-F]{64}$') { Fail "the helper's SHA-256 is missing." }
if ($Machine -and $Machine -notmatch '^[a-z0-9][a-z0-9-]{0,39}$') { Fail "the machine id isn't right." }
if ($Hub -and $Hub -notmatch '^https://[a-z0-9.-]{1,253}(:[0-9]{1,5})?$') { Fail "the hub address isn't right." }
if ($Approver -and $Approver -notmatch '^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$') { Fail "the approval repository isn't right." }
if ($Keys -and $Keys -notmatch '^SHA256:[A-Za-z0-9+/]{43}(,SHA256:[A-Za-z0-9+/]{43}){1,9}$') { Fail "the key fingerprints aren't right." }

function Test-Admin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
if (Test-Admin) { Fail "run this in a NORMAL PowerShell window (not 'Run as administrator'): your projects run as you, and per-user installs belong to you." }

function Update-PathNow {
  $m = [Environment]::GetEnvironmentVariable("Path", "Machine")
  $u = [Environment]::GetEnvironmentVariable("Path", "User")
  $env:Path = "$m;$u;$env:Path"
}

# a real Python 3.9+ (the Microsoft Store's "python" stub prints nothing useful and doesn't count)
function Find-Python {
  # a hashtable, never an array: PowerShell would unroll a one-item array into a plain string
  foreach ($c in @(@{ exe = "py"; args = @("-3") }, @{ exe = "python"; args = @() })) {
    $cmd = Get-Command $c.exe -ErrorAction SilentlyContinue
    if (-not $cmd -or $cmd.Source -like "*\WindowsApps\*") { continue }
    $a = $c.args
    try { $v = & $cmd.Source @a -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null } catch { continue }
    if ($v -match '^3\.(\d+)$' -and [int]$Matches[1] -ge 9) { return @{ exe = $cmd.Source; args = $a } }
  }
  return $null
}

$winget = Get-Command winget -ErrorAction SilentlyContinue
if (-not $winget) { Fail "winget isn't here. Install 'App Installer' from the Microsoft Store (it brings winget), then run this line again." }

# 1. Python for this user (stage 0: the helper needs it; the platform list then keeps it at its exact version)
$py = Find-Python
if (-not $py) {
  Say "Installing Python for this user ($PyId, the official package via winget) ..."
  & $winget.Source install --id $PyId --scope user @WingetFlags
  Update-PathNow
  $py = Find-Python
  if (-not $py) { Fail "Python didn't install. Open a NEW PowerShell window and run this line again." }
}
$pyExe = $py.exe
$pyArgs = $py.args

# 2. the helper from the approval site, run only when its hash is the one the page computed
$tmp = Join-Path $env:TEMP ("hh-" + [guid]::NewGuid())
New-Item -ItemType Directory $tmp | Out-Null
$hf = Join-Path $tmp $Helper
Invoke-WebRequest -UseBasicParsing -Uri ($Page + $Helper) -OutFile $hf
if ((Get-FileHash -Algorithm SHA256 $hf).Hash -ne $HelperSha) { Fail "hash mismatch: the helper was NOT run." }

# 3. first time only: the set-up (the one-time code is in $env:HOMEHUB_SETUP_TOKEN; the helper removes it at once)
if (-not (Test-Path (Join-Path $Dir "config.json"))) {
  if (-not $env:HOMEHUB_SETUP_TOKEN -or -not $Hub -or -not $Machine -or -not $Approver -or -not $Keys) {
    Fail "this computer isn't set up yet: make the line on your approval page WITH a set-up code from your hub."
  }
  & $pyExe @pyArgs $hf enrol "--hub=$Hub" "--machine=$Machine" "--approver=$Approver" "--keys=$Keys"
  if ($LASTEXITCODE -ne 0) { Fail "the set-up didn't finish (see above)." }
}
Remove-Item Env:HOMEHUB_SETUP_TOKEN -ErrorAction SilentlyContinue
if (-not (Test-Path $Launcher)) { Fail "the helper isn't set up in $Dir." }

# 4. check this computer: the platform list (passkey-authorized, checked by the helper), per-user installs, sign-ins
#    T-034: when the admin step (5) will be offered, the helper may put the Tailscale auth key from Bitwarden into a
#    folder only Administrators + SYSTEM can read (you may only add and delete a file there); the elevated step lets
#    Tailscale read it (--auth-key=file:..., never on a command line) and deletes it at once. T-036: your phone's SSH
#    PUBLIC key comes from Bitwarden too (no pasting); a public key is no secret.
#    Everything from here runs in try / finally: the key file is deleted on every way out, Ctrl+C and Fail included.
try {
$pd = [Environment]::GetFolderPath("CommonApplicationData")
$adminDir = Join-Path $pd $AdminName
$adminCopy = Join-Path $adminDir "homehub.py"
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if ($me -notmatch '^S-1-5-21-[0-9]{1,10}(-[0-9]{1,10}){2,4}$') { Fail "this Windows account's id looks unusual: set the admin step up by hand." }
# the machine id for the admin copy (signed actions name it): from the line, else from this helper's own config
$mid = $Machine
if (-not $mid) {
  try { $mid = [string]((Get-Content -Raw -LiteralPath (Join-Path $Dir "config.json")) | ConvertFrom-Json).machine } catch { $mid = "" }
}
if ($mid -notmatch '^[a-z0-9][a-z0-9-]{0,39}$') { $mid = "" }
$sshd = Get-Service sshd -ErrorAction SilentlyContinue
$fw = Get-NetFirewallRule -Name "HomeHub-SSH-Tailscale" -ErrorAction SilentlyContinue
# the admin copy is admin-only: you can't look into its folder, only at its outbox (readable by you) - the admin task
# writes outbox\results.json while it runs
$adminLive = Test-Path -LiteralPath (Join-Path $adminDir "outbox\results.json")
$offerAdmin = (-not $NoSsh -and (-not $sshd -or -not $fw -or -not $adminLive))
$vaultArgs = @()
$knowsVault = Select-String -LiteralPath (Join-Path $Dir $Helper) -SimpleMatch '"--vault-dir"' -Quiet -ErrorAction SilentlyContinue
$knowsPhone = Select-String -LiteralPath (Join-Path $Dir $Helper) -SimpleMatch '"--phone-key-out"' -Quiet -ErrorAction SilentlyContinue
$kf = Join-Path $tmp "phone.pub"
if ($offerAdmin -and $Approver -and $Keys -and $knowsVault) {
  $kd = Join-Path $tmp "vault"
  New-Item -ItemType Directory $kd | Out-Null
  $icaclsU = Join-Path ([Environment]::SystemDirectory) "icacls.exe"
  & $icaclsU $kd /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*${me}:(RD,WD,DC)"
  if ($LASTEXITCODE -eq 0) {
    $TsKey = Join-Path $kd "tailscale.key"
    $vaultArgs = @("--vault-dir=$kd")
  } else { Say "(The folder for the Tailscale key couldn't be locked: Tailscale gets its normal sign-in.)" }
  if ($knowsPhone) { $vaultArgs += @("--phone-key-out=$kf") }
}
& $pyExe @pyArgs $Launcher install @vaultArgs
$code = $LASTEXITCODE
Update-PathNow

# T-036: NordVPN blocks connections coming IN over Tailscale (SSH from your phone), even disconnected - said plainly
$nord = @(Get-Service -Name "nordvpn-service", "nordsec-threatprotection-service" -ErrorAction SilentlyContinue)
if ($nord.Count) {
  Say ""
  Say "NordVPN is installed here ($(($nord | ForEach-Object { $_.Name + ': ' + $_.Status }) -join ', '))."
  Say "Its services block connections coming IN over Tailscale (SSH from your phone), even while NordVPN is"
  Say "disconnected. Once the admin step below is done, pause it from your hub: Projects -> this machine -> Send an"
  Say "action -> Pause NordVPN (it turns itself back on when the minutes are up). If NordVPN's Meshnet is on, turn it"
  Say "off in the NordVPN app: it takes Tailscale's addresses (100.64.0.0/10)."
}

# 5. The ADMIN COPY + its admin-only task + SSH. Asked, never forced; ONE UAC prompt runs a FIXED script (values
#    checked above, embedded as text). Everything the elevated step runs is admin-owned: the helper is COPIED into
#    C:\ProgramData\HomeHub-helper-admin (Administrators + SYSTEM only, by SID) and its SHA-256 checked THERE; Python is
#    the all-users one under Program Files; winget, icacls and PowerShell by their absolute system paths; PSModulePath
#    = the system modules only. The admin copy pins the approval keys itself (you type the org's name in that window).
#    Every step is safe to run again; the window stays open at the end and names the step that failed, if one did.
if ($offerAdmin) {
  if (-not $Approver -or -not $Keys) {
    Say "To set up the admin step, make this line again on your approval page (it adds your approval keys)."
  } else {
    Say ""
    Say "ADMIN STEP. Some things need admin rights: admin items of your install list (Tailscale itself, for example)"
    Say "and pausing NordVPN. For those, this computer gets:"
    Say "  - an admin-only copy of the helper in $adminDir,"
    Say "  - a Windows task '$AdminTask' that runs it at every start (as SYSTEM). It only takes actions you SIGN with"
    Say "    your approval passkey on your approval page, checks each with your pinned keys, and runs only its own code,"
    Say "  - SSH as a fallback: key only (no passwords), only on the Tailscale network."
    Say "Windows asks you once (UAC)."
    $ans = Read-Host "Set this up now? y = yes / n = not now [n]"
    if ($ans -match '^(y|yes)$') {
      $pub = ""
      if (Test-Path -LiteralPath $kf) {
        $pub = ((Get-Content -Raw -LiteralPath $kf) -replace '\s+', ' ').Trim()
        if ($pub -notmatch '^(ssh-ed25519|ecdsa-sha2-nistp256) [A-Za-z0-9+/]{60,200}={0,2}( [A-Za-z0-9._@-]{1,64})?$') { $pub = "" }
      }
      if ($pub) {
        $parts = $pub.Split(" ")
        Say "Your phone's SSH PUBLIC key from Bitwarden: $($parts[0]) ...$($parts[1].Substring($parts[1].Length - 12))$(if ($parts.Count -gt 2) { ' (' + $parts[2] + ')' })"
        $use = Read-Host "Let that phone sign in over SSH (admin, Tailscale only)? y = yes / n = no [y]"
        if ($use -match '^(n|no)$') { $pub = "" }
      } else {
        Say "Your phone's SSH key wasn't found in Bitwarden (item 'Project registry phone SSH key': a Secure note with"
        Say "the one line, or an SSH key item). Paste your PHONE's SSH PUBLIC key instead (one line, starts with ssh-ed25519"
        Say "or ecdsa-sha2-nistp256; NEVER a private key), or press Enter to keep the keys SSH already has:"
        $pub = (Read-Host "Public key").Trim()
        if ($pub -and $pub -notmatch '^(ssh-ed25519|ecdsa-sha2-nistp256) [A-Za-z0-9+/]{60,200}={0,2}( [A-Za-z0-9._@-]{1,64})?$') {
          Fail "that isn't one SSH public key line: nothing was set up (run this line again to try again)."
        }
      }
      $tk = if ($TsKey -and (Test-Path -LiteralPath $TsKey)) { $TsKey } else { "" }
      $userPy = Join-Path $env:LOCALAPPDATA "Programs\Python\Python312\python.exe"
      # T-038 review: every path put inside '...' in the elevated script must have a plain shape. Windows PowerShell
      # also takes the curly quotes (U+2018..U+201B) as quotes, and TEMP / LOCALAPPDATA can be set by anything running
      # as you, so only drive:\ + letters, digits, space and _ . ~ ( ) - \ pass; anything else = no set-up.
      $af = Join-Path $env:TEMP ("homehub-admin-" + [guid]::NewGuid() + ".txt")
      foreach ($pp in @($af, $kf, $hf, $userPy) + @($tk | Where-Object { $_ })) {
        if ($pp -notmatch '^[A-Za-z]:\\[A-Za-z0-9 _.~()\\-]+\z') { Fail "a folder of this user has unusual characters in its name ($pp): the admin step only takes plain folder names (letters, digits, space, _ . ~ ( ) -). Set it up by hand." }
      }
      Set-Content -Path $kf -Value $pub -Encoding ascii
      $admin = @"
`$ErrorActionPreference = 'Stop'
`$sys = [Environment]::SystemDirectory
`$env:PSModulePath = Join-Path `$sys 'WindowsPowerShell\v1.0\Modules'
`$icacls = Join-Path `$sys 'icacls.exe'
`$step = 'start'
function Must([string]`$what) { if (`$LASTEXITCODE -ne 0) { throw "`$what failed (exit `$LASTEXITCODE)" } }
function Done([int]`$rc) { Write-Host ''; Read-Host 'Press Enter to close this window'; exit `$rc }
try {   # every step below: a failure names its step and keeps the window open (catch at the end)
`$pf = [Environment]::GetFolderPath('ProgramFiles')
`$pd = [Environment]::GetFolderPath('CommonApplicationData')
`$d = Join-Path `$pd '$AdminName'
# 1. the admin-only folder. One that exists WITHOUT our marker + ACL is never deleted or reused: stop, you remove it.
#    A new one is made under a random name, locked (owner + ACL by SID), checked EMPTY (no children, no reparse
#    point), marked, and only then renamed into place.
`$step = '1. the admin-only folder'
`$ok = @('S-1-5-32-544', 'S-1-5-18')
function Locked([string]`$p) {
  `$it = Get-Item -LiteralPath `$p -Force
  if (`$it.Attributes -band [IO.FileAttributes]::ReparsePoint) { return `$false }
  `$acl = Get-Acl -LiteralPath `$p
  if (`$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin `$ok) { return `$false }
  foreach (`$r in `$acl.Access) { if (`$r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin `$ok) { return `$false } }
  return `$true
}
`$mark = '.homehub-admin-folder'
if (Test-Path -LiteralPath `$d) {
  if (-not (Locked `$d) -or -not (Test-Path -LiteralPath (Join-Path `$d `$mark))) {
    Write-Host "STOPPED: `$d already exists but this set-up didn't make it (or other accounts can change it). Nothing was changed: remove that folder yourself (as admin), then run the line again."
    Done 4
  }
  Write-Host "OK: `$d is there (made by this set-up)."
} else {
  `$n = Join-Path `$pd ('HomeHub-new-' + [guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path `$n | Out-Null
  & `$icacls `$n /setowner '*S-1-5-32-544'; Must 'icacls setowner'
  & `$icacls `$n /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F'; Must 'icacls grant'
  if (@(Get-ChildItem -LiteralPath `$n -Force).Count -ne 0) { throw 'the new folder is not empty' }
  if (-not (Locked `$n)) { throw 'the new folder still lets other accounts in' }
  Set-Content -LiteralPath (Join-Path `$n `$mark) -Value 'made by the HomeHub onboarding package' -Encoding ascii
  Rename-Item -LiteralPath `$n -NewName '$AdminName'
  if (-not (Locked `$d)) { throw 'the admin folder still lets other accounts in' }
  Write-Host "Made `$d (Administrators + SYSTEM only)."
}
# 1b. (T-036) the T-033 admin folder C:\ProgramData\HomeHub: ONLY when this set-up made it (our marker + admin-only ACL)
#     its state moves here and the files we made there go; the folder itself goes only when nothing else is left. A
#     HomeHub folder without our marker (the old hub's data) is never touched.
`$step = '1b. moving the old admin folder'
`$old = Join-Path `$pd 'HomeHub'
if ((Test-Path -LiteralPath `$old) -and (Locked `$old) -and (Test-Path -LiteralPath (Join-Path `$old `$mark))) {
  foreach (`$f in @('trust.json', 'platform.json', 'update.json', 'projects.json', 'accepted.log', 'actions.json')) {
    `$src = Join-Path `$old `$f
    if ((Test-Path -LiteralPath `$src) -and -not (Test-Path -LiteralPath (Join-Path `$d `$f))) { Copy-Item -LiteralPath `$src -Destination (Join-Path `$d `$f) }
  }
  foreach (`$f in @('homehub.py', 'homehub.py.prev', 'homehub.py.new', 'trust.json', 'trust.json.tmp', 'platform.json', 'platform.json.tmp', 'update.json', 'update.json.tmp', 'projects.json', 'projects.json.tmp', 'accepted.log', 'admin.json', 'update_failed', 'selftest_tries', `$mark)) {
    Remove-Item -LiteralPath (Join-Path `$old `$f) -Force -ErrorAction SilentlyContinue
  }
  Get-ChildItem -LiteralPath `$old -Force -Filter 'tailscale-*.key' | Remove-Item -Force -ErrorAction SilentlyContinue
  if (@(Get-ChildItem -LiteralPath `$old -Force).Count -eq 0) { Remove-Item -LiteralPath `$old -Force; Write-Host "Moved the old admin folder `$old here and removed it." }
  else { Write-Host "Moved the admin state from `$old; that folder still holds files this set-up didn't make, so it stays (look at it yourself)." }
} elseif (Test-Path -LiteralPath `$old) { Write-Host "(`$old wasn't made by this set-up: left alone.)" }
# 1c. (T-037) the inbox (you may only ADD a file: your helper hands on the actions you signed) and the outbox (you may
#     only READ it: the admin copy's result words). Nothing in them is trusted: the admin copy checks every action.
#     OWNER RIGHTS (S-1-3-4) = write only: as the owner of a file he made there he gets no read / no change of its ACL.
`$step = '1c. the inbox and outbox'
foreach (`$b in @('inbox', 'outbox')) {
  `$bp = Join-Path `$d `$b
  if (-not (Test-Path -LiteralPath `$bp)) { New-Item -ItemType Directory -Path `$bp | Out-Null }
  if ((Get-Item -LiteralPath `$bp -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "`$bp is a link" }
}
& `$icacls (Join-Path `$d 'inbox') /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*${me}:(WD)' '*${me}:(OI)(IO)(W)' '*S-1-3-4:(OI)(IO)(W)'; Must 'icacls inbox'
& `$icacls (Join-Path `$d 'outbox') /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*${me}:(OI)(CI)(RX)'; Must 'icacls outbox'
# 2. winget by its package folder (admin-owned), never the per-user alias
`$step = '2. winget'
`$wg = Join-Path (Get-AppxPackage Microsoft.DesktopAppInstaller).InstallLocation 'winget.exe'
if (-not `$wg.StartsWith((Join-Path `$pf 'WindowsApps') + '\') -or -not (Test-Path -LiteralPath `$wg)) { throw 'winget not found in its system folder' }
# 3. the all-users Python (Program Files) for the admin copy: the newest Python3NN there (3.9+). T-036: a Python 3.12
#    installed for you alone blocks the all-users 3.12 (winget fails); then Python 3.13 for all users, which can sit
#    next to it; if that fails too, the window says what to do.
`$step = '3. Python for all users'
function AllPy {
  `$best = `$null
  foreach (`$x in @(Get-ChildItem -LiteralPath `$pf -Directory -Filter 'Python3*' -ErrorAction SilentlyContinue)) {
    if (`$x.Name -match '^Python3([0-9]{1,2})$' -and [int]`$Matches[1] -ge 9 -and (Test-Path -LiteralPath (Join-Path `$x.FullName 'python.exe'))) {
      if (-not `$best -or [int]`$Matches[1] -gt `$best.v) { `$best = @{ v = [int]`$Matches[1]; exe = (Join-Path `$x.FullName 'python.exe') } }
    }
  }
  if (`$best) { return `$best.exe } else { return '' }
}
`$py = AllPy
if (-not `$py) {
  & `$wg install --id $PyId --scope machine --exact --silent --accept-package-agreements --accept-source-agreements --disable-interactivity --source winget
  if (`$LASTEXITCODE -ne 0) {
    Write-Host "Python 3.12 for all users didn't install (winget said `$LASTEXITCODE)."
    if (Test-Path -LiteralPath '$userPy') { Write-Host 'A Python 3.12 installed for you alone is here and blocks it. Trying Python 3.13 for all users (it sits next to it) ...' }
    & `$wg install --id Python.Python.3.13 --scope machine --exact --silent --accept-package-agreements --accept-source-agreements --disable-interactivity --source winget
  }
  `$py = AllPy
  if (-not `$py) { throw "Python for all users didn't install. Fix: Settings -> Apps -> Installed apps -> uninstall the Python 3.12 that was installed for you alone, run this onboarding line again (it installs Python for all users), then run: python %APPDATA%\homehub-helper\homehub.py autostart" }
}
Write-Host "OK: Python for all users: `$py"
# 4. the admin copy: copied in, THEN its hash checked in the admin-only folder
`$step = '4. the admin copy'
`$c = Join-Path `$d 'homehub.py'
Copy-Item -LiteralPath '$hf' -Destination `$c -Force
if ((Get-FileHash -Algorithm SHA256 -LiteralPath `$c).Hash -ne '$HelperSha') { Remove-Item -LiteralPath `$c -Force; throw 'hash mismatch: the admin copy was NOT made' }
& `$icacls `$c /inheritance:r /grant:r '*S-1-5-32-544:F' '*S-1-5-18:F'; Must 'icacls (admin copy)'
if (-not (Locked `$c)) { throw 'the admin copy still lets other accounts in' }
# 5. the admin copy pins the approval keys itself (you type the org's name here) + this machine's id, then shows what
#    waits (typed yes)
`$step = '5. confirming the machine id of this computer'
# review of 4eb47f1: the id the admin copy takes signed actions for is never taken silently - you type it here
if ('$mid') {
  Write-Host "The admin copy will take only actions you sign for the machine id '$mid' (from $(if ($Machine) { 'the set-up line' } else { "your helper's config" }))."
  if ((Read-Host "Type that machine id to confirm it") -cne '$mid') { throw "the machine id wasn't confirmed: nothing more was set up" }
} else { throw "this computer's machine id isn't known: make the line again on your approval page" }
`$step = '5. pinning your approval keys for the admin copy'
& `$py -I `$c admin-setup '--approver=$Approver' '--keys=$Keys' '--machine=$mid'; Must 'pinning the approval keys for the admin copy'
`$step = '5. admin items'
& `$py -I `$c admin
# 5a. (T-037) the admin-only task: the admin copy's own loop, as SYSTEM, at every start; restarted after a failure.
#     Its program, its file and the task itself can only be changed by admins.
`$step = '5a. the admin task'
Import-Module ScheduledTasks
`$act = New-ScheduledTaskAction -Execute `$py -Argument ('-I "' + `$c + '" admin-service')
`$trg = New-ScheduledTaskTrigger -AtStartup
`$who = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
`$set = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
Register-ScheduledTask -TaskName '$AdminTask' -Action `$act -Trigger `$trg -Principal `$who -Settings `$set -Force | Out-Null
Stop-ScheduledTask -TaskName '$AdminTask' -ErrorAction SilentlyContinue
Start-ScheduledTask -TaskName '$AdminTask'
# T-047: started AND checked (owner 2026-12-20: after onboarding it wasn't running on the Asus)
Start-Sleep -Seconds 5
`$ast = [string](Get-ScheduledTask -TaskName '$AdminTask').State
if (`$ast -eq 'Running') { Write-Host "OK: the task '$AdminTask' is running the admin copy (it takes only actions and helper updates you sign)." }
else { Write-Host "NOTE: the task '$AdminTask' is `$ast, not running. In this admin window: Start-ScheduledTask -TaskName '$AdminTask'" -ForegroundColor Yellow }
# 5b. (T-034) Tailscale signs in with the auth key from Bitwarden. The user's file is opened ONCE, never through a
#     link (FILE_FLAG_OPEN_REPARSE_POINT; a link, a folder, a second hard link or > 512 bytes = not used) and deleted
#     by that same handle (DELETE_ON_CLOSE); the key must look like one (tskey-...); Tailscale reads it from a copy
#     in the admin-only folder (--auth-key=file:, never on a command line), deleted at once, whatever happens.
`$step = '5b. Tailscale sign-in'
`$tk = '$tk'
if (`$tk) {
  `$kt = Join-Path `$d ('tailscale-' + [guid]::NewGuid().ToString('N') + '.key')
  `$key = ''
  try {
    Add-Type -TypeDefinition @'
using System; using System.IO; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class HHKey {
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern SafeFileHandle CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
  [StructLayout(LayoutKind.Sequential, Pack = 4)]
  struct Info { public uint Attr; public long Created, Accessed, Written; public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow; }
  [DllImport("kernel32.dll", SetLastError = true)]
  static extern bool GetFileInformationByHandle(SafeFileHandle h, out Info i);
  public static string Take(string path) {
    // GENERIC_READ + DELETE; share read + delete; OPEN_EXISTING; OPEN_REPARSE_POINT + DELETE_ON_CLOSE
    using (SafeFileHandle h = CreateFileW(path, 0x80000000u | 0x00010000u, 1u | 4u, IntPtr.Zero, 3u, 0x00200000u | 0x04000000u, IntPtr.Zero)) {
      if (h.IsInvalid) return "";
      Info i;
      if (!GetFileInformationByHandle(h, out i) || (i.Attr & 0x410u) != 0 || i.Links != 1 || i.SizeHigh != 0 || i.SizeLow > 512u) return "";
      byte[] b = new byte[i.SizeLow]; int n = 0;
      FileStream fs = new FileStream(h, FileAccess.Read);
      while (n < b.Length) { int r = fs.Read(b, n, b.Length - n); if (r <= 0) break; n += r; }
      return System.Text.Encoding.ASCII.GetString(b, 0, n).Trim();
    }
  }
}
'@
    `$key = [HHKey]::Take(`$tk)
    `$ts = Join-Path `$pf 'Tailscale\tailscale.exe'
    if (`$key -cnotmatch '^tskey-[A-Za-z0-9-]{10,200}$') { Write-Host 'No Tailscale key from Bitwarden here (or not one this set-up wrote): Tailscale asks you to sign in.' }
    elseif (-not (Test-Path -LiteralPath `$ts)) { Write-Host 'Tailscale is not installed yet: the key from Bitwarden was not used (it asks you to sign in later).' }
    else {
      [IO.File]::WriteAllText(`$kt, `$key)
      & `$ts up "--auth-key=file:`$kt"
      if (`$LASTEXITCODE -ne 0) { Write-Host 'Tailscale did not take the key from Bitwarden: sign in to Tailscale the normal way (tailscale login).' }
      else { Write-Host 'Tailscale: signed in with the key from Bitwarden.' }
    }
  } finally { `$key = ''; Remove-Item -LiteralPath `$kt -Force -ErrorAction SilentlyContinue }
}
# 6. sshd: key only. T-036: Automatic BEFORE Start (a Disabled service - e.g. from the old hub - can't start); every
#    step safe to run again
`$step = '6. SSH (OpenSSH server)'
if ((Get-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0').State -ne 'Installed') { Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 | Out-Null }
Set-Service -Name sshd -StartupType Automatic
Start-Service sshd
`$cfg = Join-Path `$pd 'ssh\sshd_config'
`$lines = Get-Content -LiteralPath `$cfg | Where-Object { `$_ -notmatch '^\s*(PasswordAuthentication|KbdInteractiveAuthentication|PubkeyAuthentication|PermitEmptyPasswords)\b' }
Set-Content -LiteralPath `$cfg -Value (@('PasswordAuthentication no', 'KbdInteractiveAuthentication no', 'PubkeyAuthentication yes', 'PermitEmptyPasswords no') + `$lines) -Encoding ascii
`$k = (Get-Content -Raw -LiteralPath '$kf').Trim()
`$ak = Join-Path `$pd 'ssh\administrators_authorized_keys'
if (`$k) {
  if (`$k -notmatch '^(ssh-ed25519|ecdsa-sha2-nistp256) [A-Za-z0-9+/]{60,200}={0,2}( [A-Za-z0-9._@-]{1,64})?$') { throw 'not a public key' }
  `$have = if (Test-Path -LiteralPath `$ak) { @(Get-Content -LiteralPath `$ak | ForEach-Object { (`$_ -split '\s+')[0..1] -join ' ' }) } else { @() }
  if (((`$k -split '\s+')[0..1] -join ' ') -in `$have) { Write-Host 'OK: that phone key is already allowed.' }
  else { Add-Content -LiteralPath `$ak -Value `$k -Encoding ascii; Write-Host 'Added your phone key.' }
}
if (Test-Path -LiteralPath `$ak) { & `$icacls `$ak /inheritance:r /grant:r '*S-1-5-32-544:F' '*S-1-5-18:F' /C; Must 'icacls administrators_authorized_keys' }
# 7. the firewall: port 22 only on the Tailscale interface, only from Tailscale addresses (a rule that exists = set
#    to exactly that, never a second one)
`$step = '7. the firewall rule'
Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue | Disable-NetFirewallRule
if (-not (Get-NetAdapter -Name 'Tailscale' -ErrorAction SilentlyContinue)) {
  Restart-Service sshd
  Write-Host 'Tailscale is not up yet (no Tailscale network here), so SSH stays closed for now. The admin task works without it.'
  Done 3
}
if (Get-NetFirewallRule -Name 'HomeHub-SSH-Tailscale' -ErrorAction SilentlyContinue) {
  Set-NetFirewallRule -Name 'HomeHub-SSH-Tailscale' -Enabled True -Direction Inbound -Protocol TCP -LocalPort 22 -InterfaceAlias 'Tailscale' -RemoteAddress $TailscaleNet -Action Allow
  Write-Host 'OK: the firewall rule HomeHub-SSH-Tailscale was there (set again to Tailscale only).'
} else {
  New-NetFirewallRule -Name 'HomeHub-SSH-Tailscale' -DisplayName 'HomeHub SSH (Tailscale only)' -Direction Inbound -Protocol TCP -LocalPort 22 -InterfaceAlias 'Tailscale' -RemoteAddress $TailscaleNet -Action Allow | Out-Null
}
Restart-Service sshd
Write-Host 'All done.'
Done 0
} catch {
  Write-Host ''
  Write-Host "FAILED at step `$step" -ForegroundColor Red
  Write-Host `$_.Exception.Message -ForegroundColor Red
  Write-Host 'Nothing after that step ran. Fix what it says, then run the onboarding line again (every step is safe to repeat).'
  Done 1
}
"@
      # T-038: the elevated script is ~16k characters; as -EncodedCommand (Base64 of UTF-16) it is over Windows'
      # 32,767-character command line, so Start-Process threw. It goes into a randomly named file in your temp folder
      # instead (UTF-8, no BOM); the -EncodedCommand is a tiny STAGER that reads that file ONCE into memory, deletes it,
      # checks the SHA-256 of THOSE bytes against the hash embedded below (taken from the same in-memory text here) and
      # runs exactly those bytes from memory ([ScriptBlock]::Create, never the file again: nothing to swap). Called with
      # & at the stager's top level, the script's own "exit N" (Done) ends powershell.exe with N, so $p.ExitCode works.
      $utf8 = New-Object System.Text.UTF8Encoding $false
      $adminBytes = $utf8.GetBytes($admin)
      $sha = [Security.Cryptography.SHA256]::Create()
      $adminSha = (-join ($sha.ComputeHash($adminBytes) | ForEach-Object { $_.ToString('x2') }))
      $sha.Dispose()
      $stager = @"
`$ErrorActionPreference = 'Stop'
`$hhFile = '$af'
function Hold([int]`$rc) { Write-Host ''; Read-Host 'Press Enter to close this window'; exit `$rc }
try { `$hhBytes = [IO.File]::ReadAllBytes(`$hhFile) } catch { Write-Host "REFUSED: could not read the set-up file: `$(`$_.Exception.Message)" -ForegroundColor Red; Hold 5 }
Remove-Item -LiteralPath `$hhFile -Force -ErrorAction SilentlyContinue
`$hhSha = [Security.Cryptography.SHA256]::Create()
`$hhHash = (-join (`$hhSha.ComputeHash(`$hhBytes) | ForEach-Object { `$_.ToString('x2') }))
if (`$hhHash -ne '$adminSha') { Write-Host 'REFUSED: the set-up file changed after it was written (its SHA-256 does not match). Nothing was run.' -ForegroundColor Red; Hold 5 }
try { `$hhRun = [ScriptBlock]::Create((New-Object System.Text.UTF8Encoding `$false).GetString(`$hhBytes)) } catch { Write-Host "FAILED: the admin script did not parse: `$(`$_.Exception.Message)" -ForegroundColor Red; Hold 6 }
try { & `$hhRun } catch { Write-Host "FAILED: the admin script stopped: `$(`$_.Exception.Message)" -ForegroundColor Red; Hold 6 }
exit 1
"@
      $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($stager))
      $ps = Join-Path ([Environment]::SystemDirectory) "WindowsPowerShell\v1.0\powershell.exe"
      try {
        [IO.File]::WriteAllBytes($af, $adminBytes)
        $p = Start-Process -FilePath $ps -Verb RunAs -Wait -PassThru -ArgumentList @("-NoProfile", "-EncodedCommand", $enc)
        if ($p.ExitCode -eq 0) {
          Say "Done: the admin copy and its task are in place; SSH is key only, only on the Tailscale network."
          Say "Actions (pause NordVPN, admin items, helper update / restart): your hub -> Projects -> this machine ->"
          Say "Send an action, signed on your approval page. SSH fallback from your phone:"
          Say "  ssh $env:USERNAME@<this computer's Tailscale name>, then:"
          Say "  `"<the all-users Python>`" -I `"$adminCopy`" admin"
        } elseif ($p.ExitCode -eq 4) {
          Say "STOPPED: $adminDir already exists and this set-up didn't make it. Nothing was changed."
          Say "Remove that folder yourself (as admin), then run this line again."
        } elseif ($p.ExitCode -eq 3) {
          Say "The admin copy and its task are in place, but Tailscale isn't up yet, so SSH stays closed. Sign in to"
          Say "Tailscale, then run this line again to open SSH on the Tailscale network."
        } elseif ($p.ExitCode -eq 5) {
          Say "NOT set up: the admin window refused the set-up file (it changed or could not be read). Nothing ran as admin."
        } elseif ($p.ExitCode -eq 6) {
          Say "NOT set up: the admin script didn't parse / run (the admin window showed the message). Nothing after that ran."
        } else { Say "NOT finished: the admin window named the step that failed. Run this line again after fixing it." }
      } catch {
        Say "NOT set up: $($_.Exception.Message)"
        Say "(One possible cause: the Windows admin prompt was declined. Nothing ran as admin.)"
      } finally { Remove-Item -LiteralPath $af -Force -ErrorAction SilentlyContinue }
    }
  }
  Clear-TsKey
} elseif (-not $NoSsh) {
  Say "The admin step is set up. Actions: your hub -> Projects -> this machine -> Send an action. SSH fallback:"
  Say "  `"<the all-users Python>`" -I `"$adminCopy`" admin"
}
} finally { Clear-TsKey }
Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue

# T-047 (owner 2026-12-20: after onboarding neither task was running on the Asus): BOTH helper tasks are started
# here and the window says whether each runs. Yours ("HomeHub helper", as you, no admin): made if missing (the helper's
# own `autostart`), started, checked. The admin one (as SYSTEM) can't be asked from a normal window: its outbox file is
# written every minute while it runs, so that is what is checked (up to ~75 s).
Say ""
$ut = Get-ScheduledTask -TaskName $UserTask -ErrorAction SilentlyContinue
if (-not $ut) { & $pyExe @pyArgs $Launcher autostart | Out-Null; $ut = Get-ScheduledTask -TaskName $UserTask -ErrorAction SilentlyContinue }
if ($ut -and [string]$ut.State -ne "Running") {
  Start-ScheduledTask -TaskName $UserTask -ErrorAction SilentlyContinue
  Start-Sleep -Seconds 3
  $ut = Get-ScheduledTask -TaskName $UserTask -ErrorAction SilentlyContinue
}
if ($ut -and [string]$ut.State -eq "Running") {
  Say "Running: your helper task '$UserTask' (heartbeat to your hub; it installs helper updates you sign by itself)."
} else {
  Say "NOT running: your helper task '$UserTask'. Start it: Start-ScheduledTask -TaskName '$UserTask' (or sign out and in)."
}
$res = Join-Path $adminDir "outbox\results.json"
if (Test-Path -LiteralPath (Join-Path $adminDir "outbox")) {
  $fresh = $false
  for ($i = 0; $i -lt 15 -and -not $fresh; $i++) {
    $it = Get-Item -LiteralPath $res -ErrorAction SilentlyContinue
    $fresh = [bool]($it -and $it.LastWriteTimeUtc -gt [DateTime]::UtcNow.AddSeconds(-90))
    if (-not $fresh) { Start-Sleep -Seconds 5 }
  }
  if ($fresh) { Say "Running: the admin task '$AdminTask' (it answered within the last minute)." }
  else { Say "NOT running: the admin task '$AdminTask'. In an ADMIN PowerShell: Start-ScheduledTask -TaskName '$AdminTask'" }
}
Say ""
if ($code -eq 0) { Say "This computer matches your platform list." } else { Say "Some items need a look (see above). Run this line again any time: it only checks and fills gaps." }
