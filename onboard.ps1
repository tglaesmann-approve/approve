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
#      folder "HomeHub" and puts each into that tool's own store, then locks Bitwarden again (Claude Code: /login).
#   5. Offers the ADMIN COPY of the helper (C:\ProgramData\HomeHub, admin-only) + OpenSSH (key only, only on the
#      Tailscale interface) so admin items can be OK'd from your phone: the admin copy's `admin` over SSH. That one
#      step asks Windows for admin rights: the UAC prompt is yours to click.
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
#    Tailscale read it (--auth-key=file:..., never on a command line) and deletes it at once.
#    Everything from here runs in try / finally: the key file is deleted on every way out, Ctrl+C and Fail included.
try {
$pd = [Environment]::GetFolderPath("CommonApplicationData")
$adminCopy = Join-Path (Join-Path $pd "HomeHub") "homehub.py"
$sshd = Get-Service sshd -ErrorAction SilentlyContinue
$fw = Get-NetFirewallRule -Name "HomeHub-SSH-Tailscale" -ErrorAction SilentlyContinue
$offerAdmin = (-not $NoSsh -and (-not $sshd -or -not $fw -or -not (Test-Path $adminCopy)))
$vaultArgs = @()
$knowsVault = Select-String -LiteralPath (Join-Path $Dir $Helper) -SimpleMatch '"--vault-dir"' -Quiet -ErrorAction SilentlyContinue
if ($offerAdmin -and $Approver -and $Keys -and $knowsVault) {
  $kd = Join-Path $tmp "vault"
  New-Item -ItemType Directory $kd | Out-Null
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  $icaclsU = Join-Path ([Environment]::SystemDirectory) "icacls.exe"
  & $icaclsU $kd /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*${me}:(RD,WD,DC)"
  if ($LASTEXITCODE -eq 0) {
    $TsKey = Join-Path $kd "tailscale.key"
    $vaultArgs = @("--vault-dir=$kd")
  } else { Say "(The folder for the Tailscale key couldn't be locked: Tailscale gets its normal sign-in.)" }
}
& $pyExe @pyArgs $Launcher install @vaultArgs
$code = $LASTEXITCODE
Update-PathNow

# 5. The ADMIN COPY + SSH for admin OKs from your phone. Asked, never forced; ONE UAC prompt runs a FIXED script
#    (values checked above, embedded as text). Everything the elevated step runs is admin-owned: the helper is COPIED
#    into C:\ProgramData\HomeHub (Administrators + SYSTEM only, by SID) and its SHA-256 checked THERE; Python is the
#    all-users one under Program Files; winget, icacls and PowerShell by their absolute system paths; PSModulePath =
#    the system modules only. The admin copy pins the approval keys itself (you type the org's name in that window).
if ($offerAdmin) {
  if (-not $Approver -or -not $Keys) {
    Say "To set up admin OKs over SSH, make this line again on your approval page (it adds your approval keys)."
  } else {
    Say ""
    Say "Admin items (for example Tailscale itself) wait until you OK them. For that this computer gets an admin-only"
    Say "copy of the helper and SSH: key only (no passwords), only on the Tailscale network. Windows asks you once (UAC)."
    $ans = Read-Host "Set up the admin copy + SSH for admin OKs now? [y/N]"
    if ($ans -match '^(y|yes)$') {
      Say "Paste your PHONE's SSH PUBLIC key (one line, starts with ssh-ed25519 or ecdsa-sha2-nistp256; never a private key),"
      Say "or press Enter to keep the keys SSH already has:"
      $pub = (Read-Host "Public key").Trim()
      if ($pub -and $pub -notmatch '^(ssh-ed25519|ecdsa-sha2-nistp256) [A-Za-z0-9+/]{60,200}={0,2}( [A-Za-z0-9._@-]{1,64})?$') {
        Fail "that isn't one SSH public key line: nothing was set up (run this line again to try again)."
      }
      $kf = Join-Path $tmp "phone.pub"
      $tk = if ($TsKey -and (Test-Path -LiteralPath $TsKey)) { $TsKey } else { "" }
      if ($kf.Contains("'") -or $hf.Contains("'") -or $tk.Contains("'")) { Fail "this user's temp folder has a quote in its name: set it up by hand." }
      Set-Content -Path $kf -Value $pub -Encoding ascii
      $admin = @"
`$ErrorActionPreference = 'Stop'
`$sys = [Environment]::SystemDirectory
`$env:PSModulePath = Join-Path `$sys 'WindowsPowerShell\v1.0\Modules'
`$icacls = Join-Path `$sys 'icacls.exe'
function Must([string]`$what) { if (`$LASTEXITCODE -ne 0) { throw "`$what failed (exit `$LASTEXITCODE)" } }
`$pf = [Environment]::GetFolderPath('ProgramFiles')
`$d = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HomeHub'
# 1. the admin-only folder. One that exists WITHOUT our marker + ACL is never deleted or reused: stop, you remove it.
#    A new one is made under a random name, locked (owner + ACL by SID), checked EMPTY (no children, no reparse
#    point), marked, and only then renamed into place.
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
    Write-Host "`$d already exists but this set-up didn't make it (or other accounts can change it). Nothing was changed: remove that folder yourself (as admin), then run the line again."
    exit 4
  }
} else {
  `$n = Join-Path (Split-Path -Parent `$d) ('HomeHub-new-' + [guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path `$n | Out-Null
  & `$icacls `$n /setowner '*S-1-5-32-544'; Must 'icacls setowner'
  & `$icacls `$n /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F'; Must 'icacls grant'
  if (@(Get-ChildItem -LiteralPath `$n -Force).Count -ne 0) { throw 'the new folder is not empty' }
  if (-not (Locked `$n)) { throw 'the new folder still lets other accounts in' }
  Set-Content -LiteralPath (Join-Path `$n `$mark) -Value 'made by the HomeHub onboarding package' -Encoding ascii
  Rename-Item -LiteralPath `$n -NewName 'HomeHub'
  if (-not (Locked `$d)) { throw 'the HomeHub folder still lets other accounts in' }
}
# 2. winget by its package folder (admin-owned), never the per-user alias
`$wg = Join-Path (Get-AppxPackage Microsoft.DesktopAppInstaller).InstallLocation 'winget.exe'
if (-not `$wg.StartsWith((Join-Path `$pf 'WindowsApps') + '\') -or -not (Test-Path -LiteralPath `$wg)) { throw 'winget not found in its system folder' }
# 3. the all-users Python (Program Files) for the admin copy
`$py = Join-Path `$pf 'Python312\python.exe'
if (-not (Test-Path -LiteralPath `$py)) {
  & `$wg install --id $PyId --scope machine --exact --silent --accept-package-agreements --accept-source-agreements --disable-interactivity --source winget; Must 'Python for all users'
}
# 4. the admin copy: copied in, THEN its hash checked in the admin-only folder
`$c = Join-Path `$d 'homehub.py'
Copy-Item -LiteralPath '$hf' -Destination `$c -Force
if ((Get-FileHash -Algorithm SHA256 -LiteralPath `$c).Hash -ne '$HelperSha') { Remove-Item -LiteralPath `$c -Force; throw 'hash mismatch: the admin copy was NOT made' }
& `$icacls `$c /inheritance:r /grant:r '*S-1-5-32-544:F' '*S-1-5-18:F'; Must 'icacls (admin copy)'
if (-not (Locked `$c)) { throw 'the admin copy still lets other accounts in' }
# 5. the admin copy pins the approval keys itself (you type the org's name here), then shows what waits (typed yes)
& `$py -I `$c admin-setup '--approver=$Approver' '--keys=$Keys'; Must 'pinning the approval keys for the admin copy'
& `$py -I `$c admin
# 5b. (T-034) Tailscale signs in with the auth key from Bitwarden. The user's file is opened ONCE, never through a
#     link (FILE_FLAG_OPEN_REPARSE_POINT; a link, a folder, a second hard link or > 512 bytes = not used) and deleted
#     by that same handle (DELETE_ON_CLOSE); the key must look like one (tskey-...); Tailscale reads it from a copy
#     in the admin-only folder (--auth-key=file:, never on a command line), deleted at once, whatever happens.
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
# 6. sshd: key only
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
Start-Service sshd
Set-Service -Name sshd -StartupType Automatic
`$cfg = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ssh\sshd_config'
`$lines = Get-Content -LiteralPath `$cfg | Where-Object { `$_ -notmatch '^\s*(PasswordAuthentication|KbdInteractiveAuthentication|PubkeyAuthentication|PermitEmptyPasswords)\b' }
Set-Content -LiteralPath `$cfg -Value (@('PasswordAuthentication no', 'KbdInteractiveAuthentication no', 'PubkeyAuthentication yes', 'PermitEmptyPasswords no') + `$lines) -Encoding ascii
`$k = (Get-Content -Raw -LiteralPath '$kf').Trim()
`$ak = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ssh\administrators_authorized_keys'
if (`$k) {
  if (`$k -notmatch '^(ssh-ed25519|ecdsa-sha2-nistp256) [A-Za-z0-9+/]{60,200}={0,2}( [A-Za-z0-9._@-]{1,64})?$') { throw 'not a public key' }
  Add-Content -LiteralPath `$ak -Value `$k -Encoding ascii
}
if (Test-Path -LiteralPath `$ak) { & `$icacls `$ak /inheritance:r /grant:r '*S-1-5-32-544:F' '*S-1-5-18:F' /C; Must 'icacls administrators_authorized_keys' }
# 7. the firewall: port 22 only on the Tailscale interface, only from Tailscale addresses
Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue | Disable-NetFirewallRule
Remove-NetFirewallRule -Name 'HomeHub-SSH-Tailscale' -ErrorAction SilentlyContinue
if (-not (Get-NetAdapter -Name 'Tailscale' -ErrorAction SilentlyContinue)) { Restart-Service sshd; exit 3 }
New-NetFirewallRule -Name 'HomeHub-SSH-Tailscale' -DisplayName 'HomeHub SSH (Tailscale only)' -Direction Inbound -Protocol TCP -LocalPort 22 -InterfaceAlias 'Tailscale' -RemoteAddress $TailscaleNet -Action Allow
Restart-Service sshd
"@
      $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($admin))
      $ps = Join-Path ([Environment]::SystemDirectory) "WindowsPowerShell\v1.0\powershell.exe"
      try {
        $p = Start-Process -FilePath $ps -Verb RunAs -Wait -PassThru -ArgumentList @("-NoProfile", "-EncodedCommand", $enc)
        if ($p.ExitCode -eq 0) {
          Say "Done: the admin copy is in place; SSH is key only, only on the Tailscale network. From your phone:"
          Say "  ssh $env:USERNAME@<this computer's Tailscale name>, then:"
          Say "  `"$(Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Python312\python.exe')`" -I `"$adminCopy`" admin"
        } elseif ($p.ExitCode -eq 4) {
          Say "STOPPED: $(Join-Path $pd 'HomeHub') already exists and this set-up didn't make it. Nothing was changed."
          Say "Remove that folder yourself (as admin), then run this line again."
        } elseif ($p.ExitCode -eq 3) {
          Say "The admin copy is in place, but Tailscale isn't installed or up yet, so SSH stays closed. Sign in to"
          Say "Tailscale (the admin step installs it), then run this line again to open SSH on the Tailscale network."
        } else { Say "NOT finished (Windows said no or a step failed; the window showed which). Run this line again." }
      } catch { Say "NOT set up (the Windows prompt was declined)." }
    }
  }
  Clear-TsKey
} else {
  Say "Admin OKs over SSH: `"$(Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Python312\python.exe')`" -I `"$adminCopy`" admin"
}
} finally { Clear-TsKey }
Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
Say ""
if ($code -eq 0) { Say "This computer matches your platform list." } else { Say "Some items need a look (see above). Run this line again any time: it only checks and fills gaps." }
