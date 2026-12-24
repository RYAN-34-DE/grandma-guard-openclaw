# Grandma Guard on Windows. It runs inside WSL, the Linux that Microsoft ships with Windows 10 and 11.
# This script asks before each thing it installs. Run it again at any time: finished steps are skipped.
# NOT YET TESTED on a real Windows PC. Read it before you run it.
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
function Say($t) { Write-Host ""; Write-Host $t -ForegroundColor Cyan }
function Yes($q) { (Read-Host "$q  Type y and press Enter to go on") -eq "y" }
# Without Out-Host the words a command prints would become part of the answer, and a good install would look like a failed one.
function Linux($cmd) { wsl.exe -u root -e sh -c $cmd | Out-Host; return $LASTEXITCODE }

Say "Step 1 of 4: Linux for Windows (WSL)"
$distros = ""
try { $distros = (wsl.exe -l -q 2>$null | Out-String) -replace "`0", "" } catch {}
if (-not $distros.Trim()) {
    Write-Host "WSL is not set up yet. Windows will ask for permission, install Ubuntu, and want a restart."
    if (-not (Yes "Install it now?")) { Write-Host "Nothing was changed."; exit }
    Start-Process wsl.exe -ArgumentList "--install", "-d", "Ubuntu" -Verb RunAs -Wait
    Write-Host "Restart the computer. If Ubuntu asks for a user name and password, choose any. Then double-click this file again."
    exit
}
Write-Host "Found."

Say "Step 2 of 4: Docker inside Linux"
if ((Linux "command -v docker >/dev/null") -ne 0) {
    Write-Host "Docker is missing. It will be installed inside Linux only, with Docker's own install script from get.docker.com."
    if (-not (Yes "Install it now?")) { Write-Host "Nothing was changed."; exit }
    if ((Linux "curl -fsSL -o /tmp/get-docker.sh https://get.docker.com && sh /tmp/get-docker.sh") -ne 0) { Write-Host "Docker could not be installed. Check the internet connection and try again."; exit 1 }
}
Linux "docker info >/dev/null 2>&1 || service docker start >/dev/null 2>&1 || (nohup dockerd >/var/log/dockerd.log 2>&1 &); for i in 1 2 3 4 5 6 7 8 9 10; do docker info >/dev/null 2>&1 && exit 0; sleep 2; done; exit 1" | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Host "Docker is installed but did not start. Restart the computer and try again."; exit 1 }
Write-Host "Running."

$needs = "command -v python3 && command -v curl && command -v openssl && command -v ssh && ldconfig -p | grep -q libz3.so.4"
if ((Linux "($needs) >/dev/null 2>&1") -ne 0) {
    if (-not (Yes "Some small Linux programs are missing (python3, curl, openssl, ssh, libz3-4). Install them now?")) { Write-Host "Nothing was changed."; exit }
    if ((Linux "apt-get update -q && apt-get install -y -q python3 curl openssl openssh-client libz3-4") -ne 0) { Write-Host "They could not be installed. Check the internet connection and try again."; exit 1 }
}

Say "Step 3 of 4: Unpack Grandma Guard"
$pack = Join-Path $here "grandma-guard-linux.tar.gz"
if (-not (Test-Path $pack)) { Write-Host "Put grandma-guard-linux.tar.gz in the same folder as this file, then try again."; exit 1 }
$inLinux = (wsl.exe -e wslpath -a ($pack -replace "\\", "/")).Trim()
if ((Linux "mkdir -p /opt/grandma-guard && tar -xzf '$inLinux' -C /opt/grandma-guard --strip-components=1") -ne 0) { Write-Host "The download could not be unpacked. Download it again."; exit 1 }
Write-Host "Done. It lives inside Linux at /opt/grandma-guard. Her passwords will be saved there too, not in Windows."

Say "Step 4 of 4: Start"
Write-Host "The first start downloads its tools and takes a few minutes. When it prints an address, your browser opens the setup page."
Write-Host "Leave this window open while Grandma Guard runs. Close it to stop."
wsl.exe -u root -e sh -c "cd /opt/grandma-guard && ./start.sh" | ForEach-Object {
    Write-Host $_
    if ($_ -match "(http://127\.0\.0\.1:\d+/\S+)") { Start-Process $Matches[1] }
}
