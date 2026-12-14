# AutoDefend Zero-Touch Python Installer
# Downloads and installs official Python 3.12 64-bit silently, adding it to PATH

$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$installer = Join-Path $env:TEMP "python-3.12.3-amd64.exe"
$url = "https://www.python.org/ftp/python/3.12.3/python-3.12.3-amd64.exe"

Write-Host "[*] Downloading official Python 3.12 from python.org..."
try {
    (New-Object Net.WebClient).DownloadFile($url, $installer)
    Write-Host "[*] Installing Python 3.12 silently (adding to PATH)..."
    $proc = Start-Process -FilePath $installer -ArgumentList "/quiet InstallAllUsers=0 PrependPath=1 Include_pip=1" -Wait -PassThru
    Remove-Item -Path $installer -Force -ErrorAction SilentlyContinue
    if ($proc.ExitCode -eq 0) {
        Write-Host "[OK] Python 3.12 installation completed successfully."
        exit 0
    } else {
        Write-Host "[!] Installer exited with code: $($proc.ExitCode)"
        exit 0
    }
} catch {
    Write-Host "[!] Download error: $_"
    exit 1
}
