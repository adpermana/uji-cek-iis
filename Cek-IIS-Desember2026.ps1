#Requires -RunAsAdministrator
# Cek-IIS-Desember2026.ps1
# Pemeriksaan CVE-2026-142748, CVE-2026-145705, CVE-2026-105519.
# Hanya membaca konfigurasi/log. Satu-satunya yang ditulis adalah file laporan.
[CmdletBinding()]
param(
    [int]$Hari = 30,
    [string[]]$FolderLog = @("$env:SystemDrive\inetpub\logs\LogFiles", "$env:SystemRoot\System32\LogFiles\HTTPERR"),
    [string]$Laporan = ".\Hasil-Cek-$env:COMPUTERNAME.txt"
)
$ErrorActionPreference = 'Continue'
function Tulis($teks) { $teks | Out-String -Width 250 | ForEach-Object { $_.TrimEnd() } | Tee-Object -FilePath $Laporan -Append }
function Judul($teks) { Tulis "`r`n=== $teks ===" }
Set-Content -Path $Laporan -Value "Laporan $env:COMPUTERNAME - $(Get-Date)"

Judul '1. Sistem'
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$os = Get-CimInstance Win32_OperatingSystem
$build = [int]$cv.CurrentBuildNumber
$ubr = [int]$cv.UBR
$net = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Version
Tulis "$($os.Caption) build $build.$ubr ; .NET Framework 4.x: $net ; boot terakhir: $($os.LastBootUpTime)"
$iis = Get-Service W3SVC -ErrorAction SilentlyContinue
if ($iis) { Tulis "IIS (W3SVC): $($iis.Status)" } else { Tulis 'IIS (W3SVC): tidak terpasang' }
$aspNetKlasik = (Get-WindowsFeature Web-Asp-Net, Web-Asp-Net45 -ErrorAction SilentlyContinue | Where-Object InstallState -eq Installed) -or
                (Get-WindowsOptionalFeature -Online -FeatureName IIS-ASPNET, IIS-ASPNET45 -ErrorAction SilentlyContinue | Where-Object State -eq Enabled)

Judul '2. Patch Windows (CVE-2026-105519 dan CVE-2026-145705)'
if ($os.ProductType -ne 1) {
    $min = @{ 14393 = 9784; 17763 = 9625; 20348 = 6019; 26100 = 34034 }
} else {
    $min = @{ 14393 = 9784; 17763 = 9625; 19044 = 7943; 19045 = 7943; 26100 = 10251; 26200 = 10251; 26300 = 10251; 28000 = 3782 }
}
$hotfix = Get-HotFix
$hotpatch = $hotfix | Where-Object { $_.HotFixID -in 'KB5143588', 'KB5143587' }
if (-not $min.ContainsKey($build)) { Tulis "CEK MANUAL: build $build tidak ada di tabel (periksa MSRC)."; $statusWin = 'CEK MANUAL' }
elseif ($ubr -ge $min[$build]) { Tulis "OK: build memenuhi batas $build.$($min[$build])."; $statusWin = 'OK' }
elseif ($hotpatch) { Tulis "OK (hotpatch terpasang): $($hotpatch.HotFixID -join ', ')"; $statusWin = 'OK' }
else { Tulis "BELUM: build minimum $build.$($min[$build])."; $statusWin = 'BELUM' }

Judul '3. Patch .NET Framework (CVE-2026-142748)'
$kbNet = 'KB5137282','KB5137284','KB5137285','KB5137287','KB5137288','KB5137289','KB5137290',
         'KB5137295','KB5134786','KB5137297','KB5138063','KB5137299','KB5139772','KB5139776'
$ada = $hotfix | Where-Object { $_.HotFixID -in $kbNet }
if ($ada) {
    Tulis ($ada | Format-Table HotFixID, InstalledOn -AutoSize)
    Tulis 'Cocokkan KB dengan versi Windows dan .NET pada panduan (semua varian yang terpasang harus tertutup).'
    if ($ada | Where-Object { $_.InstalledOn -and $_.InstalledOn.Date -ge $os.LastBootUpTime.Date }) {
        Tulis 'PERHATIAN: patch dipasang pada/sesudah hari boot terakhir. Pastikan server sudah reboot.'
    }
    $statusNet = 'OK'
} else {
    Tulis 'BELUM TERDETEKSI: tidak ada KB .NET 8 Desember 2026. Verifikasi (mungkin digantikan update lebih baru).'
    $statusNet = 'BELUM'
}
foreach ($f in "$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll",
               "$env:SystemRoot\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll") {
    if (Test-Path $f) { Tulis "$f versi $((Get-Item $f).VersionInfo.FileVersion)" }
}

Judul '4. HTTP/2 dan HTTP/3 (0 = dimatikan, kosong = default)'
$p = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
foreach ($n in 'EnableHttp2Tls', 'EnableHttp2Cleartext', 'EnableHttp3') { Tulis "$n = $($p.$n)" }
# Nilai kosong/null = aktif (default IIS 10 untuk HTTP/2 di HTTPS). Hanya 0 eksplisit yang mematikannya.
$http2atau3Aktif = ($p.EnableHttp2Tls -ne 0) -or ($p.EnableHttp2Cleartext -ne 0) -or ($p.EnableHttp3 -ne 0)

Judul '5. Konfigurasi aplikasi'
$adaFormsAuthDanAturan = $false
if ($iis) {
    Import-Module WebAdministration
    $path = @()
    $path += Get-Website | ForEach-Object { $_.physicalPath }
    $path += Get-WebApplication | ForEach-Object { $_.PhysicalPath }
    $path += Get-WebVirtualDirectory | ForEach-Object { $_.physicalPath }
    $path = $path | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } | Sort-Object -Unique
    $pola = [ordered]@{
        'Forms authentication'           = 'mode\s*=\s*"Forms"'
        'Aturan akses (location/authz)'  = '<location\s|<authorization'
        'machineKey eksplisit'           = '<machineKey\s'
        'UseLegacyPathHandling'          = 'UseLegacyPathHandling'
        'urlLinePragmas aktif'           = 'urlLinePragmas\s*=\s*"true"'
    }
    foreach ($dir in $path) {
        if (-not (Test-Path $dir)) { Tulis "Tidak dapat diakses: $dir"; continue }
        foreach ($cfg in Get-ChildItem $dir -Recurse -Filter web.config -File -ErrorAction SilentlyContinue) {
            $temuan = foreach ($k in $pola.Keys) { if (Select-String -Path $cfg.FullName -Pattern $pola[$k] -Quiet) { $k } }
            if ($temuan) { Tulis "$($cfg.FullName) -> $($temuan -join '; ')" }
            if ($temuan -contains 'Forms authentication' -and $temuan -contains 'Aturan akses (location/authz)') { $adaFormsAuthDanAturan = $true }
        }
    }
}
$excl = (Get-MpPreference -ErrorAction SilentlyContinue).ExclusionPath
if ($excl) { Tulis "Pengecualian Defender (tinjau): $($excl -join ' ; ')" }

Judul "6. Pola mencurigakan di log ($Hari hari terakhir)"
$polaLog = '\(X\(', '/\.{3,}/', '%E2%80%(A8|A9|9C|9D)', '[\u2028\u2029\u201C\u201D]', 'WEB~1\.CON',
           '168\.144\.137\.247', '198\.211\.104\.54', '103\.169\.206\.73', '177\.104\.169\.18'
$batas = (Get-Date).AddDays(-$Hari)
$logs = foreach ($d in $FolderLog) {
    if (Test-Path $d) { Get-ChildItem $d -Recurse -Filter *.log -File | Where-Object LastWriteTime -ge $batas }
    else { Tulis "Folder log tidak ditemukan: $d" }
}
Tulis "Jumlah file log diperiksa: $(@($logs).Count)"
$hit = @($logs | Select-String -Pattern $polaLog -Encoding UTF8)
Tulis "Jumlah baris cocok: $($hit.Count) (maksimal 200 ditampilkan)"
$hit | Select-Object -First 200 | ForEach-Object { Tulis "$($_.Path):$($_.LineNumber): $($_.Line)" }

Judul '7. Scheduled task dan file (indikator kompromi)'
$task = Get-ScheduledTask | Where-Object { $_.TaskName -in 'WinDefUpd', 'WinDefUpdBoot' -or $_.TaskPath -like '\Microsoft\Windows\DeviceHealth\*' }
if ($task) { Tulis ($task | Format-Table TaskPath, TaskName, State -AutoSize) } else { Tulis 'Tidak ada task indikator.' }
foreach ($g in "$env:ProgramData\DeviceHealth_*", "$env:SystemRoot\SystemTemp\nemesis_url", "$env:SystemRoot\Temp\H_*") {
    Get-Item $g -ErrorAction SilentlyContinue | ForEach-Object { Tulis "DITEMUKAN: $($_.FullName)" }
}
if ($path) {
    foreach ($dir in $path) {
        Get-ChildItem $dir -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Extension -eq '.sorry' -or ($_.Extension -in '.aspx','.ashx','.asmx','.asp','.config','.dll','.exe' -and $_.LastWriteTime -ge $batas) } |
            ForEach-Object { Tulis "Tinjau file: $($_.FullName) ($($_.LastWriteTime))" }
    }
}

Judul '8. Proses anak w3wp.exe (perlu audit 4688 atau Sysmon)'
$anak = '\\(vbc|msbuild|cmd|powershell|pwsh|whoami|net|net1|certutil)\.exe$'
foreach ($src in @(@{Log='Security'; Id=4688; Induk='ParentProcessName'; Anak='NewProcessName'},
                   @{Log='Microsoft-Windows-Sysmon/Operational'; Id=1; Induk='ParentImage'; Anak='Image'})) {
    $ev = Get-WinEvent -FilterHashtable @{LogName=$src.Log; Id=$src.Id; StartTime=$batas} -ErrorAction SilentlyContinue
    if (-not $ev) { Tulis "$($src.Log): tidak ada data (BUKAN berarti bersih)."; continue }
    $n = 0
    foreach ($e in $ev) {
        $x = [xml]$e.ToXml(); $h = @{}
        foreach ($d in $x.Event.EventData.Data) { $h[$d.Name] = $d.'#text' }
        if ($h[$src.Induk] -like '*\w3wp.exe' -and $h[$src.Anak] -match $anak) {
            Tulis "$($e.TimeCreated) $($h[$src.Anak]) | $($h['CommandLine'])"; $n++
        }
    }
    Tulis "$($src.Log): $n kejadian cocok."
}

Judul '9. Kesimpulan kerentanan'
Tulis 'Vonis ini gabungan status patch (bagian 2-3) dan prasyarat tiap CVE. Bukan hasil pemindaian/PoC, bukan pengganti penilaian manual, dan tidak memeriksa aplikasi pihak ketiga di luar IIS bawaan.'

function Vonis($nama, $terpasang, $patchOk, $catatanTerpasang) {
    if (-not $terpasang) { Tulis "${nama}: TIDAK TERDAMPAK ($catatanTerpasang tidak terpenuhi)."; return }
    if ($patchOk -eq 'CEK MANUAL') { Tulis "${nama}: TIDAK DAPAT DISIMPULKAN (build tidak ada di tabel, cek manual ke MSRC)."; return }
    if ($patchOk -eq 'OK') { Tulis "${nama}: TIDAK RENTAN (syarat terpenuhi, tetapi patch sudah terpasang)." }
    else { Tulis "${nama}: RENTAN (syarat terpenuhi dan patch belum terdeteksi)." }
}

$terdampakDasar = [bool]$iis -and [bool]$aspNetKlasik
Vonis 'CVE-2026-142748 (NemesIIS)' $terdampakDasar $statusNet 'IIS + ASP.NET klasik'
Vonis 'CVE-2026-145705 (IIS2Bleed)' ($iis -and $http2atau3Aktif) $statusWin 'IIS + HTTP/2 atau HTTP/3 aktif'
Vonis 'CVE-2026-105519' ($terdampakDasar -and $adaFormsAuthDanAturan) $statusWin 'IIS + ASP.NET klasik + Forms auth dengan aturan akses'
Tulis 'Catatan: vonis TIDAK TERDAMPAK hanya berarti syarat yang skrip ini bisa baca belum terpenuhi di server ini saat pemeriksaan, bukan jaminan permanen (konfigurasi bisa berubah, dan skrip tidak memeriksa setiap aplikasi pihak ketiga).'

Tulis "`r`nSelesai. Laporan: $Laporan"
