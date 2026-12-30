# ────────────────────────────────────────────────────────────────────────────
#  InfoGuard 직원 PC 지킴이 제거  (Windows PowerShell 5.1)
#  예약 작업·설치 폴더·바탕화면 버튼/폴더를 지웁니다. (검사함 안의 첨부는 남깁니다)
#  실행:  powershell -ExecutionPolicy Bypass -File .\uninstall-pc-guard.ps1
# ────────────────────────────────────────────────────────────────────────────
$ErrorActionPreference = 'SilentlyContinue'

$taskName = 'InfoGuard-PCGuard'
$Dir = Join-Path $env:LOCALAPPDATA 'InfoGuard'
$Startup = [Environment]::GetFolderPath('Startup')
$Lnk = Join-Path $Startup 'InfoGuard.lnk'
$Desktop = [Environment]::GetFolderPath('Desktop')
$Inspect = Join-Path $Desktop '첨부_검사함'
$Bat = Join-Path $Desktop '첨부_검사하기.bat'

Write-Host "=== InfoGuard 제거 ===" -ForegroundColor Cyan

# 1) 시작프로그램 바로가기 + (옛 버전) 예약 작업 제거
if (Test-Path $Lnk) { Remove-Item $Lnk -Force; Write-Host "[*] 시작프로그램 바로가기 제거" }
Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue

# 2) 혹시 돌고 있는 백그라운드 프로세스 정리(이 PC의 pc-guard — 새 infoguard.py·옛 logsentry.py 둘 다)
Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -like '*--pc-guard*' -and ($_.CommandLine -like '*infoguard.py*' -or $_.CommandLine -like '*logsentry.py*') } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

# 3) 바탕화면 버튼
if (Test-Path $Bat) { Remove-Item $Bat -Force; Write-Host "[*] '첨부_검사하기' 버튼 제거" }

# 4) 설치 폴더
if (Test-Path $Dir) { Remove-Item $Dir -Recurse -Force; Write-Host "[*] 설치 폴더 제거: $Dir" }

# 5) 검사함 폴더 — 안에 첨부가 남아있을 수 있어 '비어 있을 때만' 지움
if (Test-Path $Inspect) {
    $left = Get-ChildItem $Inspect -Force | Where-Object { $_.Name -ne '_먼저읽기.txt' }
    if (-not $left) {
        Remove-Item $Inspect -Recurse -Force
        Write-Host "[*] '첨부_검사함' 폴더 제거"
    } else {
        Write-Host "[!] '첨부_검사함' 에 파일이 남아 있어 폴더는 남깁니다: $Inspect" -ForegroundColor Yellow
    }
}

Write-Host "=== 제거 완료 ===" -ForegroundColor Green
