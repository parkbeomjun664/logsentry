# ────────────────────────────────────────────────────────────────────────────
#  InfoGuard 직원 PC 설치 스크립트  (Windows PowerShell 5.1)
#
#  하는 일(한 번만 실행):
#   ① 본체를 이 PC(내 계정 폴더)에 infoguard.py 로 설치
#   ② 바탕화면에 '첨부_검사함' 폴더 + 안내문 + '첨부_검사하기' 버튼
#   ③ 로그온마다 백그라운드 지킴이(M1 백신경보·M2 첨부검문·M3 프로세스감시) 자동 실행
#   ④ 설치 확인(미끼 두기·첨부 검사 시험)
#
#  ※ 관리자 권한 필요 없음 — '내 계정'에만 설치됩니다.
#  ※ M3(프로세스 감시)만은 '프로세스 만들기 감사(4688)' 정책 + 관리자 권한이 있어야 실제로 봅니다.
#     없어도 M1·M2 는 정상 동작합니다.
#  실행:  PowerShell 에서  powershell -ExecutionPolicy Bypass -File .\install-pc-guard.ps1
#
#  -BundledPythonDir <폴더> 를 주면 그 안의 '설치 없이 쓰는 파이썬'(embeddable)을
#  설치 폴더로 복사해 씁니다 → 직원 PC 에 파이썬을 따로 안 깔아도 됩니다.
#  (안 주면 예전처럼 이 PC 에 설치된 파이썬을 찾습니다.)
# ────────────────────────────────────────────────────────────────────────────
param(
    [string]$BundledPythonDir
)
$ErrorActionPreference = 'Stop'

function Write-Utf8NoBom([string]$Path, [string]$Text) {
    # infoguard 는 UTF-8 로 읽는다. 메모장·PowerShell 이 붙이는 BOM 을 피해 쓴다.
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding $false))
}

Write-Host ""
Write-Host "=== InfoGuard 직원 PC 지킴이 설치 ===" -ForegroundColor Cyan

# 1) 설치 폴더 (내 계정 전용) ────────────────────────────────────────────────
$Dir = Join-Path $env:LOCALAPPDATA 'InfoGuard'
New-Item -ItemType Directory -Force -Path $Dir | Out-Null
Write-Host "[*] 설치 폴더: $Dir"

# 0) 파이썬 결정 — 동봉판 우선, 없으면 이 PC 에 설치된 것 ──────────────────────
$py = $null
if ($BundledPythonDir -and (Test-Path (Join-Path $BundledPythonDir 'python.exe'))) {
    # 꾸러미에 들어온 '설치 없이 쓰는 파이썬' 을 설치 폴더로 통째 복사 → 자급자족
    $dest = Join-Path $Dir 'python'
    if (Test-Path $dest) { Remove-Item $dest -Recurse -Force }
    Copy-Item $BundledPythonDir $dest -Recurse -Force
    $py = Join-Path $dest 'python.exe'
    Write-Host "[*] 동봉 파이썬 설치(직원 PC 에 파이썬 설치 불필요): $py"
}
else {
    foreach ($c in @('python', 'py', 'python3')) {
        $cmd = Get-Command $c -ErrorAction SilentlyContinue
        if ($cmd) { $py = $cmd.Source; break }
    }
    if (-not $py) {
        Write-Host "[!] 파이썬이 없습니다." -ForegroundColor Red
        Write-Host "    https://www.python.org/downloads/ 에서 설치하세요('Add python.exe to PATH' 체크)." -ForegroundColor Red
        Write-Host "    설치 후 이 스크립트를 다시 실행하면 됩니다." -ForegroundColor Red
        exit 1
    }
    Write-Host "[*] 파이썬 찾음(이 PC 에 설치된 것): $py"
}

# 2) 본체 복사 → 이 PC 에는 infoguard.py 라는 이름으로 설치 ───────────────────
#    (원본 파일명은 logsentry.py 그대로. 설치되는 쪽만 infoguard.py 로 바꿔 넣는다.)
$src = $null
foreach ($cand in @('infoguard.py', 'logsentry.py', '..\logsentry.py', '..\infoguard.py')) {
    $p = Join-Path $PSScriptRoot $cand
    if (Test-Path $p) { $src = $p; break }
}
if (-not $src) {
    Write-Host "[!] 본체(infoguard.py/logsentry.py) 를 찾을 수 없습니다. 이 스크립트와 같은(또는 상위) 폴더에 두세요." -ForegroundColor Red
    exit 1
}
Copy-Item $src (Join-Path $Dir 'infoguard.py') -Force
Write-Host "[*] infoguard.py 설치 완료"

# 3) 바탕화면 '첨부_검사함' 폴더 + 안내문 ───────────────────────────────────
$Desktop = [Environment]::GetFolderPath('Desktop')
$Inspect = Join-Path $Desktop '첨부_검사함'
New-Item -ItemType Directory -Force -Path $Inspect | Out-Null
$Downloads = Join-Path $env:USERPROFILE 'Downloads'

$readme = @"
📩  받은 메일 첨부, 열기 전에 여기서 한 번 확인하세요
----------------------------------------------------------------

1) 메일에서 받은 첨부파일을 이 '첨부_검사함' 폴더에 넣습니다(드래그).
2) 바탕화면의 [첨부_검사하기] 를 더블클릭합니다.
3) 뜨는 창의 결과를 보고 판단합니다:

   🔴 빨강        = 절대 열지 마세요. 관리자에게 알리세요.
   🟠 주황        = 매크로·압축 등 — 보낸 사람에게 전화로 확인한 뒤 여세요.
   "문서로 보임"  = 변장은 안 보입니다. 단, '안전'을 보장하진 않아요.
                    모르는 사람 첨부면 보낸 이에게 꼭 확인하세요.

----------------------------------------------------------------
※ 이 폴더에 넣지 않아도, InfoGuard 가 '다운로드' 폴더를 자동으로 살핍니다.
※ 이 검사는 파일을 '열지 않고' 겉모습만 봅니다. 파일 내용은 저장하지 않습니다.
※ 미끼·검사 기록은 회사 보안을 위한 것입니다.
"@
Write-Utf8NoBom (Join-Path $Inspect '_먼저읽기.txt') $readme

# 4) 바탕화면 '첨부_검사하기' 버튼(.bat) — 검사함 폴더를 검사 ─────────────────
$bat = @"
@echo off
chcp 65001 >nul
title InfoGuard 첨부 검사
echo ============================================================
echo   받은 첨부를 '첨부_검사함' 폴더에 넣은 뒤,
echo   아래 결과를 보세요.
echo ============================================================
echo.
"$py" -X utf8 "$Dir\infoguard.py" --attach-check "$Inspect"
echo.
echo [안내] 빨강=열지 마세요 / 주황=보낸사람 확인 / "문서로 보임"=변장없음(안전보장 아님)
echo.
pause
"@
Write-Utf8NoBom (Join-Path $Desktop '첨부_검사하기.bat') $bat
Write-Host "[*] 바탕화면 '첨부_검사함' 폴더 + '첨부_검사하기' 버튼 생성"

# 5) 이 PC 전용 설정 파일 (BOM 없이) ────────────────────────────────────────
$cfg = [ordered]@{
    brand    = 'InfoGuard'   # 화면·알림·검사결과에 보일 이름
    notify   = @{}   # 중앙 알림(메일)을 쓰려면 관리자가 여기에 채움 — 아니면 로그 파일에만 기록
    defender = [ordered]@{ enabled = $true; every_seconds = 60; state_dir = $Dir }
    # 첨부 검문 — quarantine=true: 🔴 위험 첨부를 '첨부_격리함'으로 자동 이동(삭제 아님·잠가 둠, 되찾을 수 있음)
    attach   = [ordered]@{ enabled = $true; every_seconds = 15; watch_dirs = @($Downloads, $Inspect); state_dir = $Dir;
                           quarantine = $true; quarantine_dir = (Join-Path $Desktop '첨부_격리함') }
    # 프로세스 감시 — on_catch: 'alert'(경보만·기본) / 'suspend'(수상한 프로그램 일시정지) / 'kill'(종료).
    #   suspend·kill 은 켜면 자동으로 멈춤 — 오래 도는 암호화 프로그램엔 효과, 순식간 명령엔 이미 늦을 수 있음(백업이 최종 보루).
    proc     = [ordered]@{ enabled = $true; every_seconds = 60; state_dir = $Dir; on_catch = 'alert' }
    # [자체 감시] 지킴이가 꺼지면(공격자가 끄거나 PC 꺼짐) 외부 서비스가 알리게 하는 '죽은 사람 스위치'.
    #   url 을 비워 두면 꺼짐. PC 마다 healthchecks.io 등에서 만든 '고유 주소'를 넣으세요(관리자가 채움).
    heartbeat = [ordered]@{ url = ''; every_minutes = 5 }
}
$cfgPath = Join-Path $Dir 'infoguard-pc.json'
Write-Utf8NoBom $cfgPath ($cfg | ConvertTo-Json -Depth 6)
Write-Host "[*] 설정 파일: $cfgPath"

# 6) 백그라운드 런처(숨김 실행) ─────────────────────────────────────────────
$cmdPath = Join-Path $Dir 'run-pc-guard.cmd'
$cmdBody = @"
@echo off
cd /d "%~dp0"
"$py" -X utf8 -u infoguard.py --pc-guard --config infoguard-pc.json >> infoguard-alerts.log 2>&1
"@
Write-Utf8NoBom $cmdPath $cmdBody   # cmd 는 ASCII 범위지만 BOM 없이 써야 첫 줄이 깨지지 않음

# 콘솔 창 없이 cmd 를 돌리는 표준 수법(VBS 한 줄)
$vbsPath = Join-Path $Dir 'run-hidden.vbs'
$vbsBody = 'CreateObject("Wscript.Shell").Run """' + $cmdPath + '""", 0, False'
Write-Utf8NoBom $vbsPath $vbsBody

# 7) 로그온마다 자동 실행 — 시작프로그램 바로가기(관리자 권한 불필요, 잠긴 PC 에서도 됨)
$Startup = [Environment]::GetFolderPath('Startup')
$lnkPath = Join-Path $Startup 'InfoGuard.lnk'
$ws = New-Object -ComObject WScript.Shell
$sc = $ws.CreateShortcut($lnkPath)
$sc.TargetPath = 'wscript.exe'
$sc.Arguments = '"' + $vbsPath + '"'
$sc.WorkingDirectory = $Dir
$sc.WindowStyle = 7
$sc.Description = 'InfoGuard 백그라운드 지킴이'
$sc.Save()
# 옛 버전이 예약 작업을 썼다면 중복을 막기 위해 지움(있을 때만)
Unregister-ScheduledTask -TaskName 'InfoGuard-PCGuard' -Confirm:$false -ErrorAction SilentlyContinue
Write-Host "[*] 시작프로그램에 등록(로그온마다 자동 시작): $lnkPath"

# 8) 설치 확인 ───────────────────────────────────────────────────────────────
Write-Host ""
Write-Host "[*] 설치 확인 — 첨부 검사 시험:" -ForegroundColor Cyan
& $py -X utf8 (Join-Path $Dir 'infoguard.py') --attach-check $Inspect
Start-Process -FilePath 'wscript.exe' -ArgumentList ('"{0}"' -f $vbsPath) -WorkingDirectory $Dir   # 지금 바로 지킴이 시작(로그오프 안 해도 됨)

Write-Host ""
Write-Host "=== 설치 완료 ===" -ForegroundColor Green
Write-Host " · 바탕화면 '첨부_검사함' 에 첨부를 넣고 '첨부_검사하기' 를 더블클릭하세요."
Write-Host " · 백그라운드 지킴이가 '다운로드' 폴더도 자동으로 살핍니다."
Write-Host " · 알림 기록: $Dir\infoguard-alerts.log"
Write-Host " · 제거:     powershell -ExecutionPolicy Bypass -File .\uninstall-pc-guard.ps1"
