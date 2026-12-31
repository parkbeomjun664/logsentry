"""LogSentry — 표준 웹서버 접근 로그를 읽어 침입 시도를 탐지·기록하는 범용 도구.

어느 프로젝트든 남기는 '표준 접근 로그'(nginx/apache combined)만 있으면 붙는다.
대상 앱 코드를 고치지 않는다. 읽기 전용. (막기는 다음 단계)

탐지(로그로 가능한 것):
  P1 경로 탐색   한 IP 가 없는 주소(404)를 여러 번 → 탐색 스캔
  P2 인증 두드림 한 IP 가 401/403 을 여러 번 → 무차별·권한 밖
  P3 과속        한 IP 가 짧은 시간에 많은 요청 → 사람 아님
  P4 도구 지문   User-Agent 가 curl/python/scanner 등
  P5 IP 종합     위 신호를 IP 로 합산·점수화(분산·저속 공격)
  (계정 단위 스프레이·잠금은 앱 연동 단계에서)

사용:
  python logsentry.py access.log
  python logsentry.py access.log --format nginx --window 60 --probe-threshold 5
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import sqlite3
import stat
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

# Windows 콘솔(cp949 등)에서 한글·이모지 출력이 깨지거나 터지지 않도록 UTF-8 로 맞춘다.
# MES 서버도 Windows 라, 설정 파일 로드 시 이모지(⚙) 출력에서 죽는 일을 막는 안전장치.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001 — 재설정이 안 되는 환경이면 조용히 넘어간다
        pass

# nginx/apache combined 로그 한 줄 파서
_NGINX = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" (?P<status>\d{3}) \S+ '
    r'"[^"]*" "(?P<ua>[^"]*)"'
)
_TIME_FMT = "%d/%b/%Y:%H:%M:%S %z"

# 공격 도구 지문(User-Agent) — 구체적인 도구 이름만.
# ("bot","agent","scan" 같은 일반 조각은 Googlebot 등 정상 크롤러를 오탐해 뺐다)
_TOOL_UA = ("curl", "python-requests", "python-urllib", "wget", "go-http",
            "nikto", "sqlmap", "nmap", "masscan", "zgrab", "httpx")
# 흔한 탐침 경로(있으면 가중)
_PROBE_PATHS = ("/.env", "/.git", "/wp-login", "/wp-admin", "/phpmyadmin",
                "/admin", "/actuator", "/config", "/backup", "/.aws",
                "/server-status", "/.ssh", "/vendor", "/shell",
                # Nmap 서비스 탐지가 늘 보내는 고정 문자열(/nice ports,/Trinity.txt.bak)
                "/nice%20ports", "/nice ports")
# AI 도구 통로(MCP) 탐색 — AI 비서가 회사 시스템에 붙는 통로(MCP 서버)나 AI 설정 파일을 찾는 스캐너.
#   2026년부터 인터넷 전체를 훑는 사례가 보고됨(SANS ISC diary 33150). MCP 를 안 쓰는 회사면 전부 정찰이다.
#   /sse 처럼 이름이 짧아서 '앞부분 일치'로 보면 /sse-stream 같은 정상 주소까지 걸린다 →
#   '정확히 그 주소' 또는 '그 주소 아래(/mcp/…)'만 본다. MCP 를 실제로 쓰는 회사면 설정 "ai_probe_paths": [] 로 끈다.
_AI_PROBE_PATHS = ("/mcp", "/sse", "/api/mcp", "/v1/mcp", "/mcp/sse",
                   "/.mcp.json", "/mcp.json", "/.claude", "/.claude.json", "/.cursor",
                   "/.vscode/mcp.json", "/claude_desktop_config.json")
# 미끼 주소(허니패스) — 정상 사용자는 절대 갈 일 없는 가짜 주소. 한 번만 와도 '100% 공격자'로 즉시 알림.
#   ⚠ 기본값은 비워 둔다: 이 저장소는 공개라서 여기 적으면 공격자도 읽고 피해 간다.
#   회사 설정 파일 "honey_paths" 에만 적고, robots.txt 의 Disallow 줄 등에 '미끼로 심어' 둔다.
_HONEY_PATHS = ()
# 정상 소음(제외)
_SKIP = ("/favicon.ico", "/robots.txt", "/health")
# 인증 실패로 볼 상태코드 — 401 비번틀림·403 권한없음·423 계정잠금(무차별의 결정적 증거).
# 서버마다 로그인 실패를 400·422 등으로 주기도 해서 설정 파일로 넓힐 수 있다.
_AUTH_STATUSES = (401, 403, 423)
# 화면에 보일 도구 이름(상황판 제목·헤더·꼬리말). 설정 "brand" 로 회사별로 바꾼다(예: InfoGuard).
_BRAND = "LogSentry"
# 화면 로고(선택) — 설정 "brand_logo" = 이미지 파일 경로 또는 data: URI. 비우면 기본 방패.
# 회사 로고는 설정 파일로만 넣는다(공개 저장소엔 안 올라감).
_BRAND_LOGO = ""
# 공격 IP 출처 조회(RDAP·역방향 이름) — 외부로 IP 를 묻는 기능이라 설정 "ip_lookup": true 일 때만 켠다
_IP_LOOKUP = False
# 사내·사설 IP(공유기 헤어핀으로 직원·테스트가 한 주소로 뭉쳐 보임)는 기본으로 집계에서 뺀다.
# 설정 "show_internal": true 면 포함. 흔적은 그대로 DB 에 저장되므로 IP 클릭으로는 볼 수 있다.
_SHOW_INTERNAL = False
# 신뢰 IP(회사·사내 공유 IP 등) — 경보에서 제외해 오탐을 줄인다. "192.168.10.0/24" 같은 대역도 된다.
# ⚠ 통신사(LTE) IP 는 여러 사람이 함께 쓰므로 넣지 말 것.
_TRUSTED_IPS = ()
# 로그인 경로(설정 시) — 여기서 난 401/403/423 만 '로그인 실패'로 센다. 다른 경로의 401 은
# '권한 밖 경로 훑기(정찰)'로 분류한다. 로그인 안 한 요청에 전부 401 을 주는 API 에서
# 스캐너가 '무차별 대입'으로 잘못 보이는 것을 막는다. 비어 있으면 모든 경로의 401 이 로그인 실패.
_AUTH_PATHS = ()
# 의심 요청 헤더(소문자) — 한 번만 와도 위험. Next-Action = Next.js 서버 액션 헤더,
# React2Shell(CVE-2025-55182) 류 원격 코드 실행 공격에 쓰인다. 서버 액션을 실제로 쓰는 앱이면 비울 것.
_SUSPICIOUS_HEADERS = ("next-action",)
# 표준 HTTP 메서드 — 이 밖의 메서드(EXDW 등)는 스캐너의 서버 종류 떠보기로 본다
_STD_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
# 공격 페이로드 시그니처 — 요청 경로·쿼리 안에 든 공격 문자열(오탐 낮은 명확한 것만).
#   정상 URL 에는 거의 안 나오는 패턴만 골랐다. 한 번만 와도 '위험'으로 본다.
_PAYLOAD_SIG = (
    ("SQL 인젝션", (" union select", "union+select", "' or '", '" or "', " or 1=1", "or+1=1",
                    "'or'1'='1", "information_schema", "sleep(", "benchmark(", "pg_sleep(", "' and '1'='1")),
    ("XSS",       ("<script", "%3cscript", "javascript:", "onerror=", "onload=", "onmouseover=", "<img src=x")),
    ("경로 순회",  ("../", "..\\", "..%2f", "..%5c", "%2e%2e/", "%2e%2e%2f", "/etc/passwd", "/windows/win.ini", "boot.ini")),
    ("명령 주입",  ("$(", "`id`", "`whoami`", "/bin/sh", "/bin/bash", "cmd.exe", ";cat ", "|whoami", "%0acat ")),
)
# 문턱 기본값 — logsentry.json 의 "thresholds" 로 덮어쓸 수 있다
DEFAULT_THRESHOLDS = {"window": 60, "probe": 5, "auth": 5, "rate": 20,
                      "score": 6, "dist_ip": 5}


def load_config(path):
    """설정 파일(logsentry.json)이 있으면 목록·신뢰IP 를 덮어쓰고 문턱을 돌려준다.

    코드를 고치지 않고 회사마다 탐침 경로·도구 지문·신뢰 IP·문턱을 바꾸게 한다.
    파일이 없거나 읽기 실패하면 조용히 기본값을 쓴다(도구가 멈추지 않게).
    """
    global _TOOL_UA, _PROBE_PATHS, _AI_PROBE_PATHS, _HONEY_PATHS, _SKIP, _TRUSTED_IPS, _AUTH_STATUSES, _AUTH_PATHS, _SUSPICIOUS_HEADERS, _BRAND, _BRAND_LOGO, _IP_LOOKUP, _SECRET_PATHS, _NOTIFY, _HEALTH, _SHOW_INTERNAL, _BACKUP, _HEARTBEAT, _AUTO_BLOCK, _DB_BACKUP, _DEFENDER, _RANSOM, _ATTACH, _PROC
    thresholds = dict(DEFAULT_THRESHOLDS)
    thresholds["webhook"] = ""   # 알림 웹훅 주소(선택) — 설정 파일로 덮어씀
    if not path or not os.path.exists(path):
        return thresholds
    try:
        with open(path, encoding="utf-8-sig") as f:   # utf-8-sig: 메모장·PowerShell 이 붙이는 BOM 도 견딤
            cfg = json.load(f)
    except Exception as e:  # noqa: BLE001
        print(f"⚠ 설정 파일 {path} 를 못 읽어 기본값으로 진행합니다: {e}")
        return thresholds
    if "tool_ua" in cfg:
        _TOOL_UA = tuple(cfg["tool_ua"])
    if "probe_paths" in cfg:
        _PROBE_PATHS = tuple(cfg["probe_paths"])
    if "ai_probe_paths" in cfg:                       # [] 면 AI 통로 탐색 감지를 끈다(MCP 를 실제로 쓰는 회사)
        _AI_PROBE_PATHS = tuple(str(x).lower() for x in cfg["ai_probe_paths"])
    if "honey_paths" in cfg:                          # 미끼 주소 — '/' 하나만 적는 실수(사이트 전체가 미끼)는 버린다
        _HONEY_PATHS = tuple(p for p in (str(x).strip().lower().rstrip("/") for x in cfg["honey_paths"])
                             if p.startswith("/") and len(p) > 1)
    if "skip" in cfg:
        _SKIP = tuple(cfg["skip"])
    if "trusted_ips" in cfg:
        _TRUSTED_IPS = tuple(cfg["trusted_ips"])
    if "auth_statuses" in cfg:
        _AUTH_STATUSES = tuple(cfg["auth_statuses"])
    if "auth_paths" in cfg:
        _AUTH_PATHS = tuple(cfg["auth_paths"])
    if "secret_paths" in cfg:
        _SECRET_PATHS = tuple(str(x) for x in cfg["secret_paths"])
    if "suspicious_headers" in cfg:
        _SUSPICIOUS_HEADERS = tuple(str(h).lower() for h in cfg["suspicious_headers"])
    # *_extra 키는 기본 목록을 덮지 않고 '덧붙인다' — 덮어쓰기 키 다음에 처리(기본 탐침·소음·도구 목록을 그대로 두고 한두 개만 추가할 때)
    for key, name in (("tool_ua_extra", "_TOOL_UA"), ("probe_paths_extra", "_PROBE_PATHS"), ("skip_extra", "_SKIP"),
                      ("secret_paths_extra", "_SECRET_PATHS")):
        if key in cfg:
            globals()[name] = tuple(globals()[name]) + tuple(x for x in cfg[key] if x not in globals()[name])
    if "brand" in cfg and str(cfg["brand"]).strip():
        _BRAND = str(cfg["brand"]).strip()
    if "brand_logo" in cfg:
        _BRAND_LOGO = str(cfg["brand_logo"]).strip()
    if "ip_lookup" in cfg:
        _IP_LOOKUP = bool(cfg["ip_lookup"])
    if "show_internal" in cfg:
        _SHOW_INTERNAL = bool(cfg["show_internal"])
    if isinstance(cfg.get("notify"), dict):          # 알림 채널(텔레그램·이메일·웹훅)·매일 요약 시각
        _NOTIFY = dict(cfg["notify"])
    if isinstance(cfg.get("health"), dict):          # 사이트 응답·로그 멈춤 감시
        _HEALTH = dict(cfg["health"])
    if isinstance(cfg.get("backup"), dict):          # 흔적 DB 자가 백업
        _BACKUP = dict(cfg["backup"])
    if isinstance(cfg.get("db_backup"), dict):       # [R0] 업무 DB 매일 자동 백업
        _DB_BACKUP = dict(cfg["db_backup"])
    if isinstance(cfg.get("defender"), dict):        # [M1] Defender 경보 → 알림(메일 첨부 감염 대비)
        _DEFENDER = dict(cfg["defender"])
    if isinstance(cfg.get("ransom"), dict):          # [R1~R3] 랜섬웨어 감시(미끼 파일 · 대량 변경 · 백업 지킴이)
        _RANSOM = dict(cfg["ransom"])
    if isinstance(cfg.get("attach"), dict):          # [M2] 첨부 검문소(변장 파일 — 열기 전 가려내기)
        _ATTACH = dict(cfg["attach"])
    if isinstance(cfg.get("proc"), dict):            # [M3] 프로세스 감시(문서·메일이 쉘을 띄움)
        _PROC = dict(cfg["proc"])
    if isinstance(cfg.get("heartbeat"), str):        # 외부 생존 신호 — 주소만 적어도 됨
        _HEARTBEAT = {"url": cfg["heartbeat"]}
    elif isinstance(cfg.get("heartbeat"), dict):
        _HEARTBEAT = dict(cfg["heartbeat"])
    if isinstance(cfg.get("auto_block"), dict):      # 고신뢰 사고(미끼·비밀경로) 자동 차단(기본 꺼짐)
        _AUTO_BLOCK = dict(cfg["auto_block"])
    if "webhook" in cfg:
        thresholds["webhook"] = cfg["webhook"]
    thresholds.update(cfg.get("thresholds", {}))
    print(f"⚙ 설정 파일 {path} 적용")
    return thresholds


def parse_line(line, fmt="auto"):
    """로그 한 줄 → 공통 형태 dict. fmt 로 양식을 고르거나 auto 로 자동 감지(입구만 양식을 탄다)."""
    line = line.strip()
    if not line:
        return None
    if fmt == "json" or (fmt == "auto" and line.startswith("{")):
        return _parse_json(line)       # JSON 로그
    if fmt in ("nginx", "apache", "auto"):
        return _parse_nginx(line)      # nginx/apache combined
    return None


def _parse_nginx(line):
    m = _NGINX.match(line)
    if not m:
        return None
    try:
        ts = datetime.strptime(m.group("time"), _TIME_FMT)
    except ValueError:
        ts = None
    return {
        "ip": m.group("ip"),
        "ts": ts,
        "method": m.group("method"),
        "path": m.group("path").split("?")[0],  # 쿼리스트링 제거(화면·집계용)
        "raw": m.group("path"),                 # 원본(쿼리 포함) — 공격 페이로드 검사용
        "status": int(m.group("status")),
        "ua": m.group("ua"),
    }


def _parse_caddy(o):
    """Caddy 접근 로그(JSON, 값이 request 안에 겹쳐 있는 구조) → 공통 형태.

    {"ts":1764000000.12,"request":{"client_ip":..,"remote_ip":..,"method":..,"uri":..,
     "headers":{"User-Agent":["..."]}},"status":404, ...}
    client_ip 를 먼저 쓴다(신뢰 프록시 설정 시 진짜 IP), 없으면 remote_ip.
    """
    req = o.get("request") or {}
    ip = req.get("client_ip") or req.get("remote_ip")
    status = o.get("status")
    if not ip or status is None:
        return None
    headers = req.get("headers") or {}
    ua = headers.get("User-Agent") or ""
    if isinstance(ua, list):
        ua = ua[0] if ua else ""
    raw_ts = o.get("ts")
    ts = None
    try:
        if isinstance(raw_ts, (int, float)):
            ts = datetime.fromtimestamp(raw_ts, tz=timezone.utc).astimezone()   # 유닉스 초 → 이 PC 시간대
        elif isinstance(raw_ts, str) and raw_ts:
            ts = datetime.fromisoformat(raw_ts)                                 # time_format iso8601 인 경우
    except (ValueError, OverflowError, OSError):
        ts = None
    return {
        "ip": ip,
        "ts": ts,
        "method": req.get("method") or "",
        "path": str(req.get("uri") or "").split("?")[0],
        "raw": str(req.get("uri") or ""),                 # 원본(쿼리 포함) — 공격 페이로드 검사용
        "status": int(status),
        "ua": str(ua),
        "hdrs": tuple(str(k).lower() for k in headers),   # 헤더 이름만(값은 안 씀) — 의심 헤더 탐지용
    }


def _parse_json(line):
    try:
        o = json.loads(line)
    except ValueError:
        return None
    if not isinstance(o, dict):
        return None
    if isinstance(o.get("request"), dict):   # Caddy 접근 로그
        return _parse_caddy(o)
    # 흔한 필드 이름들을 두루 받아 준다
    ip = o.get("remote_addr") or o.get("ip") or o.get("client_ip")
    status = o.get("status")
    if not ip or status is None:
        return None
    path = o.get("uri") or o.get("path") or ""
    tstr = o.get("time") or o.get("time_iso8601") or o.get("timestamp")
    try:
        ts = datetime.fromisoformat(tstr) if tstr else None
    except ValueError:
        ts = None
    return {
        "ip": ip,
        "ts": ts,
        "method": o.get("method") or "",
        "path": str(path).split("?")[0],
        "raw": str(path),                                 # 원본(쿼리 포함) — 공격 페이로드 검사용
        "status": int(status),
        "ua": o.get("user_agent") or o.get("http_user_agent") or "",
    }


def is_tool(ua):
    ua = (ua or "").lower()
    return any(t in ua for t in _TOOL_UA)


def is_ai_probe_path(path):
    """AI 도구 통로(MCP)·AI 설정 파일을 찾는 요청인가 — 정확히 그 주소 또는 그 아래만(대소문자 무시)."""
    p = str(path or "").split("?")[0].lower().rstrip("/") or "/"
    return any(p == a or p.startswith(a + "/") for a in _AI_PROBE_PATHS)


def is_honey_path(path):
    """미끼 주소(설정 honey_paths)인가 — 정확히 그 주소 또는 그 아래만(대소문자 무시)."""
    if not _HONEY_PATHS:
        return False
    p = str(path or "").split("?")[0].lower().rstrip("/") or "/"
    return any(p == h or p.startswith(h + "/") for h in _HONEY_PATHS)


def is_probe_path(path):
    return (any(path.startswith(p) for p in _PROBE_PATHS) or is_ai_probe_path(path)
            or is_honey_path(path))


_TRUSTED_CACHE = {"key": None, "exact": frozenset(), "nets": ()}


def _is_trusted(ip):
    """신뢰 IP 인가 — 정확한 주소 또는 대역(CIDR, 예: 192.168.10.0/24)."""
    t = _TRUSTED_IPS
    if not t or not ip:
        return False
    if _TRUSTED_CACHE["key"] is not t:          # 목록이 바뀌었을 때만 다시 해석
        exact, nets = set(), []
        for x in t:
            x = str(x).strip()
            if "/" in x:
                try:
                    nets.append(ipaddress.ip_network(x, strict=False))
                except ValueError:
                    pass
            else:
                exact.add(x)
        _TRUSTED_CACHE.update(key=t, exact=frozenset(exact), nets=tuple(nets))
    if ip in _TRUSTED_CACHE["exact"]:
        return True
    if _TRUSTED_CACHE["nets"]:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a in n for n in _TRUSTED_CACHE["nets"])
    return False


def _on_auth_path(path):
    return any(path.startswith(p) for p in _AUTH_PATHS)


def _is_auth_fail(e):
    """로그인 실패인가 — 로그인 경로를 지정했으면 그 경로의 401/403/423 만."""
    return e["status"] in _AUTH_STATUSES and (not _AUTH_PATHS or _on_auth_path(e["path"]))


def _is_offlimits(e):
    """권한 밖 경로 훑기 — 로그인 경로가 지정됐고, 그 밖의 경로에서 401/403/423."""
    return bool(_AUTH_PATHS) and e["status"] in _AUTH_STATUSES and not _on_auth_path(e["path"])


def _is_nf(e):
    """정찰성 실패 — 없는 주소(404) 또는 권한 밖 경로(위)."""
    return e["status"] == 404 or _is_offlimits(e)


def _payload_hit(path):
    """요청 경로·쿼리에 공격 페이로드(SQLi·XSS·경로순회·명령주입)가 있으면 그 종류, 없으면 ''."""
    try:
        p = urllib.parse.unquote(str(path or "")).lower()   # 인코딩 1회 풀고 소문자로
    except Exception:  # noqa: BLE001
        p = str(path or "").lower()
    raw = str(path or "").lower()
    for name, sigs in _PAYLOAD_SIG:
        for sig in sigs:
            if sig in p or sig in raw:
                return name
    return ""


def _odd_flags(e):
    """의심 헤더·비표준 메서드·공격 페이로드 — 한 번만 와도 의심할 요청의 특징 목록."""
    flags = []
    hdrs = e.get("hdrs") or ()
    for h in _SUSPICIOUS_HEADERS:
        if h in hdrs:
            flags.append(f"의심 헤더 {h}")
    m = (e.get("method") or "").upper()
    if m and m not in _STD_METHODS:
        flags.append(f"비표준 메서드 {m}")
    hit = _payload_hit(e.get("raw") or e.get("path"))   # 원본(쿼리 포함)에서 공격 문자열 검사
    if hit:
        flags.append(f"공격 페이로드 {hit}")
    return flags


def analyze(events, window, probe_threshold, auth_threshold, rate_threshold, score_threshold):
    agg = defaultdict(lambda: {
        "reqs": 0, "nf": 0, "auth": 0, "paths": set(), "probes": 0,
        "tool": False, "first": None, "last": None, "times": [],
        "odd": 0, "odd_kinds": set(), "off": 0,
    })
    for e in events:
        if _is_trusted(e["ip"]):   # 신뢰 IP 는 경보 대상에서 제외(오탐 감소)
            continue
        if any(e["path"].startswith(s) for s in _SKIP):
            continue
        d = agg[e["ip"]]
        d["reqs"] += 1
        if _is_nf(e):              # 없는 주소 · 권한 밖 경로(정찰)
            d["nf"] += 1
            if _is_offlimits(e):
                d["off"] += 1      # 표시할 때 '없는 주소'와 나눠 보여주려고 따로 센다
        if _is_auth_fail(e):       # 로그인 실패
            d["auth"] += 1
        flags = _odd_flags(e)      # 의심 헤더 · 비표준 메서드 — 한 번만 와도 위험
        if flags:
            d["odd"] += 1
            d["odd_kinds"].update(flags)
        d["paths"].add(e["path"])
        if is_probe_path(e["path"]):
            d["probes"] += 1
        if is_tool(e["ua"]):
            d["tool"] = True
        if e["ts"]:
            d["times"].append(e["ts"])
            d["first"] = e["ts"] if d["first"] is None else min(d["first"], e["ts"])
            d["last"] = e["ts"] if d["last"] is None else max(d["last"], e["ts"])

    results = []
    for ip, d in agg.items():
        # P3 과속: window 초 안 최대 요청 수
        burst = _max_in_window(sorted(d["times"]), window)
        # P5 종합 점수
        score = (d["nf"] + 2 * d["auth"] + 2 * d["probes"]
                 + (2 if d["tool"] else 0) + (3 if burst >= rate_threshold else 0)
                 + score_threshold * d["odd"])   # 의심 헤더·메서드는 한 건으로 경보 문턱

        reasons = []
        if d["nf"] >= probe_threshold:
            nf404 = d["nf"] - d["off"]
            parts = ([f"없는 주소 {nf404}회"] if nf404 else []) + ([f"권한 밖 경로 {d['off']}회"] if d["off"] else [])
            reasons.append(" · ".join(parts))
        if d["auth"] >= auth_threshold:
            reasons.append(f"인증거부 {d['auth']}회")
        if burst >= rate_threshold:
            reasons.append(f"과속 {burst}req/{window}s")
        if d["probes"]:
            reasons.append(f"탐침경로 {d['probes']}개")
        if d["tool"]:
            reasons.append("도구 UA")
        if d["odd"]:
            reasons.append(f"의심 헤더·메서드 {d['odd']}회 ({', '.join(sorted(d['odd_kinds']))})")

        # 개별 신호가 저마다 문턱을 못 넘어도, 서로 다른 종류의 의심 신호가 '겹치고'
        # 종합 점수(P5)가 문턱을 넘으면 경보한다. 정상 사용자는 '없는 주소 뒤지기'와
        # '로그인 실패'를 함께 하지 않는다 → 종류가 겹치는 것 자체가 공격 신호다.
        # (단일 종류만으로 점수를 넘는 것은 제외 — 비번 몇 번 틀린 정상 직원 오탐 방지.)
        if not reasons:
            kinds = sum([d["nf"] > 0, d["auth"] > 0, d["probes"] > 0,
                         d["tool"], burst >= rate_threshold])
            if score >= score_threshold and kinds >= 2:
                reasons.append(f"복합 의심(종합점수 {score}, 신호 {kinds}종)")
            else:
                continue
        # '자료'만 담는다 — 화면/파일 '보여주기'는 바깥에서(fmt_screen/fmt_file)
        results.append({
            "ip": ip, "score": score,
            "level": "alert" if score >= score_threshold else "watch",
            "distinct_paths": len(d["paths"]), "nf": d["nf"], "auth": d["auth"],
            "probes": d["probes"], "tool": d["tool"], "rate": burst, "reqs": d["reqs"],
            "first": d["first"], "last": d["last"], "reasons": reasons,
        })

    results.sort(key=lambda r: -r["score"])
    return results


def _max_in_window(times, window):
    """정렬된 시각 목록에서 window 초 안에 들어오는 최대 개수."""
    if not times:
        return 0
    q = deque()
    worst = 0
    for t in times:
        q.append(t)
        while (t - q[0]).total_seconds() > window:
            q.popleft()
        worst = max(worst, len(q))
    return worst


def _max_distinct_in_window(timed_keys, window):
    """(시각, 값) 목록에서 window 초 창 안의 '서로 다른 값 최대 수'.

    창을 미끄러뜨리며(슬라이딩) 각 순간 창 안 값 종류 수를 세고 그 최댓값을 돌려준다.
    값은 IP(분산 탐지)일 수도, 계정(스프레이 탐지)일 수도 있다 — 축만 바꿔 재사용.
    Counter 로 창에 남은 값만 센다(같은 값이 여러 번이면 1로).
    """
    q = deque()
    counts = defaultdict(int)   # 창 안에 살아있는 값별 등장 횟수
    worst = 0
    for ts, key in sorted(timed_keys, key=lambda x: x[0]):   # 시각 순
        q.append((ts, key))
        counts[key] += 1
        while (ts - q[0][0]).total_seconds() > window:   # 창 밖은 버린다
            _, old = q.popleft()
            counts[old] -= 1
            if counts[old] == 0:
                del counts[old]           # 창에서 완전히 빠진 값은 종류에서 제외
        worst = max(worst, len(counts))   # 지금 창의 '서로 다른 값 수'
    return worst


def detect_distributed(events, window, ip_threshold):
    """[v2] 서버 전체 관점 — 짧은 시간창 안에 '같은 종류 공격을 낸 서로 다른 IP 수'.

    IP 별 analyze 와 보는 축이 다르다: analyze='한 IP 가 몇 번?' / 여기='한 공격을 몇 IP 가?'.
    여러 IP 로 잘게 쪼갠 분산 무차별·분산 스캔을, 한 IP 로는 조용해도 집단으로 잡는다.
    신뢰 IP 는 제외하고, 404 는 정상 소음(_SKIP) 경로를 뺀다.
    """
    auth_hits = [(e["ts"], e["ip"]) for e in events
                 if e["ts"] and not _is_trusted(e["ip"]) and _is_auth_fail(e)]
    nf_hits = [(e["ts"], e["ip"]) for e in events
               if e["ts"] and not _is_trusted(e["ip"]) and _is_nf(e)
               and not any(e["path"].startswith(s) for s in _SKIP)]
    results = []
    auth_ips = _max_distinct_in_window(auth_hits, window)
    if auth_ips >= ip_threshold:
        results.append({"kind": "분산 무차별(인증실패)", "ips": auth_ips, "window": window})
    nf_ips = _max_distinct_in_window(nf_hits, window)
    if nf_ips >= ip_threshold:
        results.append({"kind": "분산 스캔(없는 주소)", "ips": nf_ips, "window": window})
    return results


def analyze_logins(login_events, window, spray_threshold, account_threshold,
                   repeat_threshold):
    """[v2 미들웨어] 계정 차원 로그인 분석 — 접근 로그엔 없는 '계정' 신호를 본다.

    login_events: 앱 미들웨어가 넘기는 로그인 시도 목록.
        각 항목 = {"ts": datetime, "ip": str, "account": str, "success": bool}
    실패한 시도만 본다. 세 가지를 잡는다(접근 로그 P1~P6 로는 안 보이던 것):
      - 비밀번호 스프레이: 한 IP 가 window 초 안에 '서로 다른 계정' 여럿에 실패(가로)
      - 계정 집중 공격: 한 계정에 window 초 안에 '서로 다른 IP' 여럿이 실패(분산 세로)
      - 단순 무차별: 한 (IP, 계정) 조합이 window 초 안에 '반복' 실패
        (아이디는 그대로 두고 비밀번호만 바꿔 여러 번 — 가장 전형적인 로그인 공격)
    신뢰 IP 는 제외한다.
    """
    fails = [e for e in login_events
             if not e.get("success") and e.get("ts") and not _is_trusted(e.get("ip"))]
    results = []

    # 스프레이: IP 별로 '그 IP 가 노린 서로 다른 계정 수'(시간창 안 최대)
    by_ip = defaultdict(list)
    for e in fails:
        by_ip[e["ip"]].append((e["ts"], e["account"]))
    for ip, timed_accounts in by_ip.items():
        n = _max_distinct_in_window(timed_accounts, window)
        if n >= spray_threshold:
            results.append({"kind": "비밀번호 스프레이", "ip": ip,
                            "accounts": n, "window": window})

    # 집중: 계정 별로 '그 계정을 노린 서로 다른 IP 수'(시간창 안 최대)
    by_account = defaultdict(list)
    for e in fails:
        by_account[e["account"]].append((e["ts"], e["ip"]))
    for account, timed_ips in by_account.items():
        n = _max_distinct_in_window(timed_ips, window)
        if n >= account_threshold:
            results.append({"kind": "계정 집중 공격", "account": account,
                            "ips": n, "window": window})

    # 단순 무차별: (IP, 계정) 조합별 '반복 실패 횟수'(시간창 안 최대)
    by_pair = defaultdict(list)
    for e in fails:
        by_pair[(e["ip"], e["account"])].append(e["ts"])
    for (ip, account), times in by_pair.items():
        n = _max_in_window(sorted(times), window)
        if n >= repeat_threshold:
            results.append({"kind": "단순 무차별", "ip": ip, "account": account,
                            "count": n, "window": window})

    results.sort(key=lambda r: -(r.get("accounts") or r.get("ips") or r.get("count") or 0))
    return results


class LoginTracker:
    """[v2 미들웨어] 앱에 드롭인하는 계정 차원 감시기.

    접근 로그는 '어느 계정을 노렸나'를 안 남긴다. 그래서 이 감시기는 앱 안에서
    로그인 시도를 직접 받아(record) 모아 두고, 주기적으로(check) 계정 차원 공격
    (비밀번호 스프레이·계정 집중)을 점검한다. 대상 앱은 record/check 두 줄만 꽂으면 된다.

    사용 예(FastAPI):
        tracker = LoginTracker()
        # 로그인 처리 직후
        tracker.record(ip=request.client.host, account=login_id, success=ok)
        # 주기적으로(백그라운드 작업 등)
        for hit in tracker.check():
            notify(hit)     # 슬랙/메일 등

    메모리: keep_seconds 보다 오래된 시도는 버린다(무한 증가 방지).
    """

    def __init__(self, window=300, spray_threshold=5, account_threshold=5,
                 repeat_threshold=5, keep_seconds=3600):
        self.window = window                      # 분석 시간창(초)
        self.spray_threshold = spray_threshold    # 스프레이: 한 IP 가 노린 서로 다른 계정 수
        self.account_threshold = account_threshold  # 집중: 한 계정을 노린 서로 다른 IP 수
        self.repeat_threshold = repeat_threshold  # 단순 무차별: 한 (IP,계정) 반복 실패 횟수
        self.keep_seconds = keep_seconds          # 이보다 오래된 시도는 버린다
        self._events = deque()

    def record(self, ip, account, success, ts=None):
        """로그인 시도 한 건을 기록한다(앱이 로그인 처리 직후 호출)."""
        ts = ts or datetime.now(timezone.utc)
        self._events.append({"ts": ts, "ip": ip, "account": account,
                             "success": bool(success)})
        while self._events and (ts - self._events[0]["ts"]).total_seconds() > self.keep_seconds:
            self._events.popleft()                # 오래된 것 정리
        return self

    def check(self):
        """지금까지 모인 시도에서 계정 차원 공격을 점검해 결과(목록)를 돌려준다."""
        return analyze_logins(list(self._events), self.window,
                              self.spray_threshold, self.account_threshold,
                              self.repeat_threshold)


def load_events(path, fmt):
    """로그 파일을 읽어 이벤트 목록으로. (못 읽은 줄 수도 함께)"""
    events, bad = [], 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            e = parse_line(line, fmt)
            if e:
                events.append(e)
            elif line.strip():
                bad += 1
    return events, bad


def write_alert_log(path, results):
    """경보를 ASCII key=value 로 파일에 이어 적는다."""
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(path, "a", encoding="utf-8") as f:
        for r in results:
            tag = "ALERT" if r["level"] == "alert" else "WATCH"
            f.write(f"[{stamp}] {tag} {fmt_file(r)}\n")


def send_webhook(url, results):
    """[v1] 경보를 웹훅(JSON POST)으로 보낸다. 슬랙/디스코드/범용 HTTP 수신기 호환.

    - 주소가 없거나 '경보' 등급이 없으면 아무것도 보내지 않는다.
    - 전송에 실패해도 예외를 밖으로 던지지 않는다(감시가 멈추면 안 되므로).
    """
    alerts = [r for r in results if r["level"] == "alert"]
    if not url or not alerts:
        return
    lines = [f"🔴 {r['ip']} 점수 {r['score']} — {' · '.join(r['reasons'])}" for r in alerts]
    text = f"[{_BRAND}] 경보 {len(alerts)}건\n" + "\n".join(lines)
    payload = json.dumps({"text": text}).encode("utf-8")
    req = urllib.request.Request(
        url, data=payload, method="POST",
        headers={"Content-Type": "application/json", "User-Agent": _BRAND})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            resp.read()
    except Exception as e:  # noqa: BLE001  — 알림 실패가 도구를 멈추게 두지 않는다
        print(f"⚠ 웹훅 전송 실패(무시하고 계속): {e}")


def alert_key(r):
    """자동 감시에서 '같은 경보'를 가릴 이름표 — IP와 등급만.

    시각·점수까지 넣으면 같은 공격자가 조금만 더 움직여도 '새 경보'로 보여
    매 바퀴 재알림이 터진다. IP+등급으로 묶어, 같은 공격자는 한 번만 알리고
    관찰→경보로 '승격'될 때만 다시 알린다.
    """
    return f"{r['ip']}|{r['level']}"


def run_watch(a):
    """[v1] N초마다 로그를 다시 읽어 '새로 생기거나 바뀐 경보만' 알린다."""
    print(f"자동 감시 시작 — {a.watch}초마다 {a.logfile} 재검사 (Ctrl+C 로 중지)")
    seen = None
    seen_dist = set()           # 이미 알린 분산 신호 종류(분산 무차별/스캔)
    try:
        while True:
            events, _ = load_events(a.logfile, a.format)
            results = analyze(events, a.window, a.probe_threshold,
                              a.auth_threshold, a.rate_threshold, a.score_threshold)
            current = {alert_key(r): r for r in results}  # IP+등급을 '이름표'로
            dist = detect_distributed(events, a.window, a.dist_threshold)  # [v2] 서버 전체
            dist_now = {d["kind"] for d in dist}
            stamp = datetime.now().strftime("%H:%M:%S")
            if seen is None:                      # 첫 바퀴 = 기준선(조용)
                seen = set(current)
                seen_dist = set(dist_now)
                print(f"[{stamp}] 기준선 — 현재 경보 {len(current)}건·분산 {len(dist_now)}건 저장")
            else:
                fresh = [current[k] for k in current if k not in seen]
                fresh_dist = [d for d in dist if d["kind"] not in seen_dist]
                if fresh or fresh_dist:
                    print(f"[{stamp}] 🔔 새 경보 {len(fresh)}건·분산 {len(fresh_dist)}건")
                    for r in fresh:
                        icon = "🔴" if r["level"] == "alert" else "🟡"
                        print("  " + icon + " " + fmt_screen(r))
                    for d in fresh_dist:
                        print(f"  🌐 {d['kind']} — 서로 다른 IP {d['ips']}개 (한 {d['window']}초 창)")
                    if a.alert_log:
                        write_alert_log(a.alert_log, fresh)
                    send_webhook(a.webhook, fresh)   # 새 경보만 알림(소음 방지)
                else:
                    print(f"[{stamp}] 새 경보 없음")
                seen |= set(current)
                seen_dist |= dist_now
            time.sleep(a.watch)
    except KeyboardInterrupt:
        print("\n감시 중지.")


# ───────────────────────── 실시간 상황판(대시보드) ─────────────────────────
# 대표님 요청: 슬랙 알림 대신, 침투 시도를 '실시간 화면'으로 보여준다.
# 원칙 유지: 설치할 것 0개 — 파이썬 표준 http.server 와 순수 HTML/JS 만 쓴다.
#   (1) 백그라운드 스레드가 scan_interval 초마다 로그를 다시 읽어 최신 경보를 갱신
#   (2) 작은 웹서버가 화면(/)과 자료(/api/alerts·JSON)를 내려준다
#   (3) 화면이 3초마다 /api/alerts 를 받아와 상황판을 다시 그린다


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S") if dt else None


def _is_suspicious(e):
    """이 요청 한 건이 '수상한가' — 없는주소(404)·인증거부·탐침경로·도구 지문 중 하나라도."""
    return (_is_nf(e) or _is_auth_fail(e) or bool(_odd_flags(e))
            or is_probe_path(e["path"]) or is_tool(e["ua"]))


def _event_kind(e):
    """수상한 요청 한 건에 붙일 유형 이름
    (우선순위: 의심 헤더 > 공격 페이로드 > 탐침 > 비표준 메서드 > 인증거부 > 없는주소 > 권한 밖 경로 > 도구).
    이상한 메서드로 온 401 은 로그인 시도가 아니라 스캐너라서 인증거부보다 앞에 둔다."""
    if is_honey_path(e["path"]):           # 미끼는 '확실한 공격자'라는 뜻이라 가장 먼저
        return "미끼 접근"
    flags = _odd_flags(e)
    if any(f.startswith("의심 헤더") for f in flags):
        return "의심 헤더"
    if any(f.startswith("공격 페이로드") for f in flags):
        return "공격 페이로드"
    if is_ai_probe_path(e["path"]):
        return "AI 통로 탐색"
    if is_probe_path(e["path"]):
        return "탐침경로"
    if flags:
        return "비표준 메서드"
    if _is_auth_fail(e):
        return "인증거부"
    if e["status"] == 404:
        return "없는 주소"
    if _is_offlimits(e):
        return "권한 밖 경로"
    if is_tool(e["ua"]):
        return "도구 접근"
    return "요청"


def _severity(kind):
    """유형 → 심각도(위험/경고). 탐침·인증거부는 명백히 악의적 → 위험."""
    return "위험" if kind in ("미끼 접근", "탐침경로", "AI 통로 탐색", "인증거부", "의심 헤더", "공격 페이로드") else "경고"


def recommend(ip, path, status, ua, kind):
    """규칙 기반 대응 추천 — 침투 유형을 보고 즉시 구체적 조치를 제시(오프라인·무료).

    진짜 LLM 호출이 아니라 '보안 전문가의 대응 규칙'을 코드로 옮긴 것.
    MES(Windows) 서버 기준의 방화벽 차단 명령까지 만들어 준다. 인터넷·API 키 불필요.
    """
    actions = []
    if kind == "미끼 접근":
        headline = ("정상 사용자는 절대 갈 일 없는 미끼 주소에 접근 — 사람이든 도구든 '숨은 주소를 뒤지는 중'인 "
                    "확실한 공격자.")
        actions.append("이 IP 의 다른 요청(로그인 시도·다른 경로)을 바로 확인하세요.")
        actions.append("통신사·가정 회선이 아니면 차단을 권합니다(미끼는 오탐이 거의 없음).")
        actions.append("사내 IP 라면 그 PC 가 감염됐거나 내부자가 뒤지는 중일 수 있음 — 그 PC 부터 점검.")
    elif kind == "탐침경로":
        headline = "민감·숨은 경로를 노린 스캐너(자동 정찰). 공개되면 안 될 주소를 찔러봄."
        actions.append(f"이 경로({path})가 실제 서버에 존재·노출되는지 확인하고, 그렇다면 즉시 비공개로.")
        actions.append("같은 IP가 여러 경로를 훑으면 스캐너로 보고 그 IP를 차단 대상에 올린다.")
    elif kind == "AI 통로 탐색":
        headline = ("AI 도구 통로(MCP 서버)나 AI 설정 파일을 찾는 스캐너. 열려 있으면 회사 시스템을 "
                    "AI 비서 권한으로 조작하거나 AI 서비스 키를 훔쳐 갈 수 있음.")
        actions.append(f"이 주소({path})가 실제로 응답하는지 확인 — 2xx 면 즉시 막고, 그 서버의 MCP·AI 키를 바꾼다.")
        actions.append("회사가 MCP 를 쓰지 않으면 이런 요청은 전부 정찰 → 같은 IP 가 반복하면 차단 대상에 올린다.")
    elif kind == "인증거부":
        headline = "로그인·권한 돌파 시도(무차별 대입 가능성). 반복되면 계정이 뚫릴 위험."
        actions.append("대상 계정에 로그인 실패 잠금(예: 5회 실패 시 잠금)이 걸려 있는지 확인·강화.")
        actions.append("같은 IP의 반복 실패면 IP 차단, 한 계정에 여러 IP면 그 계정 비밀번호 강제 변경.")
        if status == 423:
            actions.append("상태 423=이미 계정 잠금 발동 → 무차별 대입의 결정적 증거. 우선 대응.")
    elif kind == "의심 헤더" and status == 403:
        # 앞단(Caddy 등)이 이미 거절한 경우 — 공격 의도는 그대로지만 앱까지 가지 않았다
        headline = ("프레임워크 취약점 공격 시도(React2Shell 류) — 앞단에서 이미 거절됨(403). "
                    "요청이 앱까지 가지 않았습니다.")
        actions.append("추가 조치는 필요 없습니다. 앞단 거절 규칙이 제대로 작동하고 있다는 뜻입니다.")
        actions.append("같은 IP가 계속 반복하면 IP 차단을 고려하세요(반복 공격자).")
    elif kind == "공격 페이로드":
        headline = ("요청 안에 공격 문자열(SQL 인젝션·XSS·경로 순회·명령 주입)이 담긴 직접 공격이에요. "
                    "데이터 유출·변조·서버 장악을 노려요.")
        actions.append("앱이 입력을 그대로 쿼리·명령·HTML 에 쓰지 않는지(파라미터 바인딩·이스케이프) 즉시 점검.")
        actions.append("성공 응답(2xx)을 받았다면 침해 가능성 — 해당 데이터·로그·파일 변경 여부를 확인하고 이 IP 를 차단.")
    elif kind == "의심 헤더":
        headline = ("프레임워크 취약점 공격 시도(예: Next.js 'Next-Action' 헤더를 쓰는 React2Shell 류). "
                    "원격 코드 실행을 노리는 위험한 요청.")
        actions.append("웹 프레임워크(Next.js/React) 버전이 해당 취약점이 고쳐진 버전인지 즉시 확인.")
        actions.append("앱이 그 기능(서버 액션)을 쓰지 않으면 앞단(Caddy/nginx)에서 이 헤더가 있는 요청을 거절.")
        actions.append("같은 IP의 다른 요청과 서버의 파일·프로세스 변경 여부를 점검(침해 흔적 확인).")
    elif kind == "비표준 메서드":
        headline = "표준이 아닌 HTTP 메서드 — 스캐너가 서버 종류를 떠볼 때 흔히 씀."
        actions.append("웹서버가 표준 메서드 외에는 거절(405)하는지 확인. 반복되면 스캐너로 보고 관찰·차단.")
    elif kind == "권한 밖 경로":
        headline = "로그인 없이 보호된 경로를 훑음(정찰). 무엇이 있는지 떠보는 단계."
        actions.append("단발이면 소음일 수 있으나, 같은 IP가 여러 경로를 훑으면 스캐너로 보고 관찰·차단.")
        actions.append("API가 아닌 경로까지 401로 답하면 404로 돌려 공격 표면을 줄이는 것도 방법.")
    elif kind == "없는 주소":
        headline = "없는 주소 훑기(정찰). 서버 구조를 떠보는 초기 단계일 수 있음."
        actions.append("단발이면 소음일 수 있으나, 같은 IP가 반복하면 스캐너로 보고 관찰·차단.")
    else:
        headline = "자동화 도구의 접근."
        actions.append("정상 트래픽인지 확인하고, 아니면 차단 대상에 올린다.")
    if is_tool(ua):
        actions.append("User-Agent 가 자동화 도구 지문(사람 아님) — 봇·스캐너 차단 정책 대상.")
    # Windows(MES) 방화벽 차단 명령 — 관리자 권한에서 실행하면 이 IP 의 인바운드를 막는다
    block_cmd = (f'netsh advfirewall firewall add rule '
                 f'name="LogSentry-block-{ip}" dir=in action=block remoteip={ip}')
    caution = ("운영 MES 서버에선 '즉시 차단'보다 먼저 '경고 모드'로 며칠 지켜보세요 — "
               "정상 직원이 실수로 막히는 오탐을 피하기 위해. 확실한 공격 IP만 위 명령으로 차단.")
    return {"headline": headline, "severity": _severity(kind),
            "actions": actions, "block_cmd": block_cmd, "caution": caution}


def _fmt_time(ts):
    """datetime → 화면용 시각(초 단위). 밀리초는 너무 길어 보여 빼고 초까지만."""
    return ts.strftime("%H:%M:%S") if ts else "—"


def _timeline_entry(time_disp, ts_iso, ip, path, method, status, ua, kind):
    """타임라인 한 줄 + 상세·추천을 한 데 담는 공통 틀(로그에서 오든 DB에서 오든 같은 모양)."""
    return {
        "time": time_disp, "ts_iso": ts_iso or "", "ip": ip, "path": path,
        "method": method or "GET", "status": status, "ua": ua or "",
        "kind": kind, "severity": _severity(kind), "tool": is_tool(ua),
        "edge_blocked": edge_blocked(kind, status),
        "rec": recommend(ip, path, status, ua, kind),
    }


def edge_blocked(kind, status):
    """앞단(Caddy)이 문 앞에서 거절한 공격인지 — 의심 헤더 요청이 403 이면 앱까지 안 간 것."""
    return kind == "의심 헤더" and status == 403


def build_timeline(events, limit=60):
    """[DB 미사용 시] 개별 공격 요청을 '시간 순(최근 먼저)'으로 — 누적 요약이 아니라 한 건 한 건.

    신뢰 IP·정상 소음(_SKIP)은 뺀다. timestamp() 로 정렬해 aware/naive 혼용 오류를 피한다.
    """
    susp = [e for e in events
            if not _is_trusted(e["ip"])
            and not any(e["path"].startswith(s) for s in _SKIP)
            and _is_suspicious(e)]
    susp.sort(key=lambda e: e["ts"].timestamp() if e["ts"] else float("-inf"), reverse=True)
    out = []
    for e in susp[:limit]:
        iso = e["ts"].isoformat() if e["ts"] else ""
        out.append(_timeline_entry(_fmt_time(e["ts"]), iso, e["ip"], e["path"],
                                   e.get("method"), e["status"], e.get("ua"), _event_kind(e)))
    return out


# ───────────────────────── 침투 흔적 DB(SQLite, 파이썬 내장) ─────────────────────────
# 대표님 요청: 침투 흔적을 '따로 DB에도' 남긴다. SQLite 는 파이썬에 기본 내장 → '설치 0' 원칙 유지.
# 서버를 꺼도 흔적이 파일(logsentry.db)로 남아, 나중에 '언제 누가 몇 번' 조회·집계가 된다.

def open_db(path):
    """DB 파일을 열고(없으면 만들고) 침투 기록 표를 준비한다."""
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS intrusion("
        "ts TEXT, ip TEXT, path TEXT, status INTEGER, method TEXT, ua TEXT,"
        "kind TEXT, severity TEXT, seen_at TEXT,"
        "UNIQUE(ts, ip, path, status))")   # 같은 요청 중복 저장 방지
    # 차단한 IP 목록(되돌리기용 active 플래그 포함)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS blocklist("
        "ip TEXT PRIMARY KEY, reason TEXT, blocked_at TEXT, rule_name TEXT,"
        "active INTEGER DEFAULT 1)")
    # 차단·해제 시도 감사기록(언제·어느 IP·무엇을·결과) — 이력/책임 추적
    conn.execute(
        "CREATE TABLE IF NOT EXISTS block_audit("
        "ts TEXT, ip TEXT, action TEXT, result TEXT, detail TEXT)")
    # 신뢰 IP(오탐 처리) — 여기 든 IP 는 공격으로 세지도 보여주지도 않는다
    conn.execute(
        "CREATE TABLE IF NOT EXISTS trusted("
        "ip TEXT PRIMARY KEY, added_at TEXT)")
    # 공격 IP 출처 조회 결과(나라·기관·종류) — 한 번 물은 IP 는 다시 안 묻게 저장
    conn.execute(
        "CREATE TABLE IF NOT EXISTS ip_info("
        "ip TEXT PRIMARY KEY, data TEXT, looked_at TEXT)")
    # 사고 의심('뚫렸나?') — 확인함(ack) 표시로 처리, 지우지 않음
    conn.execute(
        "CREATE TABLE IF NOT EXISTS incident("
        "key TEXT PRIMARY KEY, ts TEXT, ip TEXT, type TEXT, data TEXT,"
        "ack INTEGER DEFAULT 0, ack_at TEXT, found_at TEXT)")
    # 작은 상태 저장소(매일 요약을 오늘 보냈는지 등 — 재시작해도 두 번 안 보내게)
    conn.execute("CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT)")
    # 소프트 삭제 — 화면에서 지워도 바로 안 없애고 '삭제함'으로 옮겨 복구할 수 있게.
    # 이미 쓰던 DB 에도 칸을 더한다(없을 때만). 기존 행은 deleted=0(안 지움).
    cols = {r[1] for r in conn.execute("PRAGMA table_info(intrusion)")}
    if "deleted" not in cols:
        conn.execute("ALTER TABLE intrusion ADD COLUMN deleted INTEGER DEFAULT 0")
    if "deleted_at" not in cols:
        conn.execute("ALTER TABLE intrusion ADD COLUMN deleted_at TEXT")
    conn.commit()
    return conn


def store_events(conn, events):
    """수상한 요청만 DB 에 영구 저장(중복은 UNIQUE 로 자동 무시). 새로 저장된 건수를 돌려준다."""
    now = datetime.now().isoformat(timespec="seconds")
    saved = 0
    for e in events:
        if _is_trusted(e["ip"]):
            continue
        if any(e["path"].startswith(s) for s in _SKIP):
            continue
        if not _is_suspicious(e):
            continue
        kind = _event_kind(e)
        ts_iso = e["ts"].isoformat() if e["ts"] else ""
        cur = conn.execute(
            "INSERT OR IGNORE INTO intrusion"
            "(ts, ip, path, status, method, ua, kind, severity, seen_at)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            (ts_iso, e["ip"], e["path"], e["status"], e.get("method") or "GET",
             e.get("ua") or "", kind, _severity(kind), now))
        saved += cur.rowcount
    conn.commit()
    return saved


def recent_intrusions(conn, limit=60):
    """DB 에서 최근 침투 흔적을 시간 순(최근 먼저)으로 꺼내 타임라인 모양으로."""
    cur = conn.execute(
        "SELECT ts, ip, path, status, method, ua, kind FROM intrusion"
        " WHERE COALESCE(deleted,0)=0 ORDER BY ts DESC LIMIT ?", (limit,))
    out = []
    for ts, ip, path, status, method, ua, kind in cur.fetchall():
        try:
            dt = datetime.fromisoformat(ts) if ts else None
        except ValueError:
            dt = None
        out.append(_timeline_entry(_fmt_time(dt), ts, ip, path, method, status, ua, kind))
    return out


def intrusions_by_ip(conn, ip, limit=300):
    """한 IP 의 침투 흔적 전체(최근 먼저) — 타임라인에 없어도 DB 에서 직접 꺼낸다."""
    cur = conn.execute(
        "SELECT ts, ip, path, status, method, ua, kind FROM intrusion"
        " WHERE ip=? AND COALESCE(deleted,0)=0 ORDER BY ts DESC LIMIT ?", (ip, limit))
    out = []
    for ts, ip2, path, status, method, ua, kind in cur.fetchall():
        try:
            dt = datetime.fromisoformat(ts) if ts else None
        except ValueError:
            dt = None
        out.append(_timeline_entry(_fmt_time(dt), ts, ip2, path, method, status, ua, kind))
    return out


# ──────────────────────────────────────────────────────────────────────────
# IP 차단 엔진 — 상황판의 '이 IP 차단' 버튼이 호출. 실제 Windows 방화벽을 조작한다.
#   안전장치: ① IP 형식 엄격 검증(명령어 주입 차단)  ② 자기자신·링크로컬 거부
#            ③ 모든 시도를 감사기록(block_audit)에 남김  ④ 되돌리기(차단 해제) 지원
# ──────────────────────────────────────────────────────────────────────────
_IPV4 = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")


def _valid_ipv4(ip):
    """엄격한 IPv4 검사 — 숫자·점 외의 것은 전부 거부(그래서 명령어 주입이 불가능)."""
    m = _IPV4.match(ip or "")
    return bool(m) and all(0 <= int(g) <= 255 for g in m.groups())


def _is_private(ip):
    """사설망 IP(10/172.16~31/192.168)인가 — 차단 시 '사내 직원일 수 있음' 경고용."""
    o = [int(x) for x in ip.split(".")]
    return o[0] == 10 or (o[0] == 172 and 16 <= o[1] <= 31) or (o[0] == 192 and o[1] == 168)


def _block_refusal(ip):
    """차단하면 안 되는 IP 면 거부 사유(문자열), 괜찮으면 None 을 돌려준다."""
    if not _valid_ipv4(ip):
        return "IP 형식이 올바르지 않습니다 (IPv4 가 아님) — 차단하지 않습니다."
    o = [int(x) for x in ip.split(".")]
    if o[0] == 127:
        return "로컬(127.x)은 '당신 자신'입니다 — 차단하면 스스로를 막습니다. 거부합니다."
    if o[0] == 169 and o[1] == 254:
        return "링크-로컬(169.254.x)은 차단 대상이 아닙니다 — 거부합니다."
    if o == [0, 0, 0, 0] or o[0] == 0:
        return "0.x 주소는 차단할 수 없습니다 — 거부합니다."
    return None


def _rule_name(ip):
    return f"LogSentry-block-{ip}"


def _subnet24(ip):
    """IP → 그 /24 대역 문자열(예: 203.0.113.77 → 203.0.113.0/24)."""
    a, b, c, _ = ip.split(".")
    return f"{a}.{b}.{c}.0/24"


def _target_rule(ip, scope):
    """차단 대상·규칙이름·표시키를 scope(ip|subnet)에 맞게 돌려준다."""
    if scope == "subnet":
        net = _subnet24(ip)                       # 203.0.113.0/24
        base = net.split("/")[0].replace(".", "-")
        return net, f"LogSentry-block-{base}_24", net
    return ip, _rule_name(ip), ip


def _run_netsh(args):
    """netsh 를 '셸 없이' 실행(리스트 인자 → 명령어 주입 불가). (종료코드, 메시지) 반환."""
    if os.name != "nt":
        return 1, "이 기능은 Windows 방화벽(netsh)에서만 동작합니다."
    try:
        r = subprocess.run(["netsh", *args], capture_output=True, timeout=10)
    except FileNotFoundError:
        return 1, "netsh 를 찾을 수 없습니다."
    except subprocess.TimeoutExpired:
        return 1, "netsh 응답 시간 초과."
    raw = (r.stdout or b"") + b"\n" + (r.stderr or b"")
    return r.returncode, _decode_cmd_output(raw)


def _decode_cmd_output(raw):
    """명령 출력 바이트 → 글자. Windows 는 PC 설정에 따라 UTF-8 로도, 옛 한글(cp949)로도 내보낸다.
    UTF-8 로 먼저 '엄격하게' 풀어 보고 안 되면 cp949 — 한글 cp949 바이트는 UTF-8 로 거의 안 풀려서 판별이 안전하다.
    (예전엔 cp949 로만 풀어서, UTF-8 로 내보내는 운영 서버에서 '확인됨.' 이 '�숋�쐞�맜' 처럼 깨져 조치 기록에 남았다)"""
    raw = raw or b""
    try:
        return raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        return raw.decode("cp949", "replace").strip()


def _audit(db_path, ip, action, result, detail):
    """차단·해제 시도를 감사기록 표에 남긴다(실패해도 본 기능은 멈추지 않음)."""
    if not db_path:
        return
    try:
        conn = open_db(db_path)
        conn.execute(
            "INSERT INTO block_audit(ts, ip, action, result, detail) VALUES(?,?,?,?,?)",
            (datetime.now().isoformat(timespec="seconds"), ip, action, result, (detail or "")[:300]))
        conn.commit()
        conn.close()
    except Exception:  # noqa: BLE001
        pass


def block_ip(db_path, ip, reason="", scope="ip"):
    """IP(또는 /24 대역)를 실제로 차단(Windows 방화벽 inbound 규칙 추가). 결과 dict 반환.

    scope="subnet" 이면 그 IP 의 /24 대역 전체를 막는다(공격자가 IP 를 바꿔가며 올 때).
    표시키(key)=실제 막은 대상(IP 또는 'a.b.c.0/24') — 되돌릴 때 이 키를 쓴다.
    """
    refuse = _block_refusal(ip)                   # 대상 IP 로 자기자신·형식 검증(대역도 동일)
    if refuse:
        _audit(db_path, ip, "block", "refused", refuse)
        return {"ok": False, "ip": ip, "status": "refused", "message": refuse}
    target, rule, key = _target_rule(ip, scope)
    rc, msg = _run_netsh(["advfirewall", "firewall", "add", "rule",
                          f"name={rule}", "dir=in", "action=block",
                          f"remoteip={target}"])
    if rc == 0:
        if db_path:
            try:
                conn = open_db(db_path)
                conn.execute(
                    "INSERT OR REPLACE INTO blocklist(ip, reason, blocked_at, rule_name, active)"
                    " VALUES(?,?,?,?,1)",
                    (key, reason, datetime.now().isoformat(timespec="seconds"), rule))
                conn.commit()
                conn.close()
            except Exception:  # noqa: BLE001
                pass
        _audit(db_path, key, "block", "ok", msg)
        what = f"대역 {key} 전체(약 254개 IP)" if scope == "subnet" else f"{key} 의 들어오는 연결"
        return {"ok": True, "ip": ip, "key": key, "status": "blocked", "private": _is_private(ip),
                "message": f"차단 완료 — {what}을 방화벽에서 막았습니다."
                           + ("  ⚠ 사설 IP라 사내 직원일 수 있으니 확인하세요." if _is_private(ip) else "")}
    low = msg.lower()
    if any(k in msg for k in ("권한", "액세스", "관리자")) or any(k in low for k in ("elevat", "administrator", "denied", "requires")):
        hint = "실제 차단 실패 — 상황판을 '관리자 권한'으로 실행해야 방화벽을 바꿀 수 있습니다."
    else:
        hint = "방화벽 명령 실행에 실패했습니다."
    _audit(db_path, key, "block", "failed", msg)
    return {"ok": False, "ip": ip, "key": key, "status": "failed", "message": hint, "detail": msg[:200]}


def unblock_ip(db_path, key):
    """차단했던 대상을 되돌린다(방화벽 규칙 삭제). key=IP 또는 'a.b.c.0/24'."""
    if "/" in key:                                 # 대역 해제
        base = key.split("/")[0]
        if not _valid_ipv4(base):
            return {"ok": False, "ip": key, "status": "refused", "message": "대역 형식이 올바르지 않습니다."}
        a, b, c, _ = base.split(".")
        rule = f"LogSentry-block-{a}-{b}-{c}-0_24"
    elif _valid_ipv4(key):                          # 단일 IP 해제
        rule = _rule_name(key)
    else:
        return {"ok": False, "ip": key, "status": "refused", "message": "IP 형식이 올바르지 않습니다."}
    rc, msg = _run_netsh(["advfirewall", "firewall", "delete", "rule", f"name={rule}"])
    ok = rc == 0
    if db_path:
        try:
            conn = open_db(db_path)
            conn.execute("UPDATE blocklist SET active=0 WHERE ip=?", (key,))
            conn.commit()
            conn.close()
        except Exception:  # noqa: BLE001
            pass
    _audit(db_path, key, "unblock", "ok" if ok else "failed", msg)
    return {"ok": ok, "ip": key, "key": key, "status": "unblocked" if ok else "failed",
            "message": "차단 해제 완료 — 다시 연결을 허용합니다." if ok
                       else "해제 실패(관리자 권한이 필요할 수 있습니다)."}


def export_evidence(db_path, ip):
    """그 IP 의 침투 기록을 텍스트 파일로 내보낸다(보고·신고용 증거). 결과 dict 반환."""
    if not _valid_ipv4(ip):
        return {"ok": False, "message": "IP 형식이 올바르지 않습니다."}
    if not db_path or not os.path.exists(db_path):
        return {"ok": False, "message": "저장된 기록(DB)이 없어 내보낼 수 없습니다."}
    try:
        conn = open_db(db_path)
        rows = conn.execute(
            "SELECT ts, path, status, method, ua, kind, severity FROM intrusion"
            " WHERE ip=? ORDER BY ts", (ip,)).fetchall()
        conn.close()
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "message": f"DB 읽기 실패: {e}"}
    if not rows:
        return {"ok": False, "message": f"{ip} 관련 기록이 없습니다."}
    outdir = os.path.dirname(os.path.abspath(db_path)) or "."
    fname = f"evidence_{ip.replace('.', '-')}_{datetime.now():%Y%m%d_%H%M%S}.txt"
    path = os.path.join(outdir, fname)
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"# LogSentry 증거 — 공격자 {ip}\n")
            f.write(f"# 생성 {datetime.now().isoformat(timespec='seconds')} · 총 {len(rows)}건\n")
            f.write("# 시각\t심각도\t유형\t상태\t요청\t도구지문\n\n")
            for ts, pth, status, method, ua, kind, sev in rows:
                f.write(f"{ts}\t{sev}\t{kind}\t{status}\t{method} {pth}\t{ua}\n")
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "message": f"파일 저장 실패: {e}"}
    _audit(db_path, ip, "evidence", "ok", path)
    return {"ok": True, "count": len(rows), "path": path,
            "message": f"{ip} 관련 {len(rows)}건을 저장했습니다:\n{path}"}


def load_blocked(db_path):
    """현재 차단 중인 IP 집합(상황판 켤 때 DB 에서 복원)."""
    if not db_path or not os.path.exists(db_path):
        return set()
    try:
        conn = open_db(db_path)
        rows = conn.execute("SELECT ip FROM blocklist WHERE active=1").fetchall()
        conn.close()
        return {r[0] for r in rows}
    except Exception:  # noqa: BLE001
        return set()


def trust_ip(db_path, ip):
    """IP 를 신뢰 목록에 넣는다(오탐 처리) — 이후 공격으로 세지도 보여주지도 않는다."""
    if not _valid_ipv4(ip):
        return {"ok": False, "ip": ip, "message": "IP 형식이 올바르지 않습니다."}
    if db_path:
        try:
            conn = open_db(db_path)
            conn.execute("INSERT OR REPLACE INTO trusted(ip, added_at) VALUES(?,?)",
                         (ip, datetime.now().isoformat(timespec="seconds")))
            conn.commit()
            conn.close()
        except Exception:  # noqa: BLE001
            pass
    _audit(db_path, ip, "trust", "ok", "신뢰 IP 추가(오탐 처리)")
    return {"ok": True, "ip": ip, "message": f"{ip} 를 신뢰 IP로 표시했습니다 — 더는 공격으로 보이지 않습니다."}


def untrust_ip(db_path, ip):
    """신뢰 목록에서 뺀다(되돌리기) — 다시 탐지 대상이 된다."""
    if db_path:
        try:
            conn = open_db(db_path)
            conn.execute("DELETE FROM trusted WHERE ip=?", (ip,))
            conn.commit()
            conn.close()
        except Exception:  # noqa: BLE001
            pass
    _audit(db_path, ip, "untrust", "ok", "신뢰 IP 해제")
    return {"ok": True, "ip": ip, "message": f"{ip} 신뢰를 해제했습니다 — 다시 탐지합니다."}


def load_trusted(db_path):
    """현재 신뢰(오탐 처리) IP 집합."""
    if not db_path or not os.path.exists(db_path):
        return set()
    try:
        conn = open_db(db_path)
        rows = conn.execute("SELECT ip FROM trusted").fetchall()
        conn.close()
        return {r[0] for r in rows}
    except Exception:  # noqa: BLE001
        return set()


def load_history(db_path, limit=200):
    """'조치 기록' 화면용 — 지금 차단 중인 대상 · 신뢰 IP · 조치 이력(최근 먼저)."""
    empty = {"blocked": [], "trusted": [], "audit": [], "db": bool(db_path)}
    if not db_path or not os.path.exists(db_path):
        return empty
    try:
        conn = open_db(db_path)
        blocked = [{"ip": ip, "reason": reason or "", "blocked_at": at or ""}
                   for ip, reason, at in conn.execute(
                       "SELECT ip, reason, blocked_at FROM blocklist"
                       " WHERE active=1 ORDER BY blocked_at DESC").fetchall()]
        trusted = [{"ip": ip, "added_at": at or ""}
                   for ip, at in conn.execute(
                       "SELECT ip, added_at FROM trusted ORDER BY added_at DESC").fetchall()]
        audit = [{"ts": ts or "", "ip": ip or "", "action": action or "",
                  "result": result or "", "detail": (detail or "")[:200]}
                 for ts, ip, action, result, detail in conn.execute(
                     "SELECT ts, ip, action, result, detail FROM block_audit"
                     " ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()]
        conn.close()
        return {"blocked": blocked, "trusted": trusted, "audit": audit, "db": True}
    except Exception:  # noqa: BLE001
        return empty


# ──────────────────────────────────────────────────────────────────────────
# 공격 내역 삭제·복구 (소프트 삭제) — 화면에서 지워도 '삭제함'으로 옮겨 복구 가능.
#   scope="one": 한 건(ts·ip·path·status 로 특정)  ·  scope="ip": 그 IP 전체
# ──────────────────────────────────────────────────────────────────────────
def _intrusion_filter(data):
    """요청 → (SQL 조건, 값들). 한 건이면 네 값 모두, IP 전체면 ip 만."""
    ip = (data.get("ip") or "").strip()
    if not ip:
        return None, None
    if data.get("scope") == "ip":
        return "ip=?", [ip]
    return "ts=? AND ip=? AND path=? AND status=?", [
        data.get("ts") or "", ip, data.get("path") or "", int(data.get("status") or 0)]


def _set_deleted(db_path, data, flag):
    """공격 내역을 삭제 표시(flag=1) 또는 복구(flag=0). 바뀐 건수를 돌려준다."""
    where, params = _intrusion_filter(data)
    if not db_path or not where:
        return {"ok": False, "count": 0, "message": "대상이 올바르지 않습니다."}
    try:
        conn = open_db(db_path)
        now = datetime.now().isoformat(timespec="seconds") if flag else None
        cur = conn.execute(
            f"UPDATE intrusion SET deleted=?, deleted_at=? WHERE {where} AND COALESCE(deleted,0)=?",
            [flag, now] + params + [0 if flag else 1])
        conn.commit()
        n = cur.rowcount
        conn.close()
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "count": 0, "message": f"처리 실패: {e}"}
    act = "log_delete" if flag else "log_restore"
    _audit(db_path, (data.get("ip") or ""), act, "ok", f"{n}건 {'삭제' if flag else '복구'}")
    return {"ok": True, "count": n,
            "message": (f"{n}건을 삭제했습니다(삭제함에서 복구 가능)." if flag
                        else f"{n}건을 복구했습니다.")}


# 한 번에 '전부'를 지우는 요청은 확인 문구를 직접 입력해야만 받는다(화면을 우회한 요청도 거절).
# 12-13 실사고: 확인창이 '타임라인의 기록'이라고만 말해 화면 정리인 줄 알고 눌렀다가 3주치 4,885건이 삭제함으로 감.
BULK_CONFIRM = "전체 삭제"


def _bulk_refused(data):
    if str(data.get("confirm") or "").strip() != BULK_CONFIRM:
        return {"ok": False, "count": 0,
                "message": f"전체 처리는 확인 문구 '{BULK_CONFIRM}'를 입력해야 합니다."}
    return None


def delete_logs(db_path, data):
    if data.get("scope") == "all":            # 쌓인 기록 전부(DB 전체)를 삭제함으로
        refused = _bulk_refused(data)
        if refused:
            return refused
        if not db_path or not os.path.exists(db_path):
            return {"ok": False, "count": 0, "message": "DB 없음"}
        try:
            conn = open_db(db_path)
            now = datetime.now().isoformat(timespec="seconds")
            cur = conn.execute(
                "UPDATE intrusion SET deleted=1, deleted_at=? WHERE COALESCE(deleted,0)=0", [now])
            conn.commit(); n = cur.rowcount; conn.close()
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "count": 0, "message": f"처리 실패: {e}"}
        _audit(db_path, "", "log_delete", "ok", f"{n}건 전체 삭제")
        return {"ok": True, "count": n, "message": f"{n}건을 모두 삭제했습니다(삭제함에서 복구 가능)."}
    return _set_deleted(db_path, data, 1)


def delete_many(db_path, items, flag=1):
    """선택한 여러 건을 한 번에 삭제(flag=1) 또는 복구(flag=0). 바뀐 건수 반환."""
    if not db_path or not os.path.exists(db_path):
        return {"ok": False, "count": 0, "message": "DB 없음"}
    rows = [i for i in (items or []) if isinstance(i, dict)][:3000]   # 과도한 요청 방지
    if not rows:
        return {"ok": False, "count": 0, "message": "선택한 항목이 없습니다."}
    try:
        conn = open_db(db_path)
        now = datetime.now().isoformat(timespec="seconds") if flag else None
        n = 0
        for it in rows:
            cur = conn.execute(
                "UPDATE intrusion SET deleted=?, deleted_at=?"
                " WHERE ts=? AND ip=? AND path=? AND status=? AND COALESCE(deleted,0)=?",
                [flag, now, it.get("ts") or "", it.get("ip") or "", it.get("path") or "",
                 int(it.get("status") or 0), 0 if flag else 1])
            n += cur.rowcount
        conn.commit()
        conn.close()
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "count": 0, "message": f"처리 실패: {e}"}
    _audit(db_path, "", "log_delete" if flag else "log_restore", "ok",
           f"선택 {n}건 {'삭제' if flag else '복구'}")
    return {"ok": True, "count": n,
            "message": (f"선택한 {n}건을 삭제했습니다(삭제함에서 복구 가능)." if flag
                        else f"선택한 {n}건을 복구했습니다.")}


def restore_logs(db_path, data):
    if data.get("scope") == "all":            # 삭제함 전체 복구
        data = {"ip": "*", "scope": "allrows"}
    if data.get("scope") == "allrows":
        if not db_path:
            return {"ok": False, "count": 0, "message": "DB 없음"}
        try:
            conn = open_db(db_path)
            cur = conn.execute("UPDATE intrusion SET deleted=0, deleted_at=NULL WHERE deleted=1")
            conn.commit(); n = cur.rowcount; conn.close()
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "count": 0, "message": f"처리 실패: {e}"}
        _audit(db_path, "", "log_restore", "ok", f"{n}건 전체 복구")
        return {"ok": True, "count": n, "message": f"{n}건을 모두 복구했습니다."}
    return _set_deleted(db_path, data, 0)


def purge_logs(db_path, data):
    """삭제함을 영구 삭제(복구 불가). scope='all' 이면 삭제함 비우기."""
    if not db_path or not os.path.exists(db_path):
        return {"ok": False, "count": 0, "message": "DB 없음"}
    if data.get("scope") == "all":
        refused = _bulk_refused(data)
        if refused:
            return refused
    try:
        conn = open_db(db_path)
        if data.get("scope") == "all":
            cur = conn.execute("DELETE FROM intrusion WHERE deleted=1")
        else:
            where, params = _intrusion_filter(data)
            if not where:
                conn.close()
                return {"ok": False, "count": 0, "message": "대상이 올바르지 않습니다."}
            cur = conn.execute(f"DELETE FROM intrusion WHERE {where} AND deleted=1", params)
        conn.commit(); n = cur.rowcount; conn.close()
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "count": 0, "message": f"처리 실패: {e}"}
    _audit(db_path, (data.get("ip") or ""), "log_purge", "ok", f"{n}건 영구삭제")
    return {"ok": True, "count": n, "message": f"{n}건을 영구 삭제했습니다(복구 불가)."}


def load_deleted(db_path, limit=300):
    """'삭제함' 화면용 — 삭제 표시된 공격 내역(삭제 시각 최근 먼저)."""
    out = {"rows": [], "db": bool(db_path)}
    if not db_path or not os.path.exists(db_path):
        return out
    try:
        conn = open_db(db_path)
        rows = conn.execute(
            "SELECT ts, ip, path, status, kind, severity, deleted_at FROM intrusion"
            " WHERE deleted=1 ORDER BY deleted_at DESC LIMIT ?", (limit,)).fetchall()
        conn.close()
    except Exception:  # noqa: BLE001
        return out
    out["rows"] = [{"ts": ts or "", "ip": ip or "", "path": path or "", "status": status,
                    "kind": kind or "", "severity": severity or "", "deleted_at": da or ""}
                   for ts, ip, path, status, kind, severity, da in rows]
    return out


def _logo_html():
    """헤더 로고 HTML — 설정 brand_logo(파일 경로 또는 data: URI)가 있으면 이미지, 없으면 기본 방패."""
    v = _BRAND_LOGO
    shield = '<span class="brand-emoji">🛡️</span>'
    if not v:
        return shield
    if not v.startswith("data:"):
        try:
            with open(v, "rb") as f:
                raw = f.read()
            ext = os.path.splitext(v)[1].lower().lstrip(".")
            mime = {"png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg",
                    "svg": "image/svg+xml", "gif": "image/gif", "webp": "image/webp"}.get(ext, "image/png")
            v = f"data:{mime};base64," + base64.b64encode(raw).decode()
        except Exception:  # noqa: BLE001
            return shield
    return '<img class="brand-logo-img" alt="" src="' + v.replace('"', "") + '">'


def esc_html(t):
    return (t or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _host_ok(host):
    """DNS 리바인딩 방지 — Host 의 이름이 localhost 이거나 IP 숫자 주소일 때만 받는다.

    악성 사이트가 자기 도메인을 127.0.0.1 로 가리키게 해서 상황판을 읽는 수법은
    언제나 '도메인 이름'을 쓰므로, 이름이 IP 숫자 또는 localhost 가 아니면 거절한다.
    """
    h = (host or "").strip()
    if not h:
        return False
    if h.startswith("["):                           # [::1]:8790
        name = h[1:h.find("]")] if "]" in h else ""
    elif h.count(":") == 1:                         # 127.0.0.1:8790 / localhost:8790
        name = h.rsplit(":", 1)[0]
    else:
        name = h
    if name.lower() == "localhost":
        return True
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


def _post_allowed(headers, token):
    """조치 요청(POST)이 진짜 상황판 화면에서 왔는지 — (허용 여부, 거절 이유).

    ① Host 가 이 PC 주소  ② Origin 이 있으면 Host 와 같은 출처  ③ 화면에 심어 둔 비밀 표(토큰) 일치.
    다른 사이트는 이 표를 읽을 수 없고(같은 출처 정책), 사용자 지정 헤더도 마음대로 못 붙인다.
    """
    host = headers.get("Host") or ""
    if not _host_ok(host):
        return False, "Host"
    origin = headers.get("Origin")
    if origin is not None:
        if origin == "null" or urllib.parse.urlsplit(origin).netloc.lower() != host.strip().lower():
            return False, "Origin"
    sent = headers.get("X-LogSentry-Token") or ""
    if not (sent and token and hmac.compare_digest(sent, token)):
        return False, "token"
    return True, ""


def print_db(path, limit):
    """쌓인 침투 흔적 DB 를 표로 출력 — 상황판을 켜지 않고도 터미널에서 바로 조회."""
    if not os.path.exists(path):
        print(f"DB 파일이 없습니다: {path}\n(아직 저장된 침투 흔적이 없거나, 상황판을 한 번도 안 켰어요)")
        return
    conn = open_db(path)
    total = conn.execute("SELECT COUNT(*) FROM intrusion").fetchone()[0]
    rows = conn.execute(
        "SELECT ts, ip, status, kind, severity, path FROM intrusion"
        " ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()
    print(f"\n📁 침투 흔적 DB: {path} — 총 {total}건 (최근 {len(rows)}건)\n")
    print(f"{'시각':<20}  {'IP':<16}  상태  {'유형':<10}  {'심각도':<6}  경로")
    print("-" * 96)
    for ts, ip, status, kind, severity, pth in rows:
        t = ts.replace("T", " ")[:19] if ts else "-"
        print(f"{t:<20}  {ip:<16}  {status:<4}  {kind:<10}  {severity:<6}  {pth}")
    agg = conn.execute(
        "SELECT ip, COUNT(*) c FROM intrusion GROUP BY ip ORDER BY c DESC LIMIT 5").fetchall()
    if agg:
        print("\n공격 많은 IP(상위 5):")
        for ip, c in agg:
            print(f"  {ip:<16} {c}건")
    conn.close()


# ──────────────────────────────────────────────────────────────────────────
# 공격 IP 출처 분석 — "어디서 왔고, 어떤 종류의 IP 인가"
#   · 출처: 인터넷 주소 공식 등록기관(RIR: APNIC·ARIN·RIPE…)의 RDAP 조회 → 나라·기관·네트워크 이름
#   · 종류: 기관 이름 + 역방향 이름(rDNS)을 규칙으로 분류(클라우드·호스팅 / 보안 검색엔진 / 통신사·가정)
#   · 외부로 IP 를 묻는 기능이라 설정 "ip_lookup": true 일 때만. 사내·사설·신뢰 IP 는 절대 조회 안 함.
#   · 등록 정보는 IP 주인이 적는 글이라 믿으면 안 됨 → 길이 자르고, 화면에선 반드시 이스케이프.
# ──────────────────────────────────────────────────────────────────────────
_RDAP_BOOTSTRAP = {"v4": "https://data.iana.org/rdap/ipv4.json",
                   "v6": "https://data.iana.org/rdap/ipv6.json"}
_RDAP_FALLBACK = "https://rdap.org/"       # 부트스트랩을 못 받으면 쓰는 중계(알맞은 RIR 로 넘겨 줌)
_IPINFO_OK_TTL = 30 * 86400                # 조회 성공 결과는 30일 재사용
_IPINFO_FAIL_TTL = 3600                    # 실패는 1시간 뒤 다시 시도

_COUNTRY_KO = {
    "KR": "한국", "US": "미국", "CN": "중국", "JP": "일본", "RU": "러시아", "DE": "독일", "NL": "네덜란드",
    "GB": "영국", "FR": "프랑스", "IN": "인도", "SG": "싱가포르", "HK": "홍콩", "TW": "대만", "VN": "베트남",
    "BR": "브라질", "CA": "캐나다", "AU": "호주", "ID": "인도네시아", "TH": "태국", "PH": "필리핀",
    "MY": "말레이시아", "UA": "우크라이나", "PL": "폴란드", "RO": "루마니아", "BG": "불가리아", "TR": "튀르키예",
    "IR": "이란", "IT": "이탈리아", "ES": "스페인", "SE": "스웨덴", "CH": "스위스", "FI": "핀란드", "LT": "리투아니아",
    "LV": "라트비아", "MD": "몰도바", "SC": "세이셸", "BZ": "벨리즈", "PA": "파나마", "ZA": "남아프리카공화국",
    "MX": "멕시코", "AR": "아르헨티나", "CL": "칠레", "EG": "이집트", "IL": "이스라엘", "AE": "아랍에미리트",
    "SA": "사우디아라비아", "PK": "파키스탄", "BD": "방글라데시", "KZ": "카자흐스탄", "CZ": "체코", "AT": "오스트리아",
    "BE": "벨기에", "DK": "덴마크", "NO": "노르웨이", "IE": "아일랜드", "PT": "포르투갈", "GR": "그리스", "HU": "헝가리",
    "EE": "에스토니아", "NG": "나이지리아", "KE": "케냐", "MN": "몽골", "KH": "캄보디아", "NZ": "뉴질랜드",
    # 호스팅 업체가 등록지로 자주 쓰는 곳(실서버에서 AD 가 영어 코드 그대로 보여 추가)
    "AD": "안도라", "VG": "영국령 버진아일랜드", "CY": "키프로스", "LU": "룩셈부르크", "IS": "아이슬란드",
    "RS": "세르비아", "BY": "벨라루스", "GE": "조지아", "AM": "아르메니아", "MT": "몰타", "SK": "슬로바키아",
    "SI": "슬로베니아", "HR": "크로아티아", "CO": "콜롬비아", "PE": "페루", "MA": "모로코", "AZ": "아제르바이잔",
    "UZ": "우즈베키스탄", "NP": "네팔", "LK": "스리랑카",
}
# ARIN 은 나라 코드를 따로 안 주고 주소 글(label) 마지막 줄에 영어 나라 이름을 적는다
_COUNTRY_EN = {"united states": "US", "canada": "CA", "puerto rico": "PR", "jamaica": "JM", "bahamas": "BS"}

# 분류 규칙 — 앞에서부터 먼저 맞는 것으로. (키, 화면 이름, 짧은 이름, 설명)
_IP_KINDS = {
    "scanner": ("보안 검색엔진", "검색엔진",
                "인터넷 전체를 훑는 연구·검색 서비스(Censys·Shodan 등). 대체로 무해한 정찰 — 무시하거나 막아도 됨."),
    "cloud": ("클라우드·호스팅", "호스팅",
              "돈 내고 빌린 서버. 공격 봇·스캐너가 가장 많이 쓰는 곳 — 같은 IP 가 반복하면 차단 1순위."),
    "isp": ("통신사·가정 회선", "통신사",
            "일반 가정·휴대폰 인터넷. 감염된 PC·공유기일 수 있음 — 같은 통신사 고객(직원 포함)이 섞이므로 대역 차단은 금지."),
    "unknown": ("분류 안 됨", "미분류",
                "등록 정보만으로는 판단이 어려움 — 무엇을 노렸는지(행동)로 판단하세요."),
}
_SCANNER_WORDS = ("censys", "shodan", "shadowserver", "binaryedge", "rapid7", "onyphe", "leakix", "criminalip",
                  "stretchoid", "internet-measurement", "internet measurement", "recyber", "netsystemsresearch",
                  "internettl", "alphastrike", "scanner", "security research", "intrinsec", "bitsight",
                  "internet intelligence", "intelligence data", "infrawatch", "driftnet", "palo alto networks",
                  "expanse", "modat", "fofa", "zoomeye", "quadmetrics", "cyber security research")
_CLOUD_WORDS = ("amazon", "aws", "google", "microsoft", "azure", "digitalocean", "digital ocean", "ovh", "hetzner",
                "linode", "akamai", "vultr", "choopa", "contabo", "alibaba", "aliyun", "tencent", "oracle", "scaleway",
                "leaseweb", "m247", "hostinger", "ionos", "kamatera", "hosting", "datacenter", "data center",
                "data-center", "colocation", "dedicated", "vps", "cloud", "server", "web services", "compute",
                "host ", "hostroyale", "pfcloud", "frantech", "buyvm", "psychz", "quadranet", "servers",
                "youstable", "qloudin", "hostwinds", "netcup", "ponynet", "colocrossing", "racknerd",
                "dedipath", "aeza", "stark industries", "serverion", "hostkey", "cloud innovation",
                "tencent cloud", "huawei cloud", "ucloud", "kaopu", "gcore", "zenlayer")
_ISP_WORDS = ("telecom", "telekom", "telecommunication", "broadband", "mobile", "cellular", "wireless",
              "kt corp", "korea telecom", "sk broadband", "lg dacom", "lg uplus", "lg powercomm", "comcast",
              "verizon", "at&t", "charter", "spectrum", "cable", "dsl", "fiber", "fibre", "internet service",
              "vodafone", "orange", "telefonica", "chinanet", "china unicom", "china telecom", "china mobile",
              "reliance jio", "airtel", "bsnl", "viettel", "vnpt", "telkom", "pldt", "rostelecom",
              "dynamic", "dhcp", "pool", "ppp", "residential", "customer")


def _ip_lookupable(ip):
    """밖에 물어봐도 되는 IP 인가 — 인터넷 공인 주소만(사설·루프백·예약·신뢰 IP 는 절대 안 물음)."""
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    return addr.is_global and not _is_trusted(str(addr))


def _clip(v, n=120):
    """등록 정보 글은 IP 주인이 아무렇게나 적을 수 있다 → 문자열로, 줄바꿈 없애고, 길이 제한."""
    return " ".join(str(v or "").split())[:n]


def _vcard_get(entity, field):
    """RDAP entity 의 vCard 에서 필드 하나(fn·adr 등)를 꺼낸다. 없으면 None."""
    try:
        for item in entity.get("vcardArray", [None, []])[1]:
            if item and item[0] == field:
                return item
    except (AttributeError, IndexError, TypeError):
        return None
    return None


def _walk_entities(obj, depth=0):
    """entities 는 안에 entities 를 또 품을 수 있다(2단계까지만 훑음)."""
    for ent in (obj.get("entities") or []):
        if isinstance(ent, dict):
            yield ent
            if depth < 1:
                yield from _walk_entities(ent, depth + 1)


def parse_rdap(obj):
    """RDAP 응답(JSON) → {country, org, net, cidr, descr}. RIR 마다 모양이 조금씩 달라 여러 곳을 본다."""
    if not isinstance(obj, dict):
        return {"country": "", "org": "", "net": "", "cidr": "", "descr": "", "extra": ""}
    country = str(obj.get("country") or "").upper()[:2]
    net = _clip(obj.get("name") or obj.get("handle"), 60)
    # 대역: cidr0 확장(있으면) → 아니면 시작~끝 주소
    cidr = ""
    for c in (obj.get("cidr0_cidrs") or []):
        if isinstance(c, dict) and (c.get("v4prefix") or c.get("v6prefix")):
            cidr = f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}"
            break
    if not cidr and obj.get("startAddress"):
        cidr = f"{obj.get('startAddress')} ~ {obj.get('endAddress')}"
    # 설명(RIPE·APNIC 의 descr 가 remarks 로 옴) — 기관 이름이 여기 있을 때가 많다
    descr = ""
    for r in (obj.get("remarks") or []):
        if isinstance(r, dict) and r.get("description"):
            lines = [str(x).strip() for x in r["description"] if any(ch.isalnum() for ch in str(x))]
            if lines:
                descr = _clip(" · ".join(lines[:2]), 120)
                break
    # 기관: 등록자(registrant) 역할의 이름이 우선, 없으면 아무 entity 의 이름
    org_kind, registrant, group, extra = "", "", "", []
    for ent in _walk_entities(obj):
        fn = _vcard_get(ent, "fn")
        name = _clip(fn[3], 100) if fn and len(fn) > 3 else ""
        kind_item = _vcard_get(ent, "kind")
        vkind = str(kind_item[3]).lower() if kind_item and len(kind_item) > 3 else ""
        roles = ent.get("roles") or []
        handle = str(ent.get("handle") or "")
        # 신고 창구(abuse)·관리자 코드(-MNT)는 쓰지 않는다. 개인(individual) 표시 이름은
        # 화면·저장에 절대 안 쓰고 '종류 분류'에만 참고(AFRINIC 은 회사 창구도 individual 로 적음).
        if not name or "abuse" in roles or handle.upper().endswith("-MNT"):
            continue
        extra.append(name)
        if vkind == "individual":
            continue
        if vkind == "org" and not org_kind:
            org_kind = name
        elif "registrant" in roles and not registrant:
            registrant = name
        elif not group:
            group = re.sub(r"\s+(administrator|admin|technical|tech|noc)$", "", name, flags=re.I)
        if not country:   # vCard 주소에서 나라 찾기(cc 매개변수 또는 ARIN 의 label 마지막 줄)
            adr = _vcard_get(ent, "adr")
            if adr and isinstance(adr[1], dict):
                cc = str(adr[1].get("cc") or "").upper()
                label = str(adr[1].get("label") or "")
                if cc:
                    country = cc[:2]
                elif label:
                    country = _COUNTRY_EN.get(label.strip().splitlines()[-1].strip().lower(), "")
    org = org_kind or registrant or descr or group
    return {"country": country, "org": org, "net": net, "cidr": _clip(cidr, 60), "descr": descr,
            "extra": _clip(" ".join(extra), 200)}


def classify_ip(org="", net="", descr="", rdns=""):
    """등록 정보·역방향 이름 → 종류 키(scanner/cloud/isp/unknown). 검색엔진 > 클라우드 > 통신사 순."""
    text = " " + " ".join([org, net, descr, rdns]).lower().replace("_", " ") + " "
    if any(w in text for w in _SCANNER_WORDS):
        return "scanner"
    if any(w in text for w in _CLOUD_WORDS):
        return "cloud"
    if any(w in text for w in _ISP_WORDS):
        return "isp"
    return "unknown"


def _http_json(url, timeout=8):
    """RDAP·부트스트랩 JSON 받기. 신원은 일반 이름만 보냄(회사·사람 정보 없음)."""
    req = urllib.request.Request(url, headers={"Accept": "application/rdap+json, application/json",
                                               "User-Agent": "InfoGuard-IDS/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:   # noqa: S310 — https 고정 주소만
        return json.loads(r.read(2_000_000).decode("utf-8", "replace"))


def _rdns(ip, timeout=3):
    """역방향 이름(예: scanner-01.censys-scanner.com). 느린 DNS 에 묶이지 않게 시간 제한."""
    import socket
    from concurrent.futures import ThreadPoolExecutor, TimeoutError as _TO
    ex = ThreadPoolExecutor(max_workers=1)
    fut = ex.submit(socket.gethostbyaddr, ip)
    try:
        return _clip(fut.result(timeout=timeout)[0], 100)
    except (_TO, OSError, IndexError, UnicodeError):
        return ""
    finally:
        ex.shutdown(wait=False)


def rdap_base(ip, bootstrap):
    """IANA 부트스트랩(어느 대역을 어느 RIR 이 관리하는지) → 이 IP 를 물어볼 RDAP 주소."""
    try:
        addr = ipaddress.ip_address(ip)
        for entry in (bootstrap or {}).get("services", []):
            prefixes, urls = entry[0], entry[1]
            for pfx in prefixes:
                try:
                    if addr in ipaddress.ip_network(pfx, strict=False):
                        https = [u for u in urls if u.startswith("https://")]
                        return (https or urls)[0]
                except ValueError:
                    continue
    except (ValueError, TypeError, IndexError, AttributeError):
        pass
    return _RDAP_FALLBACK


def lookup_ip(ip, bootstrap=None, fetch=_http_json, resolver=_rdns):
    """IP 하나의 출처·종류. 네트워크 함수는 바꿔 끼울 수 있게(시험은 오프라인으로)."""
    now = datetime.now().isoformat(timespec="seconds")
    info = {"ip": ip, "ok": False, "country": "", "country_ko": "", "org": "", "net": "", "cidr": "",
            "rdns": "", "kind": "unknown", "looked_at": now, "error": ""}
    if not _ip_lookupable(ip):
        info["error"] = "조회 대상 아님(사설·신뢰·잘못된 주소)"
        return info
    ip = str(ipaddress.ip_address(ip))            # 정규화된 주소만 URL 에 넣는다
    try:
        base = rdap_base(ip, bootstrap)
        parsed = parse_rdap(fetch(base.rstrip("/") + "/ip/" + urllib.parse.quote(ip, safe=":.")))
        info.update({k: parsed[k] for k in ("country", "org", "net", "cidr")})
        info["ok"] = True
    except Exception as e:  # noqa: BLE001 — 조회 실패는 표시만 하고 넘어간다
        parsed = {"descr": "", "extra": ""}
        info["error"] = _clip(f"{type(e).__name__}: {e}", 100)
    info["rdns"] = resolver(ip) if resolver else ""
    info["country_ko"] = _COUNTRY_KO.get(info["country"], info["country"])
    info["kind"] = classify_ip(info["org"], info["net"],
                               parsed.get("descr", "") + " " + parsed.get("extra", ""), info["rdns"])
    if info["rdns"] and not info["ok"]:
        info["ok"] = True                          # RDAP 은 실패해도 rDNS 로 종류는 알 수 있음
    return info


def ipinfo_view(info):
    """화면에 보낼 모양 — 종류 이름·설명을 붙인다."""
    kind = info.get("kind") or "unknown"
    label, short, note = _IP_KINDS.get(kind, _IP_KINDS["unknown"])
    out = {k: info.get(k, "") for k in ("ip", "ok", "country", "country_ko", "org", "net", "cidr", "rdns",
                                        "looked_at")}
    out.update({"kind": kind, "kind_label": label, "kind_short": short, "kind_note": note})
    return out


def _ipinfo_fresh(info, now_ts):
    """다시 물을 필요가 없는가 — 성공은 30일, 실패는 1시간 동안 재사용."""
    try:
        age = now_ts - datetime.fromisoformat(info.get("looked_at", "")).timestamp()
    except (ValueError, TypeError):
        return False
    return age < (_IPINFO_OK_TTL if info.get("ok") else _IPINFO_FAIL_TTL)


def payload_ips(payload):
    """화면에 보이는 IP 들(타임라인 최근 순 → 경보 → Top). 조회 우선순위 그대로."""
    seen, out = set(), []
    for src in (payload.get("logins") or [], payload.get("incidents") or [],
                payload.get("timeline") or [], payload.get("alerts") or [], payload.get("top_ips") or []):
        for row in src:
            ip = row.get("ip")
            if ip and ip not in seen:
                seen.add(ip)
                out.append(ip)
    return out


def pick_lookup_targets(payload, cache, now_ts, limit=5):
    """이번 차례에 조회할 IP — 화면에 보이고, 물어도 되고, 저장된 결과가 오래됐거나 없는 것."""
    out = []
    for ip in payload_ips(payload):
        if len(out) >= limit:
            break
        if not _ip_lookupable(ip):
            continue
        if ip in cache and _ipinfo_fresh(cache[ip], now_ts):
            continue
        out.append(ip)
    return out


def save_ipinfo(conn, info):
    conn.execute("INSERT OR REPLACE INTO ip_info(ip, data, looked_at) VALUES(?,?,?)",
                 (info["ip"], json.dumps(info, ensure_ascii=False), info.get("looked_at", "")))
    conn.commit()


def load_ipinfo(conn):
    out = {}
    for ip, data in conn.execute("SELECT ip, data FROM ip_info").fetchall():
        try:
            d = json.loads(data)
        except (ValueError, TypeError):
            continue
        if d.get("country"):                  # 나라 이름은 저장값 대신 지금 표로 다시 — 표에 나라를 더하면 옛 기록도 한글로
            d["country_ko"] = _COUNTRY_KO.get(d["country"], d["country"])
        out[ip] = d
    return out


# ──────────────────────────────────────────────────────────────────────────
# '뚫렸나?' — 막힌 시도 수천 건이 아니라, 실제 사고일 수 있는 것만 골라낸다.
#   ① 노출: 절대 200 이 나오면 안 되는 비밀 파일·관리 주소가 성공 응답을 받음
#           (탐침 경로 목록과 따로 둔다 — /actuator/health·/admin 처럼 정상 200 인 주소가 섞여 있어서)
#   ② 공격 성공: 취약점 공격 요청(의심 헤더)이 앱에서 성공 응답을 받음
#   ③ 수상한 로그인 성공: 공인 IP 에서 로그인 성공인데 — 실패 여러 번 뒤 / 공격 신호를 보낸 IP /
#      호스팅·검색엔진 IP / 해외 IP. (401·404 는 공격 근거로 안 친다: 세션 만료된 직원도 401 을 받음)
# ──────────────────────────────────────────────────────────────────────────
_SECRET_PATHS = ("/.env", "/.git/", "/.aws/", "/.ssh/", "/.svn/", "/.htpasswd", "/wp-config.php",
                 "/phpinfo.php", "/server-status", "/actuator/env", "/actuator/heapdump",
                 "/actuator/configprops", "/actuator/mappings", "/actuator/prometheus",
                 "/actuator/threaddump", "/actuator/loggers", "/backup.", "/dump.sql", "/db.sql",
                 "/.vscode/sftp.json", "/.ds_store",
                 # AI 도구 설정 파일 — 안에 AI 서비스 키·MCP 접속 정보가 들어 있다(성공 응답이면 사고)
                 "/.claude.json", "/.claude/", "/.mcp.json", "/.cursor/mcp.json", "/.vscode/mcp.json",
                 "/claude_desktop_config.json")

_INCIDENT_ADVICE = {
    "exposure": ("브라우저로 그 주소를 직접 열어 실제 내용(비밀번호·설정·소스)이 보이는지 확인하세요. "
                 "보이면 즉시 웹서버(Caddy)에서 그 주소를 막고, 그 안에 있던 비밀번호·키를 전부 바꾸세요. "
                 "내용 없이 일반 화면만 나오면(앱이 모든 주소에 200 화면을 주는 구조) 오탐입니다."),
    "attack_ok": ("취약점 공격이 앱까지 들어가 성공 응답을 받았습니다. 앱 버전이 패치됐는지, 서버에 새 파일·"
                  "프로세스가 생겼는지 즉시 점검하고, 이 IP 를 차단하세요."),
    "login": ("그 시각에 로그인한 직원이 있는지 먼저 확인하세요(해외 출장·VPN 일 수 있음). 아니라면 해당 계정 "
              "비밀번호를 바로 바꾸고, 로그인 상태를 강제로 끊고, 이 IP 를 차단한 뒤 그 계정으로 한 작업 기록을 보세요."),
    "honey": ("뚫린 것은 아니지만, 숨은 주소를 뒤지는 확실한 공격자가 지금 와 있다는 뜻입니다. 상황판에서 이 IP 의 "
              "다른 요청(로그인 시도 등)을 확인하고, 통신사·가정 회선이 아니면 차단하세요. "
              "사내 IP 라면 그 PC 의 감염 여부부터 점검하세요."),
}
_INCIDENT_TITLE = {
    "exposure": "숨겨야 할 파일·관리 주소가 성공 응답(2xx)을 받음",
    "attack_ok": "취약점 공격 요청이 앱에서 성공 응답(2xx)을 받음",
    "login": "의심스러운 곳에서 로그인 성공",
    "honey": "미끼 주소에 접근함 — 정상 사용자는 갈 일 없는 주소",
}
_INCIDENT_KIND_KO = {"exposure": "노출 의심", "attack_ok": "공격 성공 의심", "login": "수상한 로그인",
                     "honey": "미끼 접근"}


def is_secret_path(path):
    """절대 밖으로 열리면 안 되는 파일·관리 주소인가(경로 중간에 있어도: /admin/.env 등)."""
    p = str(path or "").split("?")[0].lower()
    return any(s.lower() in p for s in _SECRET_PATHS) or p.endswith("/.git")


def _is_internal(ip):
    """사내·사설·루프백 등 인터넷 공인 주소가 아닌가(IPv6 포함). 이상한 값은 안전하게 '내부'로."""
    try:
        return not ipaddress.ip_address(str(ip).strip()).is_global
    except ValueError:
        return True


def _login_success(e):
    """로그인 성공인가 — 로그인 경로를 지정했고, 그 경로에 POST 해서 2xx."""
    return (bool(_AUTH_PATHS) and _on_auth_path(e["path"]) and 200 <= e["status"] < 300
            and (e.get("method") or "GET").upper() == "POST")


def detect_incidents(events, ipinfo=None, fail_threshold=5):
    """요청 목록 → 사고 의심 목록. 같은 요청은 늘 같은 key 라서 DB 에 한 번만 쌓인다."""
    ipinfo = ipinfo or {}
    fails, bad = defaultdict(int), set()
    out, seen_honey = [], set()
    evs = sorted((e for e in events if e.get("ts")), key=lambda e: e["ts"].timestamp())
    for e in evs:
        ip, path, st = e["ip"], e["path"], e["status"]
        if any(path.startswith(s) for s in _SKIP):
            continue
        odd = _odd_flags(e)
        if _is_auth_fail(e):
            fails[ip] += 1
        if is_probe_path(path) or odd or is_tool(e.get("ua")):
            bad.add(ip)                       # 명백한 공격 신호를 보낸 IP(401·404 만으로는 안 넣음)
        typ, reasons = None, []
        ok = 200 <= st < 300
        if ok and is_secret_path(path):
            typ, reasons = "exposure", [f"{e.get('method') or 'GET'} {path} → {st}"]
        elif ok and any(f.startswith("의심 헤더") for f in odd):
            typ, reasons = "attack_ok", [f"{', '.join(odd)} → {st}"]
        elif is_honey_path(path):
            # 미끼 — 응답 코드와 상관없이(없는 주소여도) 한 번이면 알림. 로그인 성공과 달리 사내 IP 도 알린다
            # (감염된 PC 일 수 있음). 단, 상황판은 신뢰 IP·(show_internal 꺼짐이면) 사내 IP 를 이 함수 전에 뺀다.
            # 같은 IP·같은 미끼는 하루 한 번만(스캐너가 수십 번 두드려도 메일 폭탄 X)
            day_key = f"honey|{e['ts'].date().isoformat()}|{ip}|{path.lower()}"
            if day_key in seen_honey:
                continue
            seen_honey.add(day_key)
            typ, reasons = "honey", [f"{e.get('method') or 'GET'} {path} → {st}"
                                     + (" (사내 IP)" if _is_internal(ip) else "")]
        elif _login_success(e) and not _is_internal(ip):
            info = ipinfo.get(ip) or {}
            if fails[ip] >= fail_threshold:
                reasons.append(f"같은 IP 의 로그인 실패 {fails[ip]}회 뒤 성공(무차별 대입 성공 의심 — 직원이 여러 번 틀렸을 수도)")
            if ip in bad:
                reasons.append("탐침·취약점 공격·도구 접근을 보낸 IP 에서 로그인 성공")
            if info.get("kind") in ("cloud", "scanner"):
                reasons.append(("호스팅(빌린 서버)" if info["kind"] == "cloud" else "검색엔진")
                               + " IP 에서 로그인 성공 — 일반 직원 회선이 아님(VPN 일 수 있음)")
            c = str(info.get("country") or "")
            if c and c != "KR":
                reasons.append(f"해외({_COUNTRY_KO.get(c, c)}) IP 에서 로그인 성공")
            if reasons:
                typ = "login"
        if typ:
            ts_iso = e["ts"].isoformat()
            key = day_key if typ == "honey" else f"{typ}|{ts_iso}|{ip}|{path}|{st}"
            out.append({"key": key, "id": hashlib.sha1(key.encode("utf-8")).hexdigest()[:12],
                        "type": typ, "ts": ts_iso, "ip": ip,
                        "path": _clip(path, 200), "method": e.get("method") or "GET", "status": st,
                        "title": _INCIDENT_TITLE[typ], "reasons": reasons, "advice": _INCIDENT_ADVICE[typ]})
    return out


def recent_logins(events, limit=20):
    """최근 로그인 성공(공인 IP) — 출처 조회를 먼저 하도록 우선순위에 쓴다."""
    seen, out = set(), []
    for e in sorted((x for x in events if x.get("ts")), key=lambda x: x["ts"].timestamp(), reverse=True):
        if _login_success(e) and not _is_internal(e["ip"]) and e["ip"] not in seen:
            seen.add(e["ip"])
            out.append({"ip": e["ip"], "ts_iso": e["ts"].isoformat()})
            if len(out) >= limit:
                break
    return out


def store_incidents(conn, incidents):
    """새 사고만 저장하고, 새로 들어간 것만 돌려준다(알림은 새것만 보내야 하니까)."""
    now = datetime.now().isoformat(timespec="seconds")
    fresh = []
    for inc in incidents:
        cur = conn.execute(
            "INSERT OR IGNORE INTO incident(key, ts, ip, type, data, ack, found_at) VALUES(?,?,?,?,?,0,?)",
            (inc["key"], inc["ts"], inc["ip"], inc["type"], json.dumps(inc, ensure_ascii=False), now))
        if cur.rowcount:
            fresh.append(inc)
    conn.commit()
    return fresh


# ── 고신뢰 사고 자동 차단 — '경보만' 에서 한 발 더: 오탐 거의 없는 신호만 스스로 즉시 막는다 ──────────
#   원칙: 정상 사용자는 절대 안 하는 행동(미끼 주소 접근·비밀경로 실제 열림)만. login·집계(과속·분산)는 자동 차단 안 함.
#   안전장치: 신뢰 IP 절대 제외 · (설정 시)사내 IP 제외 · 임시 차단(N분 뒤 자동 해제, 되돌리기 쉬움) · 기본 꺼짐.
AUTO_BLOCK_DEFAULTS = {
    "enabled": False,                    # 기본 꺼짐 — 켜는 건 운영자 판단
    "on_types": ["honey", "exposure"],   # 자동 차단할 사고 유형(미끼 접근 · 비밀경로 실제 열림)
    "ttl_minutes": 60,                   # N분 뒤 스스로 풀림(오발동도 저절로 복구). 0=수동 해제까지 유지
    "scope": "ip",                       # "ip" 또는 "subnet"(/24 — IP 바꿔가며 올 때)
    "skip_private": True,                # 사내(사설) IP 는 자동 차단 안 하고 경보만(감염 직원 PC 일 수 있어 사람이 판단)
}
_AUTO_BLOCK_TYPES_OK = ("honey", "exposure", "attack_ok")   # 자동 차단을 허용하는 '고신뢰' 유형만


def auto_block_settings(raw=None):
    """설정을 기본값과 합치고 안전하게 정규화. 허용되지 않은 유형(login 등)은 조용히 버린다."""
    s = dict(AUTO_BLOCK_DEFAULTS)
    s.update(raw if isinstance(raw, dict) else (_AUTO_BLOCK or {}))
    s["enabled"] = bool(s.get("enabled"))
    s["skip_private"] = bool(s.get("skip_private", True))
    s["scope"] = "subnet" if s.get("scope") == "subnet" else "ip"
    try:
        s["ttl_minutes"] = max(0, int(s["ttl_minutes"]))
    except (TypeError, ValueError):
        s["ttl_minutes"] = 60
    types = s.get("on_types") if isinstance(s.get("on_types"), list) else []
    s["on_types"] = [t for t in (str(x) for x in types) if t in _AUTO_BLOCK_TYPES_OK]   # 고신뢰만
    return s


def auto_block_pick(incidents, s, trusted=None, blocked=None):
    """새 사고 목록 → 자동 차단할 대상 [{ip, scope, type, reason}]. 안전 규칙을 모두 통과한 것만.
    통과 조건: 켜짐 · 유형이 고신뢰(on_types) · 공인 IP · 신뢰 IP 아님 · (설정 시)사내 아님 · 형식 OK · 아직 안 막힘 · 한 IP 한 번."""
    if not s.get("enabled") or not s.get("on_types"):
        return []
    trusted = trusted or _is_trusted
    blocked = blocked or set()
    picks, seen = [], set()
    for inc in incidents:
        ip, typ = inc.get("ip", ""), inc.get("type", "")
        if typ not in s["on_types"]:
            continue
        if _block_refusal(ip):                       # 형식·자기자신(127.x 등)
            continue
        if trusted(ip):                              # 신뢰 IP 는 절대 안 막음
            continue
        if s["skip_private"] and _is_private(ip):    # 사내 IP 는 경보만(사람 판단)
            continue
        _t, _r, key = _target_rule(ip, s["scope"])
        if key in seen or key in blocked or ip in blocked:   # 이미 뽑았거나 이미 막힌 대상(대역이면 /24 단위로 한 번만)
            continue
        seen.add(key)
        picks.append({"ip": ip, "scope": s["scope"], "type": typ,
                      "reason": f"자동 차단 — {_INCIDENT_TITLE.get(typ, typ)}"})
    return picks


def load_incidents(conn, open_only=True, limit=100):
    q = "SELECT data, ack, ack_at, found_at FROM incident"
    if open_only:
        q += " WHERE ack=0"
    q += " ORDER BY ts DESC LIMIT ?"
    out = []
    for data, ack, ack_at, found_at in conn.execute(q, (limit,)).fetchall():
        try:
            d = json.loads(data)
        except (ValueError, TypeError):
            continue
        d.update({"ack": bool(ack), "ack_at": ack_at or "", "found_at": found_at or ""})
        out.append(d)
    return out


def persistent_attackers(conn, days=5, min_total=8, min_days=2, trusted=None, now=None):
    """[느린 공격 탐지] 여러 날에 걸쳐 조금씩 오는 IP — 60초 창에는 안 걸리는 'low-and-slow'를 잡는다.

    최근 N일 안에서 '합계 min_total 건 이상' + '서로 다른 min_days 일 이상' 나타난 IP.
    한 번에 몰아친 게 아니라 여러 날 반복한 것만(끈질긴 공격자·주기적 봇). 사내·신뢰 IP 는 뺀다.
    """
    cutoff = ((now or datetime.now()) - timedelta(days=days)).strftime("%Y-%m-%d")
    trusted = set(trusted or ())
    rows = conn.execute(
        "SELECT ip, COUNT(*) c, COUNT(DISTINCT substr(ts,1,10)) d, MIN(ts), MAX(ts) FROM intrusion"
        " WHERE COALESCE(deleted,0)=0 AND ts>=? GROUP BY ip"
        " HAVING c>=? AND d>=? ORDER BY c DESC LIMIT 20", (cutoff, min_total, min_days)).fetchall()
    out = []
    for ip, c, d, first, last in rows:
        if not ip or ip in trusted or _is_internal(ip):
            continue
        out.append({"ip": ip, "count": c, "days": d, "first": first or "", "last": last or ""})
    return out


def block_candidates(conn, ipinfo=None, days=5, min_total=15, min_days=3, trusted=None, blocked=None, now=None):
    """[차단 추천] 여러 날 반복한 IP 중 '차단해도 안전하고 확실한' 것만 골라 근거와 함께.

    persistent_attackers 보다 엄격(더 많이·더 여러 날). 추가 안전장치:
      · 통신사·가정(ISP) IP 는 추천에서 제외(공유 회선이라 직원·고객이 막힐 위험)
      · 출처가 호스팅·검색엔진이거나 분명한 공격이면 추천, 애매하면 '관찰'로 낮춤
    실제 차단은 하지 않는다 — 사람이 보고 누르도록 '후보'만 돌려준다.
    """
    ipinfo = ipinfo or {}
    blocked = set(blocked or ())
    base = persistent_attackers(conn, days=days, min_total=min_total, min_days=min_days,
                                trusted=trusted, now=now)
    out = []
    for p in base:
        ip = p["ip"]
        if ip in blocked:
            continue
        info = ipinfo.get(ip) or {}
        kind = info.get("kind")
        if kind == "isp":
            continue                      # 통신사·가정 회선은 추천하지 않음(오탐 위험)
        reasons = [f"최근 {days}일간 {p['count']}회 · {p['days']}일에 걸쳐 반복"]
        where = _where_text(ip, ipinfo)
        if where:
            reasons.append(where + " IP")
        # 확신도: 출처가 호스팅·검색엔진이면 높음, 모르면 중간
        strong = kind in ("cloud", "scanner")
        out.append({"ip": ip, "count": p["count"], "days": p["days"], "last": p["last"],
                    "reasons": reasons, "confidence": "높음" if strong else "보통",
                    "where": where})
    # 확신도 높은 것 먼저, 그 안에서 횟수 많은 순
    out.sort(key=lambda x: (x["confidence"] != "높음", -x["count"]))
    return out


def ack_incident(db_path, key, ack=True):
    """사고를 '확인함'(처리 완료)으로 — 지우지 않고 표시만(되돌릴 수 있게, 감사기록 남김)."""
    if not db_path or not key:
        return {"ok": False, "message": "대상이 없습니다."}
    try:
        conn = open_db(db_path)
        cur = conn.execute("UPDATE incident SET ack=?, ack_at=? WHERE key=?",
                           (1 if ack else 0, datetime.now().isoformat(timespec="seconds") if ack else None, key))
        conn.commit()
        n = cur.rowcount
        ip = (conn.execute("SELECT ip FROM incident WHERE key=?", (key,)).fetchone() or [""])[0]
        conn.close()
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "message": f"처리 실패: {e}"}
    if not n:
        return {"ok": False, "message": "해당 사고 기록이 없습니다."}
    _audit(db_path, ip, "incident_ack" if ack else "incident_reopen", "ok", key[:120])
    return {"ok": True, "message": "확인함으로 표시했습니다(사고 기록에서 다시 열 수 있음)." if ack
            else "다시 '확인 필요'로 돌렸습니다."}


def today_summary(conn=None, events=None, today=None):
    """오늘(서버 시각) 공격 시도 수와 그중 차단·거절(4xx, 499 제외) 수 — 신호등 한 줄용."""
    day = today or datetime.now().strftime("%Y-%m-%d")
    if conn is not None:
        row = conn.execute(
            "SELECT COUNT(*), SUM(CASE WHEN status BETWEEN 400 AND 498 THEN 1 ELSE 0 END) FROM intrusion"
            " WHERE COALESCE(deleted,0)=0 AND ts LIKE ?", (day + "%",)).fetchone()
        return {"date": day, "attempts": row[0] or 0, "blocked": row[1] or 0}
    n = b = 0
    for e in events or []:
        if e.get("ts") and e["ts"].strftime("%Y-%m-%d") == day and _is_suspicious(e) \
                and not any(e["path"].startswith(s) for s in _SKIP):
            n += 1
            b += 1 if 400 <= e["status"] <= 498 else 0
    return {"date": day, "attempts": n, "blocked": b}


def hourly_trend(events, hours=24, now=None):
    """최근 24시간을 1시간 단위로 공격 수 집계 — 막대그래프용. 각 칸 = {label '14시', count}."""
    now = now or datetime.now()
    base = now.replace(minute=0, second=0, microsecond=0, tzinfo=None)
    counts = {}
    for e in events or []:
        ts = e.get("ts")
        if not ts or not _is_suspicious(e) or any(e["path"].startswith(s) for s in _SKIP):
            continue
        hr = ts.replace(minute=0, second=0, microsecond=0, tzinfo=None)
        counts[hr] = counts.get(hr, 0) + 1
    out = []
    for i in range(hours - 1, -1, -1):
        hr = base - timedelta(hours=i)
        out.append({"label": hr.strftime("%H"), "hour": hr.strftime("%m-%d %H:00"), "count": counts.get(hr, 0)})
    return out


def daily_trend(events, days=7, now=None):
    """최근 N일을 하루 단위로 공격 수 집계 — 추이 화면용."""
    now = now or datetime.now()
    base = now.replace(hour=0, minute=0, second=0, microsecond=0, tzinfo=None)
    counts = {}
    for e in events or []:
        ts = e.get("ts")
        if not ts or not _is_suspicious(e) or any(e["path"].startswith(s) for s in _SKIP):
            continue
        d = ts.replace(hour=0, minute=0, second=0, microsecond=0, tzinfo=None)
        counts[d] = counts.get(d, 0) + 1
    out = []
    for i in range(days - 1, -1, -1):
        d = base - timedelta(days=i)
        out.append({"label": d.strftime("%m/%d"), "hour": d.strftime("%Y-%m-%d"), "count": counts.get(d, 0)})
    return out


# 나라별 대략 중심 좌표(위도, 경도) — 공격 지도에서 점·화살표 위치 계산용
_COUNTRY_LL = {
    "KR": (37.0, 127.5), "US": (39.0, -98.0), "CN": (35.0, 105.0), "JP": (36.0, 138.0),
    "RU": (61.0, 90.0), "DE": (51.0, 10.0), "NL": (52.3, 5.3), "GB": (54.0, -2.0),
    "FR": (46.0, 2.0), "IN": (22.0, 79.0), "SG": (1.35, 103.8), "HK": (22.3, 114.2),
    "TW": (23.7, 121.0), "VN": (16.0, 108.0), "BR": (-10.0, -52.0), "CA": (56.0, -106.0),
    "AU": (-25.0, 134.0), "ID": (-2.0, 118.0), "TH": (15.0, 101.0), "PH": (13.0, 122.0),
    "MY": (3.0, 102.0), "UA": (49.0, 32.0), "PL": (52.0, 19.0), "RO": (46.0, 25.0),
    "BG": (42.7, 25.5), "TR": (39.0, 35.0), "IR": (32.0, 53.0), "IT": (42.8, 12.8),
    "ES": (40.0, -4.0), "SE": (62.0, 15.0), "CH": (46.8, 8.2), "FI": (64.0, 26.0),
    "LT": (55.2, 23.9), "LV": (56.9, 24.6), "MD": (47.0, 28.9), "SC": (-4.6, 55.5),
    "BZ": (17.2, -88.5), "PA": (8.5, -80.0), "ZA": (-29.0, 24.0), "MX": (23.0, -102.0),
    "AR": (-34.0, -64.0), "CL": (-30.0, -71.0), "EG": (27.0, 30.0), "IL": (31.5, 34.8),
    "AE": (24.0, 54.0), "SA": (24.0, 45.0), "PK": (30.0, 70.0), "BD": (24.0, 90.0),
    "KZ": (48.0, 68.0), "CZ": (49.8, 15.5), "AT": (47.5, 14.5), "BE": (50.6, 4.6),
    "DK": (56.0, 10.0), "NO": (62.0, 10.0), "IE": (53.3, -8.0), "PT": (39.5, -8.0),
    "GR": (39.0, 22.0), "HU": (47.0, 19.5), "EE": (58.6, 25.0), "NG": (9.1, 8.7),
    "KE": (0.2, 37.9), "MN": (46.9, 103.8), "KH": (12.5, 105.0), "NZ": (-42.0, 173.0),
    "AD": (42.5, 1.5), "VG": (18.4, -64.6), "CY": (35.1, 33.4), "LU": (49.8, 6.1), "IS": (65.0, -18.0),
    "RS": (44.0, 21.0), "BY": (53.7, 28.0), "GE": (42.3, 43.4), "AM": (40.1, 45.0), "MT": (35.9, 14.4),
    "SK": (48.7, 19.7), "SI": (46.1, 14.8), "HR": (45.1, 15.2), "CO": (4.0, -72.0), "PE": (-9.2, -75.0),
    "MA": (31.8, -7.1), "AZ": (40.1, 47.6), "UZ": (41.4, 64.6), "NP": (28.4, 84.1), "LK": (7.9, 80.8),
}


def country_attacks(events, ipinfo=None):
    """나라별 공격 수(많은 순) + 좌표 — 공격 지도용. 출처(나라)를 아는 외부 IP 만."""
    ipinfo = ipinfo or {}
    c = Counter()
    for e in events or []:
        if not _is_suspicious(e) or any(e["path"].startswith(s) for s in _SKIP):
            continue
        if _is_internal(e["ip"]):
            continue
        cc = str((ipinfo.get(e["ip"]) or {}).get("country") or "").upper()
        if cc:
            c[cc] += 1
    out = []
    for cc, n in c.most_common():
        ll = _COUNTRY_LL.get(cc)
        if not ll:
            continue
        out.append({"cc": cc, "country_ko": _COUNTRY_KO.get(cc, cc),
                    "count": n, "lat": ll[0], "lon": ll[1]})
    return out


def kind_counts(events):
    """유형별 공격 수(많은 순) — 추이 화면의 유형 분포 막대용."""
    c = Counter()
    for e in events or []:
        if not _is_suspicious(e) or any(e["path"].startswith(s) for s in _SKIP):
            continue
        c[_event_kind(e)] += 1
    return [{"kind": k, "count": v} for k, v in c.most_common()]


def db_overview(conn, trusted=None, ipinfo=None, levels=None, show_internal=False, now=None, top=6):
    """[로그가 바뀌어도 안 사라지는 집계] 누적 숫자·Top·유형·추이·오늘·지도를 DB(침투 흔적)에서 센다.

    왜: Caddy 는 접근 로그가 50MiB 가 되면 새 파일로 바꾼다(roll). '현재 로그 파일'로 세던 숫자는
    그때마다 0부터 다시 시작해 "초기화된 것처럼" 보였다. DB 는 첫날부터 쌓여 있으므로 여기서 센다.
    기준은 화면의 다른 숫자와 같다 — 삭제함·신뢰(오탐 처리)·사내/사설 IP 는 뺀다.
    levels = {ip: 'alert'|'watch'} (현재 로그 분석 결과) — Top IP 막대의 '위험' 색 표시에만 쓴다.
    """
    now = (now or datetime.now()).replace(tzinfo=None)
    trusted = set(trusted or ())
    levels = levels or {}
    per_ip = conn.execute(
        "SELECT ip, COUNT(*) FROM intrusion WHERE COALESCE(deleted,0)=0 GROUP BY ip").fetchall()
    # 뺄 IP(신뢰·사내)는 파이썬에서 고른다 — '사내인가' 판단(ipaddress)은 SQL 로 못 해서.
    skip = [ip for ip, _ in per_ip
            if not ip or ip in trusted or (not show_internal and _is_internal(ip))]
    counts = {ip: c for ip, c in per_ip if ip not in set(skip)}
    where = "COALESCE(deleted,0)=0"
    if skip:
        where += " AND ip NOT IN (" + ",".join("?" * len(skip)) + ")"

    def q(sql, extra=()):
        return conn.execute(sql.replace("{W}", where), tuple(skip) + tuple(extra)).fetchall()

    since = q("SELECT MIN(ts) FROM intrusion WHERE {W} AND ts<>''")[0][0] or ""
    top_ips = [{"ip": ip, "count": c, "level": levels.get(ip, ""), "score": 0}
               for ip, c in sorted(counts.items(), key=lambda x: -x[1])[:top]]
    top_paths = [{"path": p, "count": c} for p, c in
                 q("SELECT path, COUNT(*) c FROM intrusion WHERE {W} GROUP BY path ORDER BY c DESC LIMIT ?", (top,))]
    kinds = [{"kind": k or "요청", "count": c} for k, c in
             q("SELECT kind, COUNT(*) c FROM intrusion WHERE {W} GROUP BY kind ORDER BY c DESC")]

    # 추이 — ts 는 ISO 문자열(이 PC 시각)이라 앞 10글자=날짜, 앞 13글자=날짜+시.
    day0 = now.replace(hour=0, minute=0, second=0, microsecond=0)
    by_day = dict(q("SELECT substr(ts,1,10) d, COUNT(*) FROM intrusion WHERE {W} AND ts>=? GROUP BY d",
                    ((day0 - timedelta(days=6)).strftime("%Y-%m-%d"),)))
    trend7 = []
    for i in range(6, -1, -1):
        d = day0 - timedelta(days=i)
        trend7.append({"label": d.strftime("%m/%d"), "hour": d.strftime("%Y-%m-%d"),
                       "count": by_day.get(d.strftime("%Y-%m-%d"), 0)})
    hr0 = now.replace(minute=0, second=0, microsecond=0)
    by_hr = dict(q("SELECT substr(ts,1,13) h, COUNT(*) FROM intrusion WHERE {W} AND ts>=? GROUP BY h",
                   ((hr0 - timedelta(hours=23)).strftime("%Y-%m-%dT%H"),)))
    trend24 = []
    for i in range(23, -1, -1):
        h = hr0 - timedelta(hours=i)
        trend24.append({"label": h.strftime("%H"), "hour": h.strftime("%m-%d %H:00"),
                        "count": by_hr.get(h.strftime("%Y-%m-%dT%H"), 0)})

    day = now.strftime("%Y-%m-%d")
    t = q("SELECT COUNT(*), SUM(CASE WHEN status BETWEEN 400 AND 498 THEN 1 ELSE 0 END)"
          " FROM intrusion WHERE {W} AND ts LIKE ?", (day + "%",))[0]

    # 공격 지도 — IP 별 건수 × 출처(나라)
    ipinfo = ipinfo or {}
    cc_count = Counter()
    for ip, c in counts.items():
        cc = str((ipinfo.get(ip) or {}).get("country") or "").upper()
        if cc:
            cc_count[cc] += c
    geo = [{"cc": cc, "country_ko": _COUNTRY_KO.get(cc, cc), "count": n,
            "lat": _COUNTRY_LL[cc][0], "lon": _COUNTRY_LL[cc][1]}
           for cc, n in cc_count.most_common() if cc in _COUNTRY_LL]

    return {"attempt_count": sum(counts.values()), "db_since": since,
            "top_ips": top_ips, "top_paths": top_paths, "kind_counts": kinds,
            "trend": trend24, "trend7": trend7, "geo": geo,
            "today": {"date": day, "attempts": t[0] or 0, "blocked": t[1] or 0}}


# ──────────────────────────────────────────────────────────────────────────
# 알림 · 매일 요약 · 감시 상태 — "화면을 안 봐도 안심할 수 있게"
#   · 즉시 알림: 사고 의심('뚫렸나?'), 사이트 응답 없음/복구, 로그 멈춤
#   · 매일 요약: 어제 공격 시도·차단·많이 온 IP·확인 필요 건수 + "InfoGuard 정상 작동" (안 오면 감시가 멈춘 것)
#   · 채널: 텔레그램 봇 / 이메일(SMTP) / 웹훅 — 설정 "notify" 에 넣은 것만. 하나가 실패해도 다른 건 보냄.
#   · 비밀값(봇 토큰·메일 비밀번호)은 화면·로그·오류 문구에 절대 안 찍는다.
# ──────────────────────────────────────────────────────────────────────────
_NOTIFY = {}          # 설정 "notify": {"telegram": {...}, "email": {...}, "webhook": "...", "daily_at": "08:30"}
_HEALTH = {}          # 설정 "health": {"urls": [...], "interval": 300, "fail_after": 2, "log_stall_minutes": 90}
_BACKUP = {}          # 설정 "backup": {"dir": ..., "keep": 14, "every_hours": 24, "enabled": true}
_HEARTBEAT = {}       # 설정 "heartbeat": {"url": "https://hc-ping.com/…", "every_minutes": 5} — 외부 생존 신호
_AUTO_BLOCK = {}      # 설정 "auto_block": {"enabled": false, "on_types": ["honey","exposure"], "ttl_minutes": 60, "scope": "ip", "skip_private": true}
_HEALTH_UA = "InfoGuard-health/1.0"     # 도구 지문(curl·python-urllib 등)에 안 걸리는 이름 — 감시 요청이 공격으로 안 잡히게
_TG_TOKEN_RE = re.compile(r"^\d{5,}:[A-Za-z0-9_-]{20,}$")


def notify_channels(cfg=None):
    """설정된 알림 채널 이름들(화면 표시용 — 값은 안 내보냄)."""
    cfg = _NOTIFY if cfg is None else cfg
    out = []
    tg = cfg.get("telegram") or {}
    if tg.get("bot_token") and tg.get("chat_id"):
        out.append("텔레그램")
    em = cfg.get("email") or {}
    if em.get("smtp_host") and em.get("to"):
        out.append("이메일")
    if cfg.get("webhook"):
        out.append("웹훅")
    return out


def _scrub(msg, cfg):
    """오류 문구에 비밀값이 섞여 나오지 않게 가린다."""
    text = str(msg)
    for secret in ((cfg.get("telegram") or {}).get("bot_token"), (cfg.get("email") or {}).get("password")):
        if secret:
            text = text.replace(str(secret), "***")
    return _clip(text, 160)


def _send_telegram(tg, text):
    token = str(tg.get("bot_token") or "")
    if not _TG_TOKEN_RE.match(token):            # 이상한 토큰이 주소에 섞여 엉뚱한 곳으로 가지 않게
        raise ValueError("텔레그램 bot_token 형식이 올바르지 않습니다")
    body = json.dumps({"chat_id": tg.get("chat_id"), "text": text[:3900],
                       "disable_web_page_preview": True}).encode("utf-8")
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", data=body, method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": _BRAND})
    with urllib.request.urlopen(req, timeout=10) as r:   # noqa: S310 — 고정 https 주소
        r.read()


def _email_html(text, link=None):
    """메일 HTML 본문 — 글은 그대로(이스케이프), 아래에 'InfoGuard 열기' 버튼."""
    has_button = bool(link) and str(link).startswith(("http://", "https://"))
    body = "<br>".join(esc_html(line) for line in text.splitlines()
                       if not (has_button and line.startswith("바로가기")))
    button = ""
    if has_button:
        href = esc_html(str(link)).replace('"', "&quot;")
        button = (f'<p style="margin:18px 0 6px"><a href="{href}" '
                  'style="background:#1f6feb;color:#ffffff;padding:10px 18px;border-radius:8px;'
                  f'text-decoration:none;font-weight:bold;display:inline-block">{esc_html(_BRAND)} 열기</a></p>')
    return ('<div style="font-family:Segoe UI,Malgun Gothic,sans-serif;font-size:14px;line-height:1.6;color:#1f2328">'
            + body + button + "</div>")


def _send_email(em, subject, text, link=None):
    import smtplib
    import ssl
    from email.message import EmailMessage
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = em.get("from") or em.get("username")
    to = em.get("to")
    msg["To"] = ", ".join(to) if isinstance(to, (list, tuple)) else str(to)
    msg.set_content(text)                                    # 글만 보이는 메일 앱용
    msg.add_alternative(_email_html(text, link), subtype="html")   # 일반 메일 앱: 버튼
    port = int(em.get("smtp_port") or 587)
    ctx = ssl.create_default_context()
    if port == 465:
        server = smtplib.SMTP_SSL(em["smtp_host"], port, timeout=15, context=ctx)
    else:
        server = smtplib.SMTP(em["smtp_host"], port, timeout=15)
        server.starttls(context=ctx)              # 비밀번호가 평문으로 가지 않게 항상 암호화
    try:
        if em.get("username"):
            try:
                server.login(em["username"], em.get("password") or "")
            except (smtplib.SMTPAuthenticationError, smtplib.SMTPServerDisconnected):
                # 가장 흔한 실패 — 사람이 읽을 말로(Gmail 원문 코드 대신)
                raise RuntimeError("메일 로그인 실패 — 보내는 주소와 앱 비밀번호가 같은 계정 것인지, "
                                   "그 계정에 2단계 인증이 켜져 있고 16자리가 맞는지 확인하세요") from None
        server.send_message(msg)
    finally:
        try:
            server.quit()
        except (smtplib.SMTPException, OSError):
            pass       # 이미 끊긴 연결 — 정리 중 오류가 위의 '진짜 원인'을 가리지 않게


def _send_webhook_text(url, text):
    req = urllib.request.Request(url, data=json.dumps({"text": text}).encode("utf-8"), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": _BRAND})
    with urllib.request.urlopen(req, timeout=8) as r:   # noqa: S310 — 운영자가 설정한 주소
        r.read()


_SENDERS = {"telegram": _send_telegram, "email": _send_email, "webhook": _send_webhook_text}


def send_notification(text, subject=None, cfg=None, senders=None, link=None):
    """설정된 모든 채널로 보낸다. 실패해도 예외를 밖으로 안 던지고 채널별 결과만 돌려준다."""
    cfg = _NOTIFY if cfg is None else cfg
    senders = senders or _SENDERS
    subject = subject or text.splitlines()[0][:80]
    results = {}
    tg, em, wh = cfg.get("telegram") or {}, cfg.get("email") or {}, cfg.get("webhook")
    jobs = []
    if tg.get("bot_token") and tg.get("chat_id"):
        jobs.append(("텔레그램", lambda: senders["telegram"](tg, text)))
    if em.get("smtp_host") and em.get("to"):
        jobs.append(("이메일", lambda: senders["email"](em, subject, text, link)))
    if wh:
        jobs.append(("웹훅", lambda: senders["webhook"](wh, text)))
    for name, job in jobs:
        try:
            job()
            results[name] = "ok"
        except Exception as e:  # noqa: BLE001 — 알림 실패가 감시를 멈추게 두지 않는다
            results[name] = "실패: " + _scrub(f"{type(e).__name__}: {e}", cfg)
            print(f"⚠ {name} 알림 실패(무시하고 계속): {results[name]}")
    return results


def _where_text(ip, ipinfo):
    i = (ipinfo or {}).get(ip) or {}
    if _is_internal(ip):
        return "사내"
    if not i.get("ok"):
        return ""
    label = _IP_KINDS.get(i.get("kind") or "unknown", _IP_KINDS["unknown"])[1]
    c = _COUNTRY_KO.get(i.get("country", ""), i.get("country", ""))
    return " · ".join(x for x in (c, label) if x)


def dashboard_link(base, incident_key=None):
    """메일 바로가기 주소 — 사고면 그 사고 상세가 바로 열리게(?inc=키)."""
    if not base:
        return ""
    base = str(base).rstrip("/") + "/"
    return base + ("?inc=" + urllib.parse.quote(incident_key, safe="") if incident_key else "")


def _link_line(link, local_only):
    if not link:
        return ""
    return ("바로가기(서버 PC 안에서만 열림): " if local_only else "바로가기: ") + link


def fmt_incident_msg(inc, ipinfo=None, link="", local_only=False):
    """사고 의심 즉시 알림 — 폰 화면 한 장에 '무엇·어디서·왜·할 일'."""
    kind = _INCIDENT_KIND_KO.get(inc["type"], inc["type"])
    where = _where_text(inc["ip"], ipinfo)
    lines = [f"[{_BRAND}] 🔴 확인 필요 — {kind}",
             inc["title"],
             f"시각: {str(inc['ts'])[:19].replace('T', ' ')}",
             f"IP: {inc['ip']}" + (f" ({where})" if where else ""),
             f"요청: {inc['method']} {inc['path']} → {inc['status']}"]
    lines += [f"· {r}" for r in inc.get("reasons") or []]
    lines.append(f"할 일: {inc['advice']}")
    lines.append("상황판에서 확인 후 [확인함]을 눌러 주세요.")
    if link:
        lines.append(_link_line(link, local_only))
    return "\n".join(lines)


def _db_scope(conn, trusted=None, show_internal=False):
    """메일 보고서용 DB 집계 범위 → (WHERE 조각, 값들). 상황판(db_overview)과 같은 기준:
    삭제함·신뢰(오탐 처리)·사내/사설 IP 는 뺀다. (밤 E2E 테스트처럼 사내에서 도는 요청이 숫자를 부풀리지 않게)"""
    trusted = set(trusted or ())
    ips = [r[0] for r in conn.execute("SELECT DISTINCT ip FROM intrusion WHERE COALESCE(deleted,0)=0")]
    skip = [ip for ip in ips if not ip or ip in trusted or (not show_internal and _is_internal(ip))]
    where = "COALESCE(deleted,0)=0"
    if skip:
        where += " AND ip NOT IN (" + ",".join("?" * len(skip)) + ")"
    return where, tuple(skip)


def daily_report(conn, day, ipinfo=None, health=None, trusted=None, show_internal=False):
    """하루치 요약 자료(DB 기준 · 상황판과 같은 범위)."""
    w, sp = _db_scope(conn, trusted, show_internal)
    row = conn.execute(f"SELECT COUNT(*), SUM(CASE WHEN status BETWEEN 400 AND 498 THEN 1 ELSE 0 END)"
                       f" FROM intrusion WHERE {w} AND ts LIKE ?", sp + (day + "%",)).fetchone()
    top = conn.execute(
        f"SELECT ip, COUNT(*) c FROM intrusion WHERE {w} AND ts LIKE ?"
        " GROUP BY ip ORDER BY c DESC LIMIT 3", sp + (day + "%",)).fetchall()
    kinds = conn.execute(
        f"SELECT kind, COUNT(*) c FROM intrusion WHERE {w} AND ts LIKE ?"
        " GROUP BY kind ORDER BY c DESC", sp + (day + "%",)).fetchall()
    new_inc = conn.execute("SELECT COUNT(*) FROM incident WHERE ts LIKE ?", (day + "%",)).fetchone()[0]
    open_inc = conn.execute("SELECT COUNT(*) FROM incident WHERE ack=0").fetchone()[0]
    return {"date": day, "attempts": row[0] or 0, "blocked": row[1] or 0,
            "top": [(ip, c, _where_text(ip, ipinfo)) for ip, c in top],
            "kinds": [(k or "기타", c) for k, c in kinds], "new_incidents": new_inc,
            "open_incidents": open_inc, "health": health or {}}


def fmt_daily_msg(r, link="", local_only=False):
    """매일 아침 요약 — 대표님이 10초에 읽게. 마지막 줄은 '감시가 살아 있다'는 신호."""
    d = r["date"][5:].replace("-", "/")
    lamp = (f"🔴 확인 필요 {r['open_incidents']}건 — 상황판에서 확인해 주세요" if r["open_incidents"]
            else "🟢 조치 필요 없음")
    lines = [f"[{_BRAND}] {d} 보안 요약", lamp,
             f"공격 시도 {r['attempts']}건 · 그중 차단·거절 {r['blocked']}건 · 새 사고 의심 {r['new_incidents']}건"]
    if r["top"]:
        lines.append("많이 온 IP: " + ", ".join(
            f"{ip}{'(' + w + ')' if w else ''} {c}건" for ip, c, w in r["top"]))
    if r["kinds"]:
        lines.append("종류: " + ", ".join(f"{k} {c}" for k, c in r["kinds"][:5]))
    h = r.get("health") or {}
    if h.get("problems"):
        lines.append("⚠ 감시 이상: " + "; ".join(h["problems"]))
    else:
        lines.append("감시 상태: 정상")
    if link:
        lines.append(_link_line(link, local_only))
    lines.append(f"— {_BRAND} 정상 작동 중 (이 요약이 오지 않으면 감시가 멈춘 것이니 서버를 확인하세요)")
    return "\n".join(lines)


# ──────────────────────────────────────────────────────────────────────────
# 주간·월간 보고 — 대표님께 "이번 주(달) 공격 몇 건, 어디서, 무엇을, 우리는 뭘 했나"를 한 장으로.
#   · 주간: 월요일 아침(매일 요약 시각)에 지난주 월~일 · 월간: 1일 아침에 지난달
#   · 서버가 그 시각에 꺼져 있었으면 켜진 뒤 첫 기회에 보낸다(보낸 기간은 meta 에 기록 — 두 번 안 보냄)
#   · 숫자 기준은 상황판과 같다(사내·신뢰 IP 제외)
# ──────────────────────────────────────────────────────────────────────────
_WEEKDAY_KO = "월화수목금토일"


def prev_week(now):
    """지난주 월요일~일요일 → (시작일, 다음 시작일[미포함], 기록용 키)."""
    mon = now.date() - timedelta(days=now.weekday())
    start = mon - timedelta(days=7)
    return start, mon, start.isoformat()


def prev_month(now):
    """지난달 1일~말일 → (시작일, 이번 달 1일[미포함], 기록용 키 'YYYY-MM')."""
    first = now.date().replace(day=1)
    start = (first - timedelta(days=1)).replace(day=1)
    return start, first, start.strftime("%Y-%m")


def period_due(now, daily_at, last_key, key):
    """보고서를 보낼 때인가 — 매일 요약 시각이 지났고, 그 기간 보고를 아직 안 보냈으면."""
    try:
        hh, mm = (int(x) for x in str(daily_at).split(":"))
    except ValueError:
        return False
    return (now.hour, now.minute) >= (hh, mm) and last_key != key


def period_report(conn, start, end, ipinfo=None, trusted=None, show_internal=False, top=5):
    """[start, end) 기간 보고 자료(DB 기준). start·end 는 date. 앞 기간(같은 길이)과 비교도 담는다."""
    ipinfo = ipinfo or {}
    w, sp = _db_scope(conn, trusted, show_internal)
    s, e = start.isoformat(), end.isoformat()            # ts 는 ISO 문자열 → 문자열 비교로 기간 자르기
    rng = f"{w} AND ts>=? AND ts<?"
    args = sp + (s, e)

    def q(sql, extra=args):
        return conn.execute(sql.replace("{R}", rng), extra).fetchall()

    attempts, blocked = q("SELECT COUNT(*), SUM(CASE WHEN status BETWEEN 400 AND 498 THEN 1 ELSE 0 END)"
                          " FROM intrusion WHERE {R}")[0]
    p_start = start - (end - start)
    prev = q("SELECT COUNT(*) FROM intrusion WHERE {R}", sp + (p_start.isoformat(), s))[0][0]
    by_day = q("SELECT substr(ts,1,10) d, COUNT(*) c FROM intrusion WHERE {R} GROUP BY d ORDER BY c DESC, d LIMIT 1")   # 같으면 앞 날짜
    kinds = q("SELECT kind, COUNT(*) c FROM intrusion WHERE {R} GROUP BY kind ORDER BY c DESC")
    per_ip = q("SELECT ip, COUNT(*) c FROM intrusion WHERE {R} GROUP BY ip ORDER BY c DESC")
    paths = q("SELECT path, COUNT(*) c FROM intrusion WHERE {R} GROUP BY path ORDER BY c DESC LIMIT 3")
    # 처음 나타난 IP — 이 기간 전에는 한 번도 기록이 없던 IP
    new_ips = conn.execute(f"SELECT COUNT(*) FROM (SELECT ip FROM intrusion WHERE {w} AND ts<>''"
                           f" GROUP BY ip HAVING MIN(ts)>=? AND MIN(ts)<?)", sp + (s, e)).fetchone()[0]
    since = conn.execute(f"SELECT MIN(ts) FROM intrusion WHERE {w} AND ts<>''", sp).fetchone()[0] or ""
    # 나라 — 출처(나라)를 아는 IP 만, 건수 비율
    cc = Counter()
    for ip, c in per_ip:
        k = str((ipinfo.get(ip) or {}).get("country") or "").upper()
        if k:
            cc[k] += c
    known = sum(cc.values())
    countries = [(_COUNTRY_KO.get(k, k), round(n * 100 / known)) for k, n in cc.most_common(3)] if known else []
    incs = conn.execute("SELECT type, COUNT(*) FROM incident WHERE ts>=? AND ts<? GROUP BY type ORDER BY 2 DESC",
                        (s, e)).fetchall()
    open_inc = conn.execute("SELECT COUNT(*) FROM incident WHERE ack=0").fetchone()[0]
    acts = dict(conn.execute("SELECT action, COUNT(*) FROM block_audit WHERE result='ok' AND ts>=? AND ts<?"
                             " GROUP BY action", (s, e)).fetchall())
    # 기록 삭제·복구·영구삭제 — 몇 번 + 모두 몇 건(상세 'N건 …' 에서). 증거를 지운 일은 보고에 꼭 드러나야 한다
    logs = {}
    for act, det in conn.execute("SELECT action, detail FROM block_audit WHERE result='ok' AND ts>=? AND ts<?"
                                 " AND action IN ('log_delete','log_restore','log_purge')", (s, e)).fetchall():
        m = re.search(r"(\d+)건", det or "")
        times, rows = logs.get(act, (0, 0))
        logs[act] = (times + 1, rows + (int(m.group(1)) if m else 0))
    return {"start": s, "end": (end - timedelta(days=1)).isoformat(),   # 화면용 끝날(포함)
            "attempts": attempts or 0, "blocked": blocked or 0, "prev_attempts": prev or 0,
            "busiest": (by_day[0][0], by_day[0][1]) if by_day else None,
            "kinds": [(k or "기타", c) for k, c in kinds],
            "top": [(ip, c, _where_text(ip, ipinfo)) for ip, c in per_ip[:top]],
            "ip_count": len(per_ip), "new_ips": new_ips, "paths": paths, "countries": countries,
            "incidents": [(_INCIDENT_KIND_KO.get(t, t), n) for t, n in incs], "open_incidents": open_inc,
            "actions": {"block": acts.get("block", 0), "unblock": acts.get("unblock", 0),
                        "trust": acts.get("trust", 0)},
            "log_actions": logs,
            "partial_since": since[:10] if since and since[:10] > s else ""}


def _md(iso, with_day=True):
    """'2026-12-07' → '12/07(월)'."""
    d = datetime.strptime(iso[:10], "%Y-%m-%d")
    return d.strftime("%m/%d") + (f"({_WEEKDAY_KO[d.weekday()]})" if with_day else "")


def fmt_period_msg(r, kind="weekly", link="", local_only=False):
    """주간·월간 보고 — 첫 줄(제목)·신호등·핵심 숫자 → 자세한 것 순서. 대표님이 위 세 줄만 읽어도 되게."""
    weekly = kind == "weekly"
    name, prev_name = ("주간", "지난주") if weekly else ("월간", "지난달")
    span = (f"{_md(r['start'])}~{_md(r['end'])}" if weekly
            else f"{int(r['start'][:4])}년 {int(r['start'][5:7])}월")
    lamp = (f"🔴 확인 필요한 사고 {r['open_incidents']}건 — 상황판에서 확인해 주세요" if r["open_incidents"]
            else "🟢 지금 확인이 필요한 사고 없음")
    n, p = r["attempts"], r["prev_attempts"]
    if p:
        ch = round((n - p) * 100 / p)
        cmp = f"{prev_name} {p:,}건 → " + (f"▲{ch}%" if ch > 0 else f"▼{-ch}%" if ch < 0 else "변화 없음")
    else:
        cmp = f"{prev_name} 기록 없음"
    rate = f"({round(r['blocked'] * 100 / n)}%)" if n else ""
    lines = [f"[{_BRAND}] {name} 보안 보고 · {span}", lamp,
             f"공격 시도 {n:,}건 ({cmp}) · 그중 차단·거절 {r['blocked']:,}건{rate}",
             # 기록 첫 기간이면 모든 IP 가 '처음'이라 그 숫자는 뜻이 없어서 뺀다
             f"공격한 IP {r['ip_count']}개" + ("" if r["partial_since"] else f" · 그중 처음 나타난 IP {r['new_ips']}개")]
    if r["busiest"]:
        lines.append(f"가장 많았던 날: {_md(r['busiest'][0])} {r['busiest'][1]:,}건")
    if r["kinds"]:
        lines.append("종류: " + ", ".join(f"{k} {c:,}" for k, c in r["kinds"][:5]))
    if r["top"]:
        lines.append("많이 온 IP: " + ", ".join(
            f"{ip}{'(' + w + ')' if w else ''} {c:,}건" for ip, c, w in r["top"]))
    if r["paths"]:
        lines.append("많이 노린 주소: " + ", ".join(
            f"{'/(첫 화면)' if pth == '/' else _clip(pth, 40)} {c:,}" for pth, c in r["paths"]))
    if r["countries"]:
        lines.append("나라(출처 아는 IP 기준): " + ", ".join(f"{c} {pct}%" for c, pct in r["countries"]))
    lines.append("사고 의심: " + (", ".join(f"{k} {c}건" for k, c in r["incidents"]) if r["incidents"] else "없음"))
    a = r["actions"]
    done = [f"{lab} {a[k]}건" for k, lab in (("block", "차단"), ("unblock", "차단 해제"), ("trust", "오탐 처리"))
            if a.get(k)]
    for k, lab in (("log_delete", "기록 삭제"), ("log_restore", "기록 복구"), ("log_purge", "기록 영구 삭제")):
        if k in r.get("log_actions", {}):
            times, rows = r["log_actions"][k]
            done.append(f"{lab} {times}회" + (f"({rows:,}건)" if rows else ""))
    lines.append("우리가 한 조치: " + (" · ".join(done) if done else "없음"))
    if r["partial_since"]:
        lines.append(f"※ 기록은 {_md(r['partial_since'])}부터 있어서 이 기간 일부만 셌어요.")
    lines.append("※ 사내·신뢰(오탐 처리) IP 는 뺀 숫자예요(상황판과 같은 기준).")
    if link:
        lines.append(_link_line(link, local_only))
    lines.append(f"— {_BRAND}")
    return "\n".join(lines)


def check_url(url, timeout=6):
    """사이트가 살아 있나 — 5xx·연결 실패·시간 초과면 죽은 것. 401·404 처럼 답이라도 하면 산 것."""
    req = urllib.request.Request(url, headers={"User-Agent": _HEALTH_UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:   # noqa: S310 — 운영자가 설정한 내부 주소
            return True, f"{r.status}"
    except urllib.error.HTTPError as e:
        return e.code < 500, (f"{e.code}" if e.code < 500 else f"서버 오류 {e.code}")
    except Exception as e:  # noqa: BLE001 — 폰에서 읽을 말로(윈도 오류 문구 그대로 보내지 않음)
        reason = getattr(e, "reason", e)
        if isinstance(reason, ConnectionRefusedError):
            return False, "연결 거부(꺼져 있음)"
        if isinstance(reason, TimeoutError) or isinstance(e, TimeoutError):
            return False, "응답 시간 초과"
        return False, _clip(f"연결 실패: {type(reason).__name__}", 60)


class HealthMonitor:
    """연속 실패 N번이면 '응답 없음', 다시 되면 '복구' — 상태가 바뀔 때만 알림(같은 알림 반복 금지)."""

    def __init__(self, urls, fail_after=2, checker=check_url):
        self.urls, self.fail_after, self.checker = list(urls or []), max(1, int(fail_after)), checker
        self.fails = {u: 0 for u in self.urls}
        self.down = {u: False for u in self.urls}
        self.detail = {u: "" for u in self.urls}

    def run(self):
        """한 번 점검 → 바뀐 것 목록 [(url, 'down'|'up', detail)]."""
        changes = []
        for u in self.urls:
            ok, detail = self.checker(u)
            self.detail[u] = detail
            if ok:
                self.fails[u] = 0
                if self.down[u]:
                    self.down[u] = False
                    changes.append((u, "up", detail))
            else:
                self.fails[u] += 1
                if not self.down[u] and self.fails[u] >= self.fail_after:
                    self.down[u] = True
                    changes.append((u, "down", detail))
        return changes

    def problems(self):
        return [f"사이트 응답 없음: {u} ({self.detail[u]})" for u in self.urls if self.down[u]]


def heartbeat_url_ok(url):
    """생존 신호 주소 검사 — 인터넷으로 나가므로 https 만(이 PC 안 시험 주소 127.0.0.1·localhost 는 예외)."""
    try:
        u = urllib.parse.urlsplit(str(url or "").strip())
    except ValueError:
        return False
    if u.scheme == "https" and u.hostname:
        return True
    return u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost")


def _ping_url(url, timeout=10):
    req = urllib.request.Request(url, headers={"User-Agent": _HEALTH_UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:   # noqa: S310 — 운영자가 설정한 https 주소
        r.read(256)


class Heartbeat:
    """[감시 장치 자체 감시] 외부 '생존 신호' 서비스(healthchecks.io 등)에 몇 분마다 신호를 보낸다.

    왜: InfoGuard 가 통째로 죽거나 서버가 꺼지면 스스로 알릴 수 없다. 외부 서비스는 신호가 끊기면
    그쪽에서 메일을 보낸다(죽은 사람 스위치). 매일 요약('안 오면 멈춘 것')은 사람이 눈치채야 하지만, 이건 자동.
    ⚠ '로그 읽기(재검사)'가 최근에 성공했을 때만 보낸다 — 알림 스레드만 살아 있고 감시는 멈췄는데
       신호가 계속 가면 '괜찮다'고 속이게 되니까.
    보내는 것: 정해진 주소를 한 번 여는 것뿐(공격 기록·IP 등 자료는 안 나감). 주소는 비밀처럼 다룬다(화면·로그에 안 찍음).
    """

    def __init__(self, url, every_minutes=5, stale_after=120, sender=None):
        self.url = str(url or "").strip()
        self.on = heartbeat_url_ok(self.url)
        self.every = max(1.0, float(every_minutes or 5)) * 60
        self.stale_after = stale_after
        self.sender = sender or _ping_url
        self.last_try, self.state, self.at, self.born = 0.0, "", "", None

    def host(self):
        return (urllib.parse.urlsplit(self.url).hostname or "") if self.on else ""

    def tick(self, now_ts, last_scan_ts):
        """때가 되면 한 번 판단 → 상태가 바뀐 경우에만 그 상태('ok'|'stale'|'fail')를, 아니면 None."""
        if not self.on or now_ts - self.last_try < self.every:
            return None
        if self.born is None:
            self.born = now_ts
        if not last_scan_ts and now_ts - self.born < self.stale_after:
            return None                         # 막 켜져서 첫 로그 읽기 전 — 기다린다(켤 때마다 '멈춤' 오경보 방지)
        self.last_try = now_ts
        if not last_scan_ts or now_ts - last_scan_ts > self.stale_after:
            new = "stale"                       # 감시가 멈춤 → 일부러 안 보냄(외부 서비스가 알리게)
        else:
            try:
                self.sender(self.url)
                new = "ok"
            except Exception:  # noqa: BLE001 — 실패 이유에 주소가 섞일 수 있어 내용은 안 남긴다
                new = "fail"
        self.at = datetime.now().strftime("%H:%M")
        changed, self.state = new != self.state, new
        return new if changed else None

    def problem(self):
        """화면 신호등·매일 요약의 '감시 이상' 줄에 넣을 말(정상이면 빈 문자열)."""
        if self.state == "fail":
            return "생존 신호 전송 실패(외부 감시 서비스에 연결 안 됨 — 인터넷·주소 확인)"
        if self.state == "stale":
            return "로그 읽기가 멈춰 생존 신호를 보내지 않는 중"
        return ""


def log_stall_problem(logfile, minutes, now_ts=None):
    """로그가 너무 오래 안 늘었나 — Caddy 가 멈췄거나 로그 경로가 바뀐 신호."""
    if not minutes or not logfile:
        return ""
    try:
        age = ((now_ts or time.time()) - os.path.getmtime(logfile)) / 60
    except OSError:
        return f"로그 파일을 읽을 수 없음: {logfile}"
    return f"로그가 {int(age)}분째 새 기록 없음(Caddy 멈춤 또는 매우 조용한 시간)" if age >= minutes else ""


def daily_due(now, daily_at, last_sent):
    """오늘 요약을 보낼 때인가 — 설정 시각이 지났고, 오늘 아직 안 보냈으면."""
    if not daily_at:
        return False
    try:
        hh, mm = (int(x) for x in str(daily_at).split(":"))
    except ValueError:
        return False
    return (now.hour, now.minute) >= (hh, mm) and last_sent != now.strftime("%Y-%m-%d")


def backup_once(conn, backup_dir, cfg_path=None, keep=14):
    """침투 흔적 DB(+설정)를 백업 폴더에 날짜 붙여 복사. 오래된 건 keep 개만 남긴다.

    sqlite3 온라인 백업 API 를 써서, 감시가 쓰는 중에도 '깨지지 않은' 복사본을 만든다.
    서버가 망가지거나 DB 가 지워져도 과거 흔적이 남아 추적할 수 있다.
    """
    os.makedirs(backup_dir, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    dest = os.path.join(backup_dir, f"logsentry-{stamp}.db")
    dst = sqlite3.connect(dest)
    try:
        conn.backup(dst)                              # 온라인 백업(일관성 보장)
    finally:
        dst.close()
    if cfg_path and os.path.exists(cfg_path):
        try:
            shutil.copy2(cfg_path, os.path.join(backup_dir, f"logsentry-{stamp}.json"))
        except OSError:
            pass
    # 오래된 백업 정리 — 최근 keep 개만 남긴다
    try:
        dbs = sorted(f for f in os.listdir(backup_dir) if f.startswith("logsentry-") and f.endswith(".db"))
        for old in dbs[:-keep] if keep > 0 else []:
            for ext in (".db", ".json"):
                f = os.path.join(backup_dir, old[:-3] + ext)
                if os.path.exists(f):
                    os.remove(f)
    except OSError:
        pass
    return dest


def get_meta(conn, key, default=""):
    row = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return row[0] if row else default


def set_meta(conn, key, value):
    conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES(?,?)", (key, str(value)))
    conn.commit()


# ──────────────────────────────────────────────────────────────────────────
# [R0] 업무 DB 매일 자동 백업 — 랜섬웨어·실수 삭제·디스크 고장에 대비한 '여벌 열쇠'
#   흐름: pg_dump(도커 컨테이너 안) → 검사(크기·머리표·목차·표 개수) → 지문(sha256)
#         → 서버 밖 폴더에 사본 → 오래된 것 정리 → 결과 기록(+실패·이상 시 알림)
#   안전장치:
#   · 기본 꺼짐(enabled:false) — 운영 서버는 승인 뒤에만 켠다. --db-backup 으로 수동 1회 실행은 가능.
#   · 셸을 거치지 않고 실행 + 컨테이너·DB·사용자 이름은 영문·숫자·_.- 만 허용(설정값이 명령으로 해석될 일 없음).
#   · 비밀번호를 받지 않는다 — 컨테이너 안 로컬 접속(-w: 묻지 말고 실패)으로만 뜬다.
#   · 지우는 건 이 기능이 만든 'infoguard-<DB>-날짜-시각.dump' 뿐 — 사람이 만든 다른 백업은 절대 안 건드림.
#   · 실패한 날엔 정리하지 않는다(실패가 이어져도 옛 백업이 사라지지 않게). 달마다 1개는 더 오래 남긴다.
#   · 크기·표 개수가 갑자기 줄면 경고 — 누가 데이터를 지운 뒤라면 '빈 백업'이 좋은 백업을 밀어내지 않게 사람이 보게.
# ──────────────────────────────────────────────────────────────────────────
_DB_BACKUP = {}       # 설정 "db_backup": {...} — 아래 DBB_DEFAULTS 참고
_DBB_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
_DBB_TABLE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}(\.[A-Za-z_][A-Za-z0-9_]{0,62})?$")   # 표 이름(스키마.표)
_DBB_STATUS = "infoguard-db-backup.json"   # 결과 기록(최근 30번) — 백업 폴더 안
_DBB_LOCK = ".infoguard-db-backup.lock"    # 동시에 두 번 돌지 않게
DBB_DEFAULTS = {
    "enabled": False,          # 매일 자동 실행 여부(상황판 모드에서). 수동 --db-backup 은 이 값과 무관
    "docker": "docker",        # docker 실행 파일(예약 작업 환경에 PATH 가 없으면 전체 경로)
    "container": "",           # DB 컨테이너 이름
    "database": "",            # DB 이름
    "user": "postgres",        # DB 사용자(비밀번호 아님)
    "dir": "",                 # 1차 보관 폴더(이 서버)
    "offsite_dir": "",         # 서버 밖 사본 폴더(NAS·다른 PC 공유 폴더·외장 디스크) — 비우면 경고만
    "at": "02:30",             # 매일 실행 시각
    "keep": 14,                # 최근 몇 개를 남길지(하루 1번이면 2주)
    "keep_monthly": 6,         # 그보다 오래된 것 중 '달마다 첫 백업'을 몇 달치 더 남길지
    "min_bytes": 100000,       # 이보다 작으면 실패로 봄(빈 백업 방지)
    "shrink_warn": 0.5,        # 지난 성공보다 이 비율 미만으로 줄면 경고
    "max_age_hours": 30,       # 마지막 성공이 이보다 오래되면 신호등에 '문제'
    "timeout_minutes": 30,     # pg_dump 최대 대기
    "exclude_table_data": [],  # 구조는 남기고 '내용'만 뺄 표(예: API 키가 든 설정 표) — 서버 밖 사본에 비밀이 실려 나가지 않게
    "lock_readonly": True,     # 백업을 쓴 뒤 '읽기전용'으로 잠근다 — 흔한 랜섬웨어의 덮어쓰기(암호화)를 막는다. 회전으로 지울 때만 잠깐 푼다
}


def dbb_settings(raw=None):
    """설정을 기본값과 합치고 검사 → (설정, 문제 목록). 문제가 있으면 실행하지 않는다."""
    s = dict(DBB_DEFAULTS)
    s.update(raw if isinstance(raw, dict) else (_DB_BACKUP or {}))
    errs = []
    for k, label in (("container", "컨테이너 이름"), ("database", "DB 이름"), ("user", "DB 사용자")):
        if not _DBB_NAME_RE.match(str(s.get(k) or "")):
            errs.append(f"{label}({k})가 비었거나 허용 안 되는 글자가 있음 — 영문·숫자·_ . - 만")
    s["dir"] = str(s.get("dir") or "").strip()
    s["offsite_dir"] = str(s.get("offsite_dir") or "").strip()
    if not s["dir"]:
        errs.append("보관 폴더(dir)가 비었음")
    elif s["offsite_dir"] and os.path.normcase(os.path.abspath(s["dir"])) == os.path.normcase(os.path.abspath(s["offsite_dir"])):
        errs.append("서버 밖 사본 폴더(offsite_dir)가 보관 폴더와 같음 — 다른 장소여야 의미가 있음")
    for k in ("keep", "keep_monthly", "min_bytes", "max_age_hours", "timeout_minutes"):
        try:
            s[k] = max(0, int(s[k]))
        except (TypeError, ValueError):
            errs.append(f"{k} 는 숫자여야 함")
    ex = s.get("exclude_table_data") or []
    if not isinstance(ex, list) or not all(_DBB_TABLE_RE.match(str(t)) for t in ex):
        errs.append("exclude_table_data 는 표 이름 목록(영문·숫자·_ , '스키마.표' 형식)")
        ex = []
    s["exclude_table_data"] = [str(t) for t in ex]
    s["lock_readonly"] = bool(s.get("lock_readonly", True))
    if s.get("keep", 0) < 1:
        errs.append("keep 은 1 이상(최소 1개는 남겨야 함)")
    try:
        s["shrink_warn"] = float(s["shrink_warn"])
    except (TypeError, ValueError):
        errs.append("shrink_warn 은 0~1 사이 숫자")
    try:
        hh, mm = (int(x) for x in str(s.get("at") or "").split(":"))
        if not (0 <= hh < 24 and 0 <= mm < 60):
            raise ValueError
    except ValueError:
        errs.append("at 은 '02:30' 같은 시:분")
    return s, errs


def dbb_dump_args(s):
    """pg_dump 명령(인자 목록 — 셸 안 거침).
    ※ --no-owner·--no-privileges 는 넣지 않는다 — 압축 형식(-Fc)에선 pg_dump 가 무시한다(실측 확인).
       소유자·권한을 빼고 되살리려면 '복원할 때' pg_restore --no-owner --no-privileges 로."""
    args = [s["docker"], "exec", s["container"], "pg_dump", "-U", s["user"], "-d", s["database"], "-Fc", "-w"]
    args += [f"--exclude-table-data={t}" for t in s.get("exclude_table_data") or []]
    return args


def _dbb_run(args, stdin_path=None, stdout_path=None, timeout=1800):
    """명령 실행(셸 없음) → (종료코드, 표준출력 글, 표준오류 글). stdout_path 가 있으면 출력은 그 파일로(바이트 그대로)."""
    fin = open(stdin_path, "rb") if stdin_path else subprocess.DEVNULL
    fout = open(stdout_path, "wb") if stdout_path else subprocess.PIPE
    try:
        p = subprocess.run(args, stdin=fin, stdout=fout, stderr=subprocess.PIPE, timeout=timeout,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        out = "" if stdout_path else _decode_cmd_output(p.stdout)
        return p.returncode, out, _decode_cmd_output(p.stderr)
    finally:
        for f in (fin, fout):
            if hasattr(f, "close"):
                f.close()


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _set_readonly(path, on):
    """백업 파일을 읽기전용으로 잠그거나(on=True) 푼다(on=False).
    윈도우에선 '읽기전용' 특성이 켜지면 평범한 덮어쓰기·삭제가 막힌다(흔한 랜섬웨어의 암호화 차단).
    ※ 관리자 권한을 쥔 공격자는 특성을 풀 수 있다 — '벽'이 아니라 '문턱'이다(진짜 불변은 오프라인·WORM 매체)."""
    try:
        cur = stat.S_IMODE(os.stat(path).st_mode)
        if on:
            os.chmod(path, cur & ~stat.S_IWRITE)            # 쓰기 권한 제거 → 읽기전용
        else:
            os.chmod(path, cur | stat.S_IWRITE)             # 쓰기 권한 복구
        return True
    except OSError:
        return False


def _lock_pair(dump_path, sha_path, on):
    """덤프와 그 지문 파일을 함께 잠그거나 푼다."""
    a = _set_readonly(dump_path, on)
    b = _set_readonly(sha_path, on) if os.path.exists(sha_path) else True
    return a and b


def verify_vault(folder, db, deep=True):
    """보관된 백업들이 '그대로'인지 점검 → dict(checked, ok, locked, problems[]).
    랜섬웨어·사람이 백업 자체를 건드렸는지(암호화·삭제·잠금해제) 지문으로 잡아낸다.
    deep=True 면 파일을 다시 읽어 지문을 재계산(느리지만 확실), False 면 존재·크기만 본다."""
    out = {"folder": folder, "checked": 0, "ok": 0, "locked": 0, "problems": []}
    pat = _dbb_pattern(db)
    try:
        names = sorted(n for n in os.listdir(folder) if pat.match(n))
    except OSError as e:
        out["problems"].append(f"폴더를 읽지 못함: {type(e).__name__}")
        return out
    for n in names:
        out["checked"] += 1
        p = os.path.join(folder, n)
        shap = p + ".sha256"
        # 읽기전용으로 잠겨 있나(랜섬웨어가 풀었거나 애초에 안 잠갔으면 경고)
        try:
            if not (os.stat(p).st_mode & stat.S_IWRITE):
                out["locked"] += 1
            else:
                out["problems"].append(f"{n}: 잠금 풀림(읽기전용 아님) — 덮어쓰기에 노출")
        except OSError:
            pass
        if not os.path.exists(shap):
            out["problems"].append(f"{n}: 지문 파일(.sha256) 없음 — 대조 불가")
            continue
        try:
            with open(shap, encoding="ascii") as f:
                recorded = f.read().split()[0]
        except (OSError, IndexError):
            out["problems"].append(f"{n}: 지문 파일을 읽지 못함")
            continue
        if deep:
            try:
                actual = _sha256_file(p)
            except OSError as e:
                out["problems"].append(f"{n}: 파일을 읽지 못함({type(e).__name__}) — 사라졌거나 손상")
                continue
            if actual != recorded:
                out["problems"].append(f"{n}: 지문 불일치 — 백업이 바뀌었음(암호화·손상 의심)")
                continue
        out["ok"] += 1
    # 지문(.sha256)만 남고 덤프가 사라진 것 — 통째 삭제(랜섬웨어가 지우는 수법)
    try:
        shas = [n for n in os.listdir(folder) if n.endswith(".dump.sha256") and pat.match(n[:-7])]
    except OSError:
        shas = []
    for sn in shas:
        if not os.path.exists(os.path.join(folder, sn[:-7])):
            out["problems"].append(f"{sn[:-7]}: 백업이 사라짐(지문만 남음) — 삭제·랜섬웨어 의심")
    return out


def self_integrity_check(script_path, baseline_path):
    """지킴이 자기 코드(파일) 지문을 기준과 대조 → (상태, 지문앞자리).
    상태: "first"(기준 처음 기록) · "ok"(그대로) · "changed"(바뀜 — 갱신했거나 누가 변조) · "error".
    changed·first 면 기준을 현재 값으로 갱신(갱신 뒤엔 다시 조용). 공격자가 지킴이 코드를 몰래 바꿔치기한 걸 사람이 보게 하는 용도."""
    try:
        cur = _sha256_file(script_path)
    except OSError as e:
        return "error", f"자기 코드를 읽지 못함: {type(e).__name__}"
    prev = ""
    try:
        with open(baseline_path, encoding="ascii") as f:
            prev = f.read().split()[0]
    except (OSError, IndexError):
        prev = ""
    status = "ok" if prev == cur else ("first" if not prev else "changed")
    if status != "ok":
        try:
            _set_readonly(baseline_path, False)
            with open(baseline_path, "w", encoding="ascii") as f:
                f.write(f"{cur}  {os.path.basename(script_path)}\n")
            _set_readonly(baseline_path, True)          # 기준 지문도 잠가 둔다(랜섬웨어 덮어쓰기 방지)
        except OSError:
            pass
    return status, cur[:12]


def fmt_vault_msg(results):
    """verify_vault 결과(폴더별 목록)를 사람이 읽는 글로. 문제 있으면 🔴, 없으면 🟢."""
    bad = any(r["problems"] for r in results)
    lines = [f"[{_BRAND}] {'🔴 백업 금고 점검 — 문제 발견' if bad else '🟢 백업 금고 정상'}"]
    for r in results:
        lines.append(f"· {r['folder']} — {r['ok']}/{r['checked']}개 정상, 잠김 {r['locked']}개")
        for pb in r["problems"]:
            lines.append(f"   ⚠ {pb}")
    return "\n".join(lines)


def _dbb_pattern(db):
    return re.compile(r"^infoguard-" + re.escape(db) + r"-(\d{8})-(\d{6})\.dump$")


def load_dbb_status(folder):
    try:
        with open(os.path.join(folder, _DBB_STATUS), encoding="utf-8") as f:
            st = json.load(f)
        return st if isinstance(st, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_dbb_status(folder, res):
    st = load_dbb_status(folder)
    st["last"] = res
    if res.get("status") in ("ok", "warn"):
        st["last_ok"] = res
    st["history"] = ([res] + list(st.get("history") or []))[:30]
    tmp = os.path.join(folder, _DBB_STATUS + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, ensure_ascii=False, indent=1)
    os.replace(tmp, os.path.join(folder, _DBB_STATUS))


def verify_dump(path, s, runner=_dbb_run):
    """덤프가 '되살릴 수 있는 모양'인지 → (통과?, 표 개수, 문제). 실제 DB 에 복원하지는 않는다(목차만 읽음)."""
    size = os.path.getsize(path)
    if size < s["min_bytes"]:
        return False, 0, f"파일이 너무 작음({size:,} 바이트 < 기준 {s['min_bytes']:,})"
    with open(path, "rb") as f:
        if f.read(5) != b"PGDMP":
            return False, 0, "PostgreSQL 백업 파일 머리표(PGDMP)가 없음 — 깨졌거나 다른 내용"
    try:
        rc, out, err = runner([s["docker"], "exec", "-i", s["container"], "pg_restore", "-l"],
                              stdin_path=path, timeout=600)
    except subprocess.TimeoutExpired:
        return False, 0, "목차 읽기(pg_restore -l) 시간 초과"
    except OSError as e:
        return False, 0, f"목차 읽기를 실행하지 못함: {type(e).__name__}"
    if rc != 0:
        return False, 0, "목차 읽기 실패(파일이 깨졌을 수 있음): " + _clip(err, 160)
    tables = sum(1 for ln in out.splitlines() if not ln.startswith(";") and " TABLE DATA " in ln)
    if tables == 0:
        return False, 0, "목차에 표 자료(TABLE DATA)가 하나도 없음"
    return True, tables, ""


def rotate_dumps(folder, db, keep, keep_monthly=0):
    """이 기능이 만든 덤프만 정리 — 최근 keep 개 + 그 이전 '달마다 첫 백업' keep_monthly 달치를 남긴다. 지운 이름 목록."""
    pat = _dbb_pattern(db)
    try:
        names = sorted(n for n in os.listdir(folder) if pat.match(n))   # 이름에 날짜·시각 → 이름순 = 시간순
    except OSError:
        return []
    if keep < 1 or len(names) <= keep:
        return []
    older = names[:-keep]
    firsts = {}
    for n in older:                                   # 달마다 가장 이른 것
        firsts.setdefault(pat.match(n).group(1)[:6], n)
    monthly = set(sorted(firsts.values())[-keep_monthly:]) if keep_monthly > 0 else set()
    removed = []
    for n in older:
        if n in monthly:
            continue
        for f in (n, n + ".sha256"):
            fp = os.path.join(folder, f)
            try:
                _set_readonly(fp, False)                  # 잠가 둔 백업을 지우려면 먼저 읽기전용을 푼다(윈도우)
                os.remove(fp)
            except OSError:
                pass
        removed.append(n)
    return removed


def _copy_verified(src, dest_dir, sha, lock=True):
    """서버 밖 폴더로 복사 → 복사본 지문까지 같아야 성공. (성공?, 설명)
    lock=True 면 복사·지문 파일을 읽기전용으로 잠근다(랜섬웨어가 서버 밖 사본까지 암호화하는 것 대비)."""
    os.makedirs(dest_dir, exist_ok=True)
    name = os.path.basename(src)
    part = os.path.join(dest_dir, name + ".part")
    final = os.path.join(dest_dir, name)
    shap = final + ".sha256"
    _set_readonly(final, False)                           # 어제 잠가 둔 같은 이름이 있으면 먼저 풀어 덮어쓸 수 있게(보통은 이름이 달라 없음)
    shutil.copyfile(src, part)
    if _sha256_file(part) != sha:
        os.remove(part)
        return False, "복사본 지문이 원본과 다름(복사 중 손상)"
    os.replace(part, final)
    _set_readonly(shap, False)
    with open(shap, "w", encoding="ascii") as f:
        f.write(f"{sha}  {name}\n")
    if lock:
        _lock_pair(final, shap, True)
    return True, "복사·지문 일치"


def _dbb_acquire(folder, stale_seconds=3 * 3600):
    lock = os.path.join(folder, _DBB_LOCK)
    try:
        if os.path.exists(lock) and time.time() - os.path.getmtime(lock) > stale_seconds:
            os.remove(lock)                          # 예전 실행이 비정상 종료하며 남긴 잠금
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        os.write(fd, str(os.getpid()).encode())
        os.close(fd)
        return lock
    except OSError:
        return ""


def db_backup_once(raw=None, runner=_dbb_run, now=None, disk_free=None):
    """한 번 백업 → 결과 dict(status: ok|warn|fail, problem, notes, file, bytes, tables, sha256, offsite, removed)."""
    now = now or datetime.now()
    res = {"at": now.isoformat(timespec="seconds"), "status": "fail", "problem": "", "notes": [],
           "file": "", "bytes": 0, "tables": 0, "sha256": "", "offsite": "", "removed": 0, "locked": False}
    s, errs = dbb_settings(raw)
    if errs:
        res["problem"] = "설정 오류: " + " / ".join(errs)
        return res                                    # 폴더도 모르니 기록 없이 돌려준다
    folder = s["dir"]
    try:
        os.makedirs(folder, exist_ok=True)
    except OSError as e:
        res["problem"] = f"보관 폴더를 만들 수 없음: {type(e).__name__}"
        return res
    lock = _dbb_acquire(folder)
    if not lock:
        res["problem"] = "다른 백업이 실행 중(잠금 파일 있음)"
        return res
    part = ""
    try:
        prev = load_dbb_status(folder).get("last_ok") or {}
        free = (disk_free or (lambda p: shutil.disk_usage(p).free))(folder)
        need = max(500 * 1024 * 1024, 3 * int(prev.get("bytes") or 0))
        if free < need:
            res["problem"] = f"보관 폴더 남은 공간 부족({free // 2**20:,}MB < 필요 {need // 2**20:,}MB)"
            return res
        name = f"infoguard-{s['database']}-{now:%Y%m%d-%H%M%S}.dump"
        dest = os.path.join(folder, name)
        part = dest + ".part"
        try:
            rc, _, err = runner(dbb_dump_args(s), stdout_path=part, timeout=s["timeout_minutes"] * 60)
        except FileNotFoundError:
            res["problem"] = "docker 프로그램을 찾지 못함 — 설정 docker 에 전체 경로를 넣어 보세요"
            return res
        except subprocess.TimeoutExpired:
            res["problem"] = f"백업이 {s['timeout_minutes']}분 안에 끝나지 않음"
            return res
        if rc != 0:
            hint = " (도커에 연결 못 함 — Docker 가 꺼졌거나 이 계정에 권한 없음)" if "docker" in err.lower() and "pipe" in err.lower() else ""
            res["problem"] = "pg_dump 실패: " + _clip(err or f"종료코드 {rc}", 200) + hint
            return res
        ok, tables, problem = verify_dump(part, s, runner)
        if not ok:
            res["problem"] = "검사 실패: " + problem
            return res
        os.replace(part, dest)
        part = ""
        sha = _sha256_file(dest)
        with open(dest + ".sha256", "w", encoding="ascii") as f:
            f.write(f"{sha}  {name}\n")
        res.update(file=dest, bytes=os.path.getsize(dest), tables=tables, sha256=sha)
        if s["lock_readonly"]:
            res["locked"] = _lock_pair(dest, dest + ".sha256", True)   # 쓴 직후 읽기전용으로 잠금(덮어쓰기 방지)
        # 지난 성공과 비교 — 크게 줄었으면 데이터가 지워진 뒤일 수 있다
        pb, pt = int(prev.get("bytes") or 0), int(prev.get("tables") or 0)
        if pb and res["bytes"] < pb * s["shrink_warn"]:
            res["notes"].append(f"크기가 지난번의 {res['bytes'] * 100 // pb}%로 줄었음({pb:,}→{res['bytes']:,} 바이트) — 데이터가 지워졌는지 확인")
        if pt and tables < pt:
            res["notes"].append(f"표 개수가 줄었음({pt}→{tables})")
        # 서버 밖 사본 — 같은 서버에만 있으면 랜섬웨어가 함께 잠근다
        if s["offsite_dir"]:
            try:
                ok_copy, detail = _copy_verified(dest, s["offsite_dir"], sha, lock=s["lock_readonly"])
            except OSError as e:
                ok_copy, detail = False, f"서버 밖 폴더에 쓰지 못함: {type(e).__name__}"
            res["offsite"] = "ok" if ok_copy else "fail"
            if ok_copy:
                res["removed"] += len(rotate_dumps(s["offsite_dir"], s["database"], s["keep"], s["keep_monthly"]))
            else:
                res["notes"].append(detail)
        else:
            res["offsite"] = "none"                   # 경고 메일은 안 보냄(매일 같은 경고는 무시하게 됨) — 신호등에만 계속 표시
        res["removed"] += len(rotate_dumps(folder, s["database"], s["keep"], s["keep_monthly"]))
        res["status"] = "warn" if res["notes"] else "ok"
        return res
    finally:
        if part and os.path.exists(part):
            try:
                os.remove(part)                       # 반쯤 만든 파일은 남기지 않는다
            except OSError:
                pass
        try:
            _save_dbb_status(folder, res)
        except OSError as e:
            print(f"⚠ 백업 결과 기록 실패: {type(e).__name__}")
        try:
            os.remove(lock)
        except OSError:
            pass


def dbb_due(now, s, status, retry_minutes=120):
    """오늘 자동 백업을 돌릴 때인가 — 설정 시각이 지났고, 오늘 성공 기록이 없고, 방금 실패하지 않았으면."""
    if not s.get("enabled"):
        return False
    hh, mm = (int(x) for x in str(s["at"]).split(":"))
    if (now.hour, now.minute) < (hh, mm):
        return False
    today = now.strftime("%Y-%m-%d")
    if str((status.get("last_ok") or {}).get("at", ""))[:10] == today:
        return False
    last = str((status.get("last") or {}).get("at", ""))
    if last[:10] == today:
        try:
            if (now - datetime.fromisoformat(last)).total_seconds() < retry_minutes * 60:
                return False                          # 실패 직후 — 2시간 뒤 다시
        except ValueError:
            pass
    return True


def dbb_problem(s, status, now):
    """신호등·매일 요약의 '감시 이상' 줄에 넣을 말(정상이면 빈 문자열)."""
    if not s.get("enabled"):
        return ""
    last, ok = status.get("last") or {}, status.get("last_ok") or {}
    if ok.get("at"):
        try:
            hours = (now - datetime.fromisoformat(ok["at"])).total_seconds() / 3600
        except ValueError:
            hours = 0
        if hours > s["max_age_hours"]:
            return f"DB 백업이 {int(hours)}시간째 성공 못 함(마지막 성공 {ok['at'][5:16].replace('T', ' ')})"
    if last.get("status") == "fail":
        return "최근 DB 백업 실패: " + _clip(last.get("problem", ""), 100)
    if not s.get("offsite_dir"):
        return "DB 백업이 이 서버에만 있음(서버 밖 사본 장소 미설정 — 랜섬웨어 대비 부족)"
    return ""


def fmt_dbb_msg(res):
    """알림 문구 — 실패는 🔴, 됐지만 확인할 것이 있으면 🟠, 정상은 🟢."""
    if res["status"] == "fail":
        return f"[{_BRAND}] 🔴 DB 백업 실패\n{res['problem']}\n(옛 백업은 지우지 않았습니다. 자동 실행이면 2시간 뒤 다시 시도합니다)"
    head = "🟠 DB 백업 완료 — 확인 필요" if res["status"] == "warn" else "🟢 DB 백업 완료"
    lines = [f"[{_BRAND}] {head}",
             f"{os.path.basename(res['file'])} · {res['bytes'] / 2**20:.1f}MB · 표 {res['tables']}개 · "
             f"서버 밖 사본 {'있음' if res['offsite'] == 'ok' else '없음'}"]
    lines += [f"· {n}" for n in res["notes"]]
    return "\n".join(lines)


# ── [M1] Defender 경보 → 알림 (메일 첨부 감염 대비) ──────────────────────────
# 윈도우 Defender 가 이미 잡고 막은 일을 '사람이 바로 알게' 한다. 백신을 새로 만들지 않고 기록만 읽는다.
# 대기업 EDR 의 '관제 알림'을 무료로 흉내 — 설정 변경 0, 일반 권한으로 동작.
_DEFENDER = {}        # 설정 "defender": {...} — 아래 DEF_DEFAULTS 참고
_DEF_LOG = "Microsoft-Windows-Windows Defender/Operational"
_DEF_STATE = "infoguard-defender.json"   # 어디까지 읽었는지(책갈피)·켜짐/꺼짐 상태·감사 모아두기
DEF_EVENTS = {        # 이벤트 번호 → (등급, 설명). alert = 바로 알림, watch = 모아서 하루 한 번, info = 상태만
    1116: ("alert", "악성 프로그램 탐지"),
    1117: ("alert", "악성 프로그램 조치"),
    1118: ("alert", "조치 실패 — 아직 남아 있을 수 있음"),
    1119: ("alert", "조치 중 심각한 오류"),
    1015: ("alert", "수상한 행동 탐지"),
    1121: ("alert", "ASR 규칙이 실행을 막음"),
    1122: ("watch", "ASR 감사(차단 모드였다면 막았을 동작)"),
    1123: ("alert", "폴더 보호가 파일 변경을 막음"),
    1124: ("watch", "폴더 보호 감사(차단 모드였다면 막았을 변경)"),
    3002: ("alert", "실시간 보호 기능 오류"),
    5001: ("alert", "실시간 보호가 꺼짐"),
    5010: ("alert", "악성 프로그램 검사가 꺼짐"),
    5012: ("alert", "바이러스 검사가 꺼짐"),
    5000: ("info", "실시간 보호가 켜짐"),
}
ASR_NAMES = {         # 자주 쓰는 ASR 규칙 GUID → 이름(메일 첨부 계열 우선). 모르는 GUID 는 그대로 보여준다
    "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550": "메일·웹메일의 실행 파일 차단",
    "d4f940ab-401b-4efc-aadc-ad5f3c50688a": "Office 가 다른 프로그램 띄우기 차단",
    "26190899-1602-49e8-8b27-eb1d0a1ce869": "Outlook 이 다른 프로그램 띄우기 차단",
    "3b576869-a4ec-4529-8536-b80a7769e899": "Office 가 실행 파일 만들기 차단",
    "d3e037e1-3eb8-44c8-a917-57927947596d": "스크립트가 받은 실행 파일 띄우기 차단",
    "5beb7efe-fd9a-4556-801d-275e5ffc04cc": "숨겨진 스크립트 실행 차단",
    "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4": "USB 의 서명 없는 프로그램 차단",
}
DEF_DEFAULTS = {
    "enabled": False,          # 상황판 모드에서 자동으로 읽을지
    "every_seconds": 60,       # 몇 초마다 새 기록을 읽을지
    "watch_digest_hours": 24,  # 감사(watch) 기록을 몇 시간마다 한 번에 묶어 보낼지 — 0 이면 안 보냄
    "state_dir": "",           # 책갈피 파일 둘 폴더(비우면 이 프로그램 폴더)
}


def def_settings(raw=None):
    """설정을 기본값과 합치고 검사 → (설정, 문제 목록)."""
    s = dict(DEF_DEFAULTS)
    s.update(raw if isinstance(raw, dict) else (_DEFENDER or {}))
    errs = []
    for k, lo in (("every_seconds", 10), ("watch_digest_hours", 0)):
        try:
            s[k] = max(lo, int(s[k]))
        except (TypeError, ValueError):
            errs.append(f"{k} 는 숫자여야 함")
    s["state_dir"] = str(s.get("state_dir") or "").strip() or os.path.dirname(os.path.abspath(__file__))
    return s, errs


def _def_run(args, timeout=30):
    """wevtutil 실행(셸 안 거침) → (종료코드, 글자, 오류글자). 윈도우가 아니면 -1."""
    try:
        r = subprocess.run(args, capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as e:
        return -1, "", f"{type(e).__name__}: {e}"
    return r.returncode, _def_decode(r.stdout), _def_decode(r.stderr)


def _def_decode(b):
    """wevtutil 출력은 콘솔 코드 페이지(한국어 윈도우 = cp949)로 나온다 → 차례로 시도, 끝내 안 되면 깨진 글자만 대체."""
    for enc in ("utf-8", "oem", "cp949"):
        try:
            return b.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return b.decode("utf-8", errors="replace")


def def_query(after_id=None, runner=_def_run, max_events=200, since_hours=None):
    """Defender 기록 중 우리가 보는 번호만 읽는다 → (사건 목록[오래된 것 먼저], 오류글자).
    after_id 가 있으면 그 책갈피 뒤만, since_hours 가 있으면 최근 N시간만."""
    ids = " or ".join(f"EventID={i}" for i in sorted(DEF_EVENTS))
    cond = f"({ids})"
    if after_id is not None:
        cond += f" and EventRecordID>{int(after_id)}"
    if since_hours is not None:
        cond += f" and TimeCreated[timediff(@SystemTime) <= {int(since_hours) * 3600000}]"
    rc, out, err = runner(["wevtutil", "qe", _DEF_LOG, f"/q:*[System[{cond}]]", "/f:xml",
                           "/rd:true", f"/c:{int(max_events)}"])
    if rc != 0:
        return [], (err or out or f"wevtutil 종료코드 {rc}").strip()[:300]
    return sorted(parse_def_events(out), key=lambda e: e["rid"]), ""


def def_latest_id(runner=_def_run):
    """기록 전체에서 가장 최근 번호(첫 실행 때 책갈피로) — 기록이 비었으면 0."""
    rc, out, err = runner(["wevtutil", "qe", _DEF_LOG, "/f:xml", "/rd:true", "/c:1"])
    if rc != 0:
        return None, (err or out or f"wevtutil 종료코드 {rc}").strip()[:300]
    evs = parse_def_events(out)
    return (evs[0]["rid"] if evs else 0), ""


def parse_def_events(xml_text):
    """wevtutil /f:xml 출력(사건이 뿌리 없이 이어 붙음) → [{rid, id, at, computer, data{이름: 값}}]."""
    import xml.etree.ElementTree as ET
    text = (xml_text or "").strip()
    if not text:
        return []
    ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    try:
        root = ET.fromstring("<Events>" + text + "</Events>")
    except ET.ParseError:
        return []
    evs = []
    for ev in root:
        sysn = ev.find(f"{ns}System")
        if sysn is None:
            continue
        try:
            rid = int(sysn.findtext(f"{ns}EventRecordID") or 0)
            eid = int(sysn.findtext(f"{ns}EventID") or 0)
        except ValueError:
            continue
        tc = sysn.find(f"{ns}TimeCreated")
        at = ""
        if tc is not None and tc.get("SystemTime"):
            try:   # 기록은 UTC → 이 PC 시각으로
                at = (datetime.fromisoformat(tc.get("SystemTime")[:26].rstrip("Z") + "+00:00")
                      .astimezone().strftime("%Y-%m-%d %H:%M:%S"))
            except ValueError:
                at = tc.get("SystemTime")[:19].replace("T", " ")
        data = {}
        ed = ev.find(f"{ns}EventData")
        if ed is not None:
            for d in ed.findall(f"{ns}Data"):
                if d.get("Name"):
                    data[d.get("Name")] = (d.text or "").strip()
        evs.append({"rid": rid, "id": eid, "at": at,
                    "computer": sysn.findtext(f"{ns}Computer") or "", "data": data})
    return evs


def _def_path(v):
    """Defender 경로 표기 정리 — 'file:_C:\\…' 앞머리 떼고, 여러 개면 처음 두 개만."""
    parts = [p.split("_", 1)[1] if re.match(r"^[a-z]+:_", p) else p for p in str(v or "").split(";") if p]
    return ", ".join(parts[:2]) + (f" 외 {len(parts) - 2}개" if len(parts) > 2 else "")


def def_describe(ev):
    """사건 하나 → (등급, 한 줄). 사람이 '무엇이 · 어디서 · 무엇이 했는지'를 바로 읽게."""
    level, label = DEF_EVENTS.get(ev["id"], ("watch", f"Defender 기록 {ev['id']}"))
    d = ev.get("data") or {}
    t = ev.get("at", "")[11:16]
    proc = os.path.basename(d.get("Process Name", "") or "")
    if ev["id"] in (1116, 1117, 1118, 1119, 1015):
        bits = [d.get("Threat Name", "?"), _def_path(d.get("Path"))]
        if proc and proc.lower() != "unknown":
            bits.append(f"실행한 프로그램 {proc}")
        if ev["id"] != 1116 and d.get("Action Name"):
            bits.append(f"조치 {d['Action Name']}")
        line = f"{label}: " + " · ".join(b for b in bits if b)
    elif ev["id"] in (1121, 1122):
        rule = ASR_NAMES.get(str(d.get("ID", "")).strip("{}").lower(), d.get("ID", "?"))
        line = f"{label} — {rule}: {proc or '?'} → {_def_path(d.get('Path'))}"
    elif ev["id"] in (1123, 1124):
        line = f"{label}: {proc or '?'} → {_def_path(d.get('Path'))}"
    else:
        line = label
    return level, _clip(f"{t} {line}".strip(), 300)


def load_def_state(folder):
    try:
        with open(os.path.join(folder, _DEF_STATE), encoding="utf-8") as f:
            st = json.load(f)
        return st if isinstance(st, dict) else {}
    except (OSError, ValueError):
        return {}


def save_def_state(folder, st):
    tmp = os.path.join(folder, _DEF_STATE + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, ensure_ascii=False, indent=1)
    os.replace(tmp, os.path.join(folder, _DEF_STATE))


def def_poll(state, runner=_def_run, now=None, digest_hours=24):
    """한 번 읽기 → (바로 보낼 줄들, 하루 묶음으로 보낼 줄들, 새 상태). 보내기는 부르는 쪽이 한다(시험하기 쉽게).
    첫 실행은 책갈피만 꽂고 옛 기록은 알리지 않는다(켜자마자 과거 기록 수십 통이 쏟아지지 않게)."""
    now = now or datetime.now()
    st = dict(state or {})
    st["last_poll"] = now.strftime("%Y-%m-%d %H:%M:%S")
    if st.get("bookmark") is None:
        rid, err = def_latest_id(runner)
        st["error"] = err
        if rid is not None:
            st["bookmark"] = rid
        return [], [], st
    evs, err = def_query(st["bookmark"], runner)
    st["error"] = err
    alerts, pending = [], list(st.get("pending_watch") or [])
    for ev in evs:
        level, line = def_describe(ev)
        if ev["id"] == 5001:
            st["realtime_off"] = ev["at"]
        elif ev["id"] == 5000:
            if st.get("realtime_off"):
                alerts.append("🟢 " + line)        # 꺼졌던 게 다시 켜졌다는 소식만
            st["realtime_off"] = ""
            continue
        if level == "alert":
            alerts.append(line)
        elif level == "watch":
            pending.append(line)
        st["bookmark"] = max(st["bookmark"], ev["rid"])
    if evs:
        st["bookmark"] = max(st["bookmark"], evs[-1]["rid"])
    digest = []
    last = st.get("last_digest") or ""
    due = digest_hours > 0 and pending and (
        not last or now - datetime.fromisoformat(last) >= timedelta(hours=digest_hours))
    if due:
        digest, pending = pending, []
        st["last_digest"] = now.strftime("%Y-%m-%dT%H:%M:%S")
    elif not last:
        st["last_digest"] = now.strftime("%Y-%m-%dT%H:%M:%S")   # 첫 묶음은 하루 뒤
    st["pending_watch"] = pending[-200:]          # 감사 기록이 아무리 많아도 상태 파일이 커지지 않게
    return alerts, digest, st


def fmt_def_msg(lines, host="", digest=False):
    """알림 문구 — 바로 알림은 🔴, 감사 묶음은 🟠."""
    head = (f"🟠 PC 보안 감사 기록 {len(lines)}건(막지는 않았음 — 차단으로 바꿔도 되는지 판단용)" if digest
            else f"🔴 PC 보안 경보 {len(lines)}건")
    body = [f"· {ln}" for ln in lines[:15]] + ([f"· … {len(lines) - 15}건 더"] if len(lines) > 15 else [])
    tail = ([] if digest else
            ["", "모르는 첨부를 연 직후라면: 랜선을 뽑고(와이파이 끄기) 전원은 그대로 둔 채 바로 연락하세요."])
    return "\n".join([f"[{_BRAND}] {head}" + (f" — {host}" if host else "")] + body + tail)


def def_problem(st):
    """신호등 '감시 이상' 줄 — 기록을 못 읽거나 실시간 보호가 꺼져 있으면."""
    if st.get("realtime_off"):
        return f"Defender 실시간 보호가 꺼져 있음({st['realtime_off'][5:16]}부터)"
    if st.get("error"):
        return "Defender 경보 기록을 못 읽음: " + _clip(st["error"], 100)
    return ""


def def_check_once(s, runner=_def_run, send=None):
    """한 번 읽고 → 알림 → 상태 저장. 상황판 고리와 --defender-check 가 같이 쓴다. → (바로, 묶음, 상태)"""
    send = send or (lambda text: send_notification(text) if notify_channels() else {})
    st = load_def_state(s["state_dir"])
    alerts, digest, st = def_poll(st, runner, digest_hours=s["watch_digest_hours"])
    host = (st.get("host") or os.environ.get("COMPUTERNAME") or "").strip()
    if alerts:
        send(fmt_def_msg(alerts, host))
    if digest:
        send(fmt_def_msg(digest, host, digest=True))
    save_def_state(s["state_dir"], st)
    return alerts, digest, st


# ── [R1~R3] 랜섬웨어 감시 — 미끼 파일 · 대량 변경 · 백업 지킴이 ─────────────────────
# 랜섬웨어는 ① 폴더를 돌며 파일을 하나씩 암호화(확장자를 붙이거나 내용을 바꿈)하고 ② 폴더마다 몸값 안내문을 남기며
# ③ 되살리지 못하게 백업부터 지운다. 백신이 모르는 새 변종이어도 '파일이 바뀌는 모양'은 같다 → 그 모양을 본다.
# 설정 변경 0 · 일반 권한 · 파일 이름·크기·시각만 읽는다(내용은 우리가 둔 미끼만 읽음). 막지는 않고 알린다.
_RANSOM = {}          # 설정 "ransom": {...} — 아래 RW_DEFAULTS 참고
_ATTACH = {}
_PROC = {}
_RW_STATE = "infoguard-ransom.json"     # 미끼 지문 · 알림 쿨다운
# 이름 순으로 맨 앞 · 맨 뒤 — 폴더를 이름 순으로 도는 랜섬웨어가 진짜 파일보다 먼저(또는 마지막에라도) 건드리게.
# 확장자는 랜섬웨어가 가장 먼저 노리는 문서 종류로.
RW_CANARY_NAMES = ("!!!_infoguard_canary_do_not_touch.docx", "zzz_infoguard_canary_do_not_touch.xlsx")
RW_BAD_EXTS = frozenset((    # 알려진 랜섬웨어가 붙이는 확장자(흔한 정상 확장자 .lock · .enc · .aes 는 일부러 뺌)
    ".locked", ".encrypted", ".crypt", ".crypted", ".cry", ".crypto", ".locky", ".wncry", ".wnry",
    ".cerber", ".zepto", ".odin", ".ransom", ".lockbit", ".phobos", ".makop", ".djvu", ".ryk",
    ".conti", ".hive", ".basta", ".akira", ".royal", ".babuk", ".stop"))
RW_NOTE_EXTS = frozenset((".txt", ".html", ".htm", ".hta", ".rtf", ".url"))
RW_NOTE_WORDS = ("decrypt", "recover", "ransom", "restore", "how_to", "howto", "read_me", "readme", "unlock",
                 "복구", "복호")
RW_DOC_EXTS = frozenset((".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".hwp", ".hwpx", ".txt",
                         ".csv", ".jpg", ".jpeg", ".png", ".zip", ".dwg", ".sql", ".dump", ".bak", ".db"))
RW_DEFAULTS = {
    "enabled": False,          # 상황판 · PC 지킴이 모드에서 자동으로 볼지
    "every_seconds": 60,       # 몇 초마다 폴더를 다시 볼지
    "watch_dirs": [],          # 지킬 업무 폴더(공유 폴더 등) — 하위 폴더까지
    "backup_dirs": [],         # 백업 폴더 — 여기 파일은 '한 번 쓰면 안 바뀜'으로 본다
    "canary": True,            # 각 폴더 맨 위에 미끼 파일 두 개를 둘지
    "max_files": 50000,        # 폴더 하나에서 볼 최대 파일 수(넘으면 일부만 보고 신호등에 표시)
    "burst_files": 200,        # 한 번 볼 때 이만큼 넘게 바뀌면 🟠(대량 복사일 수도 있어 단독으론 주황)
    "bad_ext_threshold": 3,    # 랜섬웨어 확장자 새 파일이 이만큼이면 🔴
    "rename_threshold": 5,     # '원래이름.새확장자' 로 바뀐 파일이 이만큼이면 🔴
    "note_threshold": 2,       # 몸값 안내문 같은 새 파일이 이만큼이면 🔴(폴더마다 하나씩 남기는 게 보통)
    "doc_change_threshold": 25, # 기존 업무 문서가 한꺼번에 이만큼 바뀌거나 사라지면 🔴(제자리 암호화·조용한 개명 — 미끼를 건너뛰어도 걸림)
    "cooldown_minutes": 10,    # 같은 폴더 · 같은 종류 알림은 이 시간 안에 다시 안 보냄(퍼지는 중 알림 폭주 방지)
    "settle_minutes": 10,      # 백업 폴더에서 이 시간 안에 생긴 파일은 '아직 쓰는 중'으로 보고 바뀜을 안 셈
    "state_dir": "",           # 상태 파일 둘 폴더(비우면 이 프로그램 폴더)
}


def rw_settings(raw=None):
    """설정을 기본값과 합치고 검사 → (설정, 문제 목록)."""
    s = dict(RW_DEFAULTS)
    s.update(raw if isinstance(raw, dict) else (_RANSOM or {}))
    errs = []
    for k, lo in (("every_seconds", 10), ("max_files", 100), ("burst_files", 1), ("bad_ext_threshold", 1),
                  ("rename_threshold", 1), ("note_threshold", 1), ("doc_change_threshold", 1),
                  ("cooldown_minutes", 0), ("settle_minutes", 0)):
        try:
            s[k] = max(lo, int(s[k]))
        except (TypeError, ValueError):
            errs.append(f"{k} 는 숫자여야 함")
    for k in ("watch_dirs", "backup_dirs"):
        v = s.get(k) or []
        if isinstance(v, str):
            v = [v]
        if not isinstance(v, list) or not all(isinstance(x, str) and x.strip() for x in v):
            errs.append(f"{k} 는 폴더 경로 목록이어야 함")
            v = []
        s[k] = [os.path.abspath(x.strip()) for x in v]
    if s.get("enabled") and not (s["watch_dirs"] or s["backup_dirs"]):
        errs.append("watch_dirs · backup_dirs 가 둘 다 비어 있음")
    s["canary"] = bool(s.get("canary", True))
    s["state_dir"] = str(s.get("state_dir") or "").strip() or os.path.dirname(os.path.abspath(__file__))
    return s, errs


def rw_scan(folder, max_files=50000):
    """폴더(하위 포함)의 파일 목록 → ({상대경로: (크기, 수정시각ns)}, 일부만 봤는지, 오류글자).
    Office 임시 파일(~$…)과 .tmp 는 뺀다 — 문서를 열기만 해도 생겨서 소음이 된다."""
    snap, err, stack = {}, "", [folder]
    if not os.path.isdir(folder):
        return {}, False, "폴더가 없음"
    while stack:
        d = stack.pop()
        try:
            with os.scandir(d) as it:
                for e in it:
                    try:
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                            continue
                        if not e.is_file(follow_symlinks=False):
                            continue
                        n = e.name
                        if n.startswith("~$") or n.lower().endswith(".tmp"):
                            continue
                        st = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    snap[os.path.relpath(e.path, folder)] = (st.st_size, st.st_mtime_ns)
                    if len(snap) >= max_files:
                        return snap, True, ""
        except OSError as ex:
            if d == folder:
                return {}, False, f"못 읽음({type(ex).__name__})"
            err = err or f"일부 하위 폴더를 못 읽음({type(ex).__name__})"
    return snap, False, err


def rw_diff(old, new):
    """두 목록 비교 → {'new': [...], 'modified': [...], 'removed': [...]}"""
    return {"new": sorted(k for k in new if k not in old),
            "modified": sorted(k for k in new if k in old and new[k] != old[k]),
            "removed": sorted(k for k in old if k not in new)}


def _rw_is_note(name):
    base = os.path.basename(name).lower()
    root, ext = os.path.splitext(base)
    return ext in RW_NOTE_EXTS and any(w in root for w in RW_NOTE_WORDS)


def rw_signals(diff, s, label=""):
    """업무 폴더 변화 → [(등급, 종류, 설명)]. 미끼 파일은 따로 보므로 여기선 뺀다."""
    canary = set(n.lower() for n in RW_CANARY_NAMES)
    keep = lambda ks: [k for k in ks if os.path.basename(k).lower() not in canary]   # noqa: E731
    new, mod, rem = keep(diff["new"]), keep(diff["modified"]), keep(diff["removed"])
    out = []
    bad = [k for k in new if os.path.splitext(k)[1].lower() in RW_BAD_EXTS]
    if len(bad) >= s["bad_ext_threshold"]:
        out.append(("alert", "bad_ext", f"{label}랜섬웨어 확장자가 붙은 새 파일 {len(bad)}개 — 예: {_clip(bad[0], 80)}"))
    rem_set = set(k.lower() for k in rem)
    appended = []
    for k in new:     # '보고서.xlsx' 가 사라지고 '보고서.xlsx.abcd' 가 생김 = 암호화하며 확장자를 붙인 모양
        root, ext = os.path.splitext(k)
        if ext and root.lower() in rem_set and os.path.splitext(root)[1].lower() in RW_DOC_EXTS:
            appended.append(k)
    if len(appended) >= s["rename_threshold"]:
        out.append(("alert", "rename", f"{label}파일 {len(appended)}개가 '원래이름 + 새 확장자'로 바뀜 — 예: {_clip(appended[0], 80)}"))
    notes = [k for k in new if _rw_is_note(k)]
    if len(notes) >= s["note_threshold"]:
        out.append(("alert", "note", f"{label}몸값 안내문으로 보이는 새 파일 {len(notes)}개 — 예: {_clip(notes[0], 80)}"))
    # 미끼를 건너뛰고 확장자도 안 바꾸는 영리한 공격 대비: 기존 '업무 문서'가 떼로 바뀌거나 사라지는 것 자체를 본다.
    # 새로 들어온 파일(복사·내보내기)은 세지 않아 정상 대량 복사엔 안 울린다.
    is_doc = lambda k: os.path.splitext(k)[1].lower() in RW_DOC_EXTS   # noqa: E731
    destructive = [k for k in mod if is_doc(k)] + [k for k in rem if is_doc(k)]
    if len(destructive) >= s["doc_change_threshold"]:
        out.append(("alert", "doc_change",
                    f"{label}기존 업무 문서 {len(destructive)}개가 한꺼번에 바뀌거나 사라짐(제자리 암호화·조용한 개명 의심) — 예: {_clip(destructive[0], 80)}"))
    total = len(new) + len(mod) + len(rem)
    if total >= s["burst_files"]:
        lvl = "alert" if out else "watch"
        out.append((lvl, "burst", f"{label}파일이 한꺼번에 {total}개 바뀜(새 {len(new)} · 바뀜 {len(mod)} · 지워짐 {len(rem)})"))
    return out


def rw_backup_signals(diff, old, new, s, now_ns, label=""):
    """백업 폴더 변화 → [(등급, 종류, 설명)]. 백업은 '한 번 쓰면 안 바뀌는' 파일이라 바뀜 · 지워짐 자체가 신호.
    단 InfoGuard 자동 백업(infoguard-…)이 오래된 것 1~2개를 정리하는 건 정상, 막 쓰는 중인 새 파일의 커짐도 정상."""
    out, settle = [], s["settle_minutes"] * 60 * 10**9
    canary = set(n.lower() for n in RW_CANARY_NAMES)
    changed = [k for k in diff["modified"]
               if os.path.basename(k).lower() not in canary and now_ns - old[k][1] > settle]
    if changed:
        out.append(("alert", "bk_mod", f"{label}이미 있던 백업 파일 {len(changed)}개가 바뀜(백업은 한 번 쓰면 안 바뀜) — 예: {_clip(changed[0], 80)}"))
    rem = [k for k in diff["removed"] if os.path.basename(k).lower() not in canary]
    human = [k for k in rem if not os.path.basename(k).lower().startswith("infoguard-")]
    auto = [k for k in rem if os.path.basename(k).lower().startswith("infoguard-")]
    if human or len(auto) >= 3:
        ex = (human or auto)[0]
        out.append(("alert", "bk_del", f"{label}백업 파일 {len(rem)}개가 지워짐(사람이 만든 백업 {len(human)}개) — 예: {_clip(ex, 80)}"))
    bad = [k for k in diff["new"] if os.path.splitext(k)[1].lower() in RW_BAD_EXTS or _rw_is_note(k)]
    if bad:
        out.append(("alert", "bk_bad", f"{label}백업 폴더에 랜섬웨어 흔적 파일 {len(bad)}개 — 예: {_clip(bad[0], 80)}"))
    return out


def _rw_canary_body():
    tok = hashlib.sha256(os.urandom(16)).hexdigest()
    return ("InfoGuard 미끼 파일입니다 — 열거나 고치거나 지우지 마세요.\r\n"
            "이 파일이 바뀌거나 지워지면 랜섬웨어 의심 경보가 울립니다.\r\n"
            f"token={tok}\r\n").encode("utf-8")


def rw_canary_check(folder, rec, plant=True):
    """폴더의 미끼 두 개 검사 → (문제 설명 목록, 새 기록 {이름: sha256}, 오류글자).
    기록이 없는 미끼는 새로 심는다(첫 설치). 기록이 있는데 없거나 내용이 다르면 문제 — 그 뒤 다시 심어 다음 공격도 잡는다."""
    rec, issues = dict(rec or {}), []
    for name in RW_CANARY_NAMES:
        p = os.path.join(folder, name)
        try:
            with open(p, "rb") as f:
                cur = hashlib.sha256(f.read()).hexdigest()
        except FileNotFoundError:
            cur = None
        except OSError as e:
            cur = "?" + type(e).__name__      # 잠겨서 못 읽음 — 암호화 중일 수 있어 문제로 본다
        if name in rec and cur != rec[name]:
            issues.append(f"미끼 파일 {'지워짐' if cur is None else '못 읽음' if cur.startswith('?') else '내용 바뀜'}: {p}")
        if name not in rec or cur != rec[name]:
            if not plant:
                continue
            try:
                body = _rw_canary_body()
                with open(p, "wb") as f:
                    f.write(body)
                rec[name] = hashlib.sha256(body).hexdigest()
            except OSError as e:
                return issues, rec, f"미끼를 못 둠({type(e).__name__})"
    return issues, rec, ""


def load_rw_state(folder):
    try:
        with open(os.path.join(folder, _RW_STATE), encoding="utf-8") as f:
            st = json.load(f)
        return st if isinstance(st, dict) else {}
    except (OSError, ValueError):
        return {}


def save_rw_state(folder, st):
    tmp = os.path.join(folder, _RW_STATE + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, ensure_ascii=False, indent=1)
    os.replace(tmp, os.path.join(folder, _RW_STATE))


def fmt_rw_msg(items, host=""):
    """알림 문구 — 하나라도 🔴 면 '랜섬웨어 의심', 대량 변경만이면 🟠."""
    red = any(lv == "alert" for lv, _k, _l in items)
    head = "🔴 랜섬웨어 의심" if red else "🟠 파일이 한꺼번에 많이 바뀜"
    body = [f"· {ln}" for _lv, _k, ln in items[:12]] + ([f"· … {len(items) - 12}건 더"] if len(items) > 12 else [])
    tail = (["", "지금 할 일: ① 이 폴더를 쓰는 PC · 서버의 랜선을 뽑기(전원은 끄지 말 것) ② 공유 폴더 연결 끊기",
             "③ 서버 밖 백업이 안전한지 확인 ④ 바로 연락 — 몸값 안내문의 연락처로 연락하지 마세요."] if red
            else ["", "대량 복사 · 정리 작업 중이면 무시해도 됩니다. 아니라면 어떤 프로그램이 바꾸는지 확인하세요."])
    return "\n".join([f"[{_BRAND}] {head}" + (f" — {host}" if host else "")] + body + tail)


class RansomWatch:
    """폴더 목록을 기억해 두고 every_seconds 마다 비교한다. 첫 회는 목록만 잡고(기준) 알리지 않는다.
    목록은 메모리에만 — 파일이 수만 개여도 상태 파일이 커지지 않게. 미끼 지문 · 쿨다운만 파일에 저장."""

    def __init__(self, s, send=None, scan=rw_scan):
        self.s, self.scan = s, scan
        self.send = send or (lambda text: send_notification(text) if notify_channels() else {})
        self.snap, self.bsnap = {}, {}

    def tick(self, now=None):
        """한 번 보기 → (알린 항목 [(등급, 종류, 설명)], 신호등 문제 글자)."""
        s, now = self.s, now or datetime.now()
        st = load_rw_state(s["state_dir"])
        canaries, cool = st.get("canaries") or {}, st.get("cooldown") or {}
        items, problems = [], []
        now_ns = int(now.timestamp() * 10**9)
        for kind, dirs in (("work", s["watch_dirs"]), ("backup", s["backup_dirs"])):
            for d in dirs:
                label = "[" + (os.path.basename(d.rstrip("/\\")) or d) + "] "
                if s["canary"]:
                    issues, canaries[d], cerr = rw_canary_check(d, canaries.get(d)) if os.path.isdir(d) else ([], canaries.get(d) or {}, "")
                    items += [("alert", "canary", label + x) for x in issues]
                    if cerr:
                        problems.append(f"랜섬웨어 감시 {d}: {cerr}")
                new, trunc, err = self.scan(d, s["max_files"])
                if err:
                    problems.append(f"랜섬웨어 감시 {d}: {err}")
                if trunc:
                    problems.append(f"랜섬웨어 감시 {d}: 파일이 {s['max_files']}개를 넘어 일부만 봄")
                book = self.snap if kind == "work" else self.bsnap
                old = book.get(d)
                if old is not None and not (err and not new):
                    diff = rw_diff(old, new)
                    items += (rw_signals(diff, s, label) if kind == "work"
                              else rw_backup_signals(diff, old, new, s, now_ns, label))
                if not (err and not new):
                    book[d] = new
        fresh = []
        for it in items:     # 같은 폴더 · 같은 종류는 쿨다운 동안 한 번만
            key = it[1] + "|" + it[2].split("] ", 1)[0]
            last = cool.get(key)
            if last and now - datetime.fromisoformat(last) < timedelta(minutes=s["cooldown_minutes"]):
                continue
            cool[key] = now.strftime("%Y-%m-%dT%H:%M:%S")
            fresh.append(it)
        if fresh:
            host = (os.environ.get("COMPUTERNAME") or "").strip()
            self.send(fmt_rw_msg(fresh, host))
        st.update({"canaries": canaries, "cooldown": cool, "last_tick": now.strftime("%Y-%m-%d %H:%M:%S")})
        save_rw_state(s["state_dir"], st)
        return fresh, " · ".join(problems[:3])



# ── [M2] 첨부 검문소 — '열기 전에' 변장 파일 가려내기 ───────────────────────────
# 메일 첨부가 떨어지는 폴더(다운로드 등)를 보다가, 새로 생긴 파일이 '문서인 척하는 실행 파일'인지
# 열거나 실행하지 않고 — 이름과 맨 앞 몇 바이트(머리글)만 보고 — 판단한다. 막지 않고 알린다.
_ATTACH = {}          # 설정 "attach": {...}
_AT_STATE = "infoguard-attach.json"
# 실행·스크립트·바로가기 — 문서가 아니라 '돌아가는' 종류
AT_EXEC_EXTS = frozenset((
    "exe", "com", "scr", "pif", "bat", "cmd", "lnk", "js", "jse", "vbs", "vbe", "wsf", "wsh",
    "hta", "ps1", "psm1", "msi", "msp", "jar", "vb", "cpl", "reg", "scf", "inf", "application",
    "gadget", "msc", "ws", "url",
    "chm", "xll", "wll"))   # chm=도움말인 척 실행 · xll/wll=오피스 추가기능 DLL(열면 코드 실행)
# 통짜 이미지·가상디스크·설치패키지 — 인터넷 표식을 피해 안을 숨기는 그릇
AT_CONTAINER_EXTS = frozenset(("iso", "img", "vhd", "vhdx", "cab", "dmg",
                               "appx", "msix", "appxbundle", "msixbundle"))
# 안을 들여다볼 수 없는 압축 — 암호 압축이면 백신·검사를 통째로 피한다(암호 RAR·7z 가 대표 배송법). zip 만 목록을 읽음
AT_ARCHIVE_EXTS = frozenset((
    "rar", "7z", "gz", "tgz", "bz2", "tbz", "tbz2", "xz", "txz", "tar",
    "lzh", "lha", "ace", "arj", "z", "zipx"))
# 미끼로 자주 쓰는 '안전해 보이는' 확장자 — 이중 확장자의 앞쪽
AT_DOC_EXTS = frozenset((
    "pdf", "hwp", "hwpx", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv",
    "jpg", "jpeg", "png", "gif", "zip", "rtf"))
# 매크로(숨은 명령)를 품을 수 있는 오피스 형식 — 메일 감염 1순위. '콘텐츠 사용'을 누르면 실행
AT_MACRO_EXTS = frozenset((
    "docm", "dotm", "xlsm", "xltm", "xlam", "xlsb", "pptm", "potm", "ppam", "sldm", "ppsm"))
# 열면 브라우저·뷰어에서 스크립트가 도는 '문서' — HTML 스머글링 등
AT_WEB_EXTS = frozenset(("html", "htm", "xhtml", "shtml", "svg", "mht", "mhtml", "xsl", "xslt"))
# 안에 실행 파일·첨부를 숨겨 보내는 노트 형식
AT_NOTE_EXTS = frozenset(("one", "onepkg"))
# 확장자 → 진짜 파일 머리글(처음 몇 바이트). 겉(확장자)과 속(머리글)이 다르면 변장.
AT_MAGIC = {
    "pdf": (b"%PDF",), "png": (b"\x89PNG",), "jpg": (b"\xff\xd8\xff",), "jpeg": (b"\xff\xd8\xff",),
    "gif": (b"GIF87a", b"GIF89a"),
    "zip": (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"),
    "docx": (b"PK\x03\x04",), "xlsx": (b"PK\x03\x04",), "pptx": (b"PK\x03\x04",), "hwpx": (b"PK\x03\x04",),
    "doc": (b"\xd0\xcf\x11\xe0",), "xls": (b"\xd0\xcf\x11\xe0",), "ppt": (b"\xd0\xcf\x11\xe0",),
    "hwp": (b"\xd0\xcf\x11\xe0",),
}
AT_BIDI = tuple("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")   # 글자 방향을 뒤집는 특수문자
AT_DEFAULTS = {
    "enabled": False,
    "every_seconds": 15,       # 다운로드는 빨리 봐야 '열기 전'을 잡는다
    "watch_dirs": [],          # 메일 첨부가 떨어지는 폴더(다운로드 · 바탕화면 등)
    "max_bytes": 20_000_000,   # 이보다 큰 파일은 머리글만(압축 속은 안 봄)
    "zip_members": 400,        # 압축 안을 이만큼까지만 본다(이름만 읽음, 풀지 않음)
    "cooldown_minutes": 60,    # 같은 파일은 이 시간 안에 다시 안 알림
    "state_dir": "",
    "quarantine": False,       # 🔴 위험 첨부를 '격리함'으로 자동 이동(삭제 아님)할지 — 기본 꺼짐
    "quarantine_dir": "",      # 격리함 폴더(비우면 state_dir\격리함). 감시 폴더와 달라야 함
}


def attach_settings(raw=None):
    s = dict(AT_DEFAULTS)
    s.update(raw if isinstance(raw, dict) else (_ATTACH or {}))
    errs = []
    for k, lo in (("every_seconds", 5), ("max_bytes", 1000), ("zip_members", 1), ("cooldown_minutes", 0)):
        try:
            s[k] = max(lo, int(s[k]))
        except (TypeError, ValueError):
            errs.append(f"{k} 는 숫자여야 함")
    v = s.get("watch_dirs") or []
    if isinstance(v, str):
        v = [v]
    if not isinstance(v, list) or not all(isinstance(x, str) and x.strip() for x in v):
        errs.append("watch_dirs 는 폴더 경로 목록이어야 함")
        v = []
    s["watch_dirs"] = [os.path.abspath(x.strip()) for x in v]
    if s.get("enabled") and not s["watch_dirs"]:
        errs.append("watch_dirs 가 비어 있음")
    s["state_dir"] = str(s.get("state_dir") or "").strip() or os.path.dirname(os.path.abspath(__file__))
    s["quarantine"] = bool(s.get("quarantine"))
    s["quarantine_dir"] = os.path.abspath(str(s.get("quarantine_dir") or "").strip()
                                          or os.path.join(s["state_dir"], "격리함"))
    if s["quarantine"] and s["quarantine_dir"] in s["watch_dirs"]:
        errs.append("quarantine_dir 가 감시 폴더와 같음 — 격리한 파일을 또 검사하게 됨(다른 폴더로)")
    return s, errs


def _at_exts(name):
    """파일 이름 → 소문자 확장자 목록(앞부분부터). 'a.pdf.lnk' → ['pdf','lnk'].
    윈도우는 이름 끝의 공백·점을 떼고 실행하므로('a.exe '→a.exe) 여기서도 떼어 같은 눈으로 본다."""
    name = name.rstrip(" .")
    return [p.strip() for p in name.lower().split(".")[1:] if p.strip()]


def m2_inspect(path, read_bytes=True, max_bytes=20_000_000, zip_members=400):
    """파일 하나를 '열지 않고' 검사 → [(등급, 종류, 설명)]. 비었으면 멀쩡해 보인다는 뜻.
    등급: alert=🔴 변장이 뚜렷, watch=🟠 수상(확인 권장)."""
    name = os.path.basename(path)
    low = name.lower()
    exts = _at_exts(name)
    ext = exts[-1] if exts else ""
    out = []
    # 1) 글자 방향을 뒤집는 특수문자 — 'fdp.exe' 를 'exe.pdf' 처럼 보이게 함
    if any(c in name for c in AT_BIDI):
        out.append(("alert", "rlo", f"파일 이름에 글자를 뒤집는 숨은 문자가 있음(확장자 속임) — {_clip(name, 60)}"))
    # 2) 확장자 앞 공백 밀어내기 — 'invoice            .exe'
    if re.search(r"\s{12,}\.", name) and ext in AT_EXEC_EXTS:
        out.append(("alert", "pad", f"확장자 앞에 긴 공백으로 진짜 확장자를 가림 — {_clip(name, 60)}"))
    # 3) 이중 확장자 — 앞은 문서, 끝은 실행/그릇
    decoy = [e for e in exts[:-1] if e in AT_DOC_EXTS]
    if ext in (AT_EXEC_EXTS | AT_CONTAINER_EXTS) and decoy:
        out.append(("alert", "double_ext",
                    f"이중 확장자: '{decoy[-1]}' 문서인 척하지만 실제는 '.{ext}'({'실행 파일' if ext in AT_EXEC_EXTS else '통짜 그릇'}) — {_clip(name, 60)}"))
    # 4) 위험한 진짜 확장자(이중이 아니어도)
    elif ext in AT_EXEC_EXTS:
        out.append(("alert", "exec_ext", f"문서가 아니라 실행·스크립트 파일(.{ext}) — {_clip(name, 60)}"))
    elif ext in AT_CONTAINER_EXTS:
        out.append(("watch", "container", f"통짜 그릇 파일(.{ext}) — 안을 숨겨 백신·인터넷 표식을 피할 수 있음 — {_clip(name, 60)}"))
    elif ext in AT_MACRO_EXTS:
        out.append(("watch", "macro", f"매크로를 품을 수 있는 문서(.{ext}) — '콘텐츠 사용'을 누르면 숨은 명령이 실행됨 — {_clip(name, 60)}"))
    elif ext in AT_WEB_EXTS:
        out.append(("watch", "web", f"열면 스크립트가 도는 웹 문서(.{ext}) — 첨부로 온 것은 HTML 스머글링일 수 있음 — {_clip(name, 60)}"))
    elif ext in AT_NOTE_EXTS:
        out.append(("watch", "note", f"노트 형식(.{ext}) — 안에 실행 파일을 숨겨 보내는 수법에 쓰임 — {_clip(name, 60)}"))
    elif ext in AT_ARCHIVE_EXTS:
        out.append(("watch", "archive", f"압축 파일(.{ext}) — 안을 들여다볼 수 없음(암호 압축이면 백신·검사를 통째로 피함). 보낸 사람 확인 뒤 여세요 — {_clip(name, 60)}"))
    # 5) 겉과 속 비교(머리글) + 6) 압축 속 들여다보기
    if read_bytes:
        try:
            size = os.path.getsize(path)
            with open(path, "rb") as f:
                head = f.read(8)
        except OSError:
            return out
        if head[:2] == b"MZ" and ext not in AT_EXEC_EXTS:
            out.append(("alert", "mz", f"속은 윈도우 실행 파일(MZ)인데 이름은 '.{ext or '?'}' — {_clip(name, 60)}"))
        elif ext in AT_MAGIC and head and not any(head.startswith(m) for m in AT_MAGIC[ext]):
            out.append(("watch", "magic", f"'.{ext}' 라면서 속 머리글이 다름(그 종류 문서가 아님) — {_clip(name, 60)}"))
        if ext == "zip" and size <= max_bytes:
            out += _m2_zip(path, zip_members)
    return out


def _m2_zip(path, limit):
    """압축을 풀지 않고 '목록만' 읽어 속을 본다 → [(등급, 종류, 설명)]."""
    import zipfile
    try:
        with zipfile.ZipFile(path) as z:
            infos = z.infolist()[:limit]
    except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError):
        return [("watch", "zip_bad", f"압축을 읽지 못함(깨졌거나 특이한 형식) — {_clip(os.path.basename(path), 60)}")]
    out = []
    if any(i.flag_bits & 0x1 for i in infos):
        out.append(("watch", "zip_pw", f"비밀번호 걸린 압축 — 백신이 속을 못 봄(본문에 비번을 적어 보내는 수법) — {_clip(os.path.basename(path), 60)}"))
    def _last(fn):
        x = _at_exts(os.path.basename(fn))
        return x[-1] if x else ""
    bad = [i.filename for i in infos if _last(i.filename) in AT_EXEC_EXTS]
    if bad:
        out.append(("alert", "zip_exec", f"압축 속에 실행·스크립트 파일 {len(bad)}개 — 예: {_clip(os.path.basename(bad[0]), 50)}"))
    mac = [i.filename for i in infos if _last(i.filename) in AT_MACRO_EXTS]
    if mac:
        out.append(("watch", "zip_macro", f"압축 속에 매크로 문서 {len(mac)}개 — 예: {_clip(os.path.basename(mac[0]), 50)}"))
    nested = [i.filename for i in infos if _last(i.filename) in (AT_ARCHIVE_EXTS | AT_CONTAINER_EXTS | {"zip"})]
    if nested:
        out.append(("watch", "zip_nested", f"압축 속에 또 다른 압축·그릇 {len(nested)}개 — 그 안은 더 못 봄(여기 숨겨 검사를 피할 수 있음) — 예: {_clip(os.path.basename(nested[0]), 50)}"))
    return out


def load_attach_state(folder):
    try:
        with open(os.path.join(folder, _AT_STATE), encoding="utf-8") as f:
            st = json.load(f)
        return st if isinstance(st, dict) else {}
    except (OSError, ValueError):
        return {}


def save_attach_state(folder, st):
    tmp = os.path.join(folder, _AT_STATE + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, ensure_ascii=False, indent=1)
    os.replace(tmp, os.path.join(folder, _AT_STATE))


def fmt_attach_msg(items, host=""):
    red = any(lv == "alert" for lv, _k, _d in items)
    head = "🔴 위험한 첨부로 보임 — 열지 마세요" if red else "🟠 확인이 필요한 첨부"
    body = [f"· {d}" for _lv, _k, d in items[:12]] + ([f"· … {len(items) - 12}건 더"] if len(items) > 12 else [])
    tail = (["", "열기 전입니다. 보낸 사람에게 전화로 확인 전까지 열지 말고, 관리자에게 알려 주세요."] if red
            else ["", "예상한 첨부가 맞는지 보낸 사람에게 확인하세요."])
    return "\n".join([f"[{_BRAND}] {head}" + (f" — {host}" if host else "")] + body + tail)


def _quarantine_file(path, qdir):
    """위험 첨부를 격리함으로 '이동'(삭제 아님)하고 읽기전용으로 잠근다 → (성공?, 간 곳 또는 사유).
    이름이 겹치면 덮어쓰지 않고 뒤에 번호를 붙인다. 지우는 게 아니라 옮기는 것이라 오탐이어도 되찾을 수 있다."""
    try:
        os.makedirs(qdir, exist_ok=True)
        base = os.path.basename(path)
        dest = os.path.join(qdir, base)
        n = 1
        while os.path.exists(dest):
            dest = os.path.join(qdir, f"{base}.{n}")
            n += 1
        shutil.move(path, dest)
        _set_readonly(dest, True)
        return True, dest
    except OSError as e:
        return False, type(e).__name__


class AttachWatch:
    """첨부 폴더를 기억해 두고 새로 생긴 파일만 검사한다. 첫 회는 기준만 잡고 조용(이미 있던 건 안 알림)."""

    def __init__(self, s, send=None, inspect=m2_inspect):
        self.s, self.inspect = s, inspect
        self.send = send or (lambda text: send_notification(text) if notify_channels() else {})
        self.seen = {}        # 폴더 → 본 파일 상대경로 집합

    def tick(self, now=None):
        s, now = self.s, now or datetime.now()
        st = load_attach_state(s["state_dir"])
        cool = st.get("cooldown") or {}
        fresh, problems = [], []
        for d in s["watch_dirs"]:
            if s.get("quarantine") and os.path.abspath(d) == s.get("quarantine_dir"):
                continue                          # 격리함 자체는 검사하지 않는다(무한 재검사 방지)
            snap, _trunc, err = rw_scan(d, 50000)
            if err:
                problems.append(f"첨부 검문 {d}: {err}")
                continue
            base = self.seen.get(d)
            if base is None:
                self.seen[d] = set(snap)
                continue
            for rel in sorted(k for k in snap if k not in base):
                p = os.path.join(d, rel)
                file_alert = False
                for lv, kind, desc in self.inspect(p, max_bytes=s["max_bytes"], zip_members=s["zip_members"]):
                    key = rel + "|" + kind
                    last = cool.get(key)
                    if last and now - datetime.fromisoformat(last) < timedelta(minutes=s["cooldown_minutes"]):
                        continue
                    cool[key] = now.strftime("%Y-%m-%dT%H:%M:%S")
                    fresh.append((lv, kind, desc))
                    if lv == "alert":
                        file_alert = True
                if file_alert and s.get("quarantine") and os.path.exists(p):   # 🔴 면 격리함으로 이동(삭제 아님)
                    ok, where = _quarantine_file(p, s["quarantine_dir"])
                    fresh.append(("alert", "quarantine",
                                  f"위 파일을 격리함으로 옮겼습니다 → {s['quarantine_dir']}" if ok
                                  else f"격리 실패({where}) — 파일은 그대로 있으니 열지 마세요: {rel}"))
            self.seen[d] = set(snap)
        if fresh:
            host = (os.environ.get("COMPUTERNAME") or "").strip()
            self.send(fmt_attach_msg(fresh, host))
        st["cooldown"] = {k: v for k, v in cool.items() if now - datetime.fromisoformat(v) < timedelta(days=2)}
        st["last_tick"] = now.strftime("%Y-%m-%d %H:%M:%S")
        save_attach_state(s["state_dir"], st)
        return fresh, " · ".join(problems[:3])


# ── [M3] 프로세스 감시 — 문서·메일이 PowerShell 을 띄우면 경보 ────────────────────
# 워드·엑셀·아웃룩·브라우저·압축 프로그램이 PowerShell·cmd·스크립트 호스트를 '자식'으로 띄우는 것은
# 정상 업무에선 드물고, 매크로·첨부 감염의 전형적 첫 동작이다. 윈도우 보안 로그(4688)를 읽어 그 조합만 알린다.
# ※ 4688 '프로세스 만들기 감사'(+ 명령줄 기록)는 서버/그룹정책 설정이 필요 → 켜기는 대표님 승인. 코드는 설정만 되면 동작.
_PROC_LOG = "Security"
_PROC_STATE = "infoguard-proc.json"
PROC_PARENTS = frozenset((      # 첨부·문서·메일·브라우저·압축 — 여기서 쉘이 나오면 수상
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "onenotem.exe",
    "hwp.exe", "hwpx.exe", "acrord32.exe", "acrobat.exe", "thunderbird.exe",
    "chrome.exe", "msedge.exe", "firefox.exe", "whale.exe", "7zfm.exe", "winrar.exe", "bandizip.exe",
    "alzip.exe", "explorer.exe", "wscript.exe", "cscript.exe", "mshta.exe"))
PROC_CHILDREN = frozenset((     # 공격이 즐겨 쓰는 쉘·스크립트·내려받기·지속성 도구(LOLBin 포함)
    "powershell.exe", "powershell_ise.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "bitsadmin.exe", "certutil.exe", "curl.exe",
    "wmic.exe", "msbuild.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "cmstp.exe",
    "msiexec.exe", "msdt.exe", "schtasks.exe", "forfiles.exe", "pcalua.exe", "hh.exe",
    "scriptrunner.exe", "odbcconf.exe", "mavinject.exe", "bash.exe", "wsl.exe", "sdbinst.exe",
    "wmic.exe"))
# ※ vssadmin·wbadmin·bcdedit·cipher 는 '조회'처럼 멀쩡한 쓰임이 있어 여기(단순 실행 경보)서 뺐다.
#    이들의 '삭제·끄기' 같은 위험한 명령은 아래 PROC_DESTROY 가 부모와 무관하게 명령줄로 잡는다(오탐 없이).
# 복구 수단(섀도 복사본 · 백업 · 부팅복구)을 지우는 명령 — 랜섬웨어가 암호화 직전에 하는 전형 동작.
# 부모가 무엇이든(자기 악성 프로그램이 직접 실행해도) 명령줄 낱말로 잡는다. 명령줄 기록(감사)이 켜져 있어야 함.
PROC_DESTROY = {
    "vssadmin.exe": ("delete shadows", "delete shadowstorage", "resize shadowstorage"),
    "wbadmin.exe": ("delete catalog", "delete systemstatebackup", "delete backup"),
    "bcdedit.exe": ("recoveryenabled no", "bootstatuspolicy ignoreallfailures"),
    "wmic.exe": ("shadowcopy delete",),
    "cipher.exe": ("/w",),
}
# 명령줄에 그대로 나타나는 '복구 수단 파괴' 자취 — 자식 프로그램이 무엇이든(powershell·pwsh·cmd·직접 실행) 잡는다.
# 파일리스(powershell 가 네이티브 도구를 안 쓰고 WMI 로 섀도를 지움) 대비. 오탐을 막으려 '삭제'를 분명히 뜻하는 특정 낱말만.
PROC_DESTROY_CMD = (
    ("섀도 복사본 삭제", ("delete shadows", "delete shadowstorage", "resize shadowstorage", "shadowcopy delete")),
    ("백업 삭제", ("delete catalog", "delete systemstatebackup", "delete backup")),
    ("부팅 복구 끄기", ("recoveryenabled no", "bootstatuspolicy ignoreallfailures")),
    ("USN 변경기록 삭제", ("usn deletejournal",)),
)
PROC_DEFAULTS = {"enabled": False, "every_seconds": 60, "state_dir": "",
                 "on_catch": "alert"}   # 수상한 프로세스를 잡으면: "alert"(경보만·기본) · "suspend"(일시정지) · "kill"(종료)
_PROC_ONCATCH_OK = ("alert", "suspend", "kill")


def proc_settings(raw=None):
    s = dict(PROC_DEFAULTS)
    s.update(raw if isinstance(raw, dict) else (_PROC or {}))
    errs = []
    try:
        s["every_seconds"] = max(10, int(s["every_seconds"]))
    except (TypeError, ValueError):
        errs.append("every_seconds 는 숫자여야 함")
    s["state_dir"] = str(s.get("state_dir") or "").strip() or os.path.dirname(os.path.abspath(__file__))
    s["on_catch"] = s.get("on_catch") if s.get("on_catch") in _PROC_ONCATCH_OK else "alert"
    return s, errs


def _proc_pid(ev):
    """4688 의 NewProcessId(보통 16진 '0x..') → 정수 PID(없거나 이상하면 None)."""
    raw = str((ev.get("data") or {}).get("NewProcessId") or "").strip()
    try:
        return int(raw, 16) if raw.lower().startswith("0x") else int(raw)
    except (ValueError, TypeError):
        return None


def _stop_pid(pid, mode="suspend"):
    """실행 중인 프로세스를 일시정지(suspend) 또는 종료(kill) → (성공?, 짧은 설명). 윈도우 전용(ctypes·표준 라이브러리).
    ⚠ 한계: 보안 로그를 '주기로' 읽어 반응하므로, 순식간에 끝나는 명령(섀도 삭제 등)은 이미 사라진 뒤일 수 있다
       ('이미 끝남'으로 조용히 넘어감). 오래 도는 암호화 프로그램처럼 살아 있는 동안엔 멈출 수 있다."""
    if os.name != "nt" or not pid:
        return False, ""
    try:
        import ctypes
        PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE = 0x0800, 0x0001
        k32 = ctypes.windll.kernel32
        h = k32.OpenProcess(PROCESS_SUSPEND_RESUME if mode == "suspend" else PROCESS_TERMINATE, False, int(pid))
        if not h:
            return False, "이미 끝났거나 권한 없음"
        try:
            if mode == "suspend":
                ok = ctypes.windll.ntdll.NtSuspendProcess(h) == 0
            else:
                ok = bool(k32.TerminateProcess(h, 1))
        finally:
            k32.CloseHandle(h)
        return (True, "일시정지함" if mode == "suspend" else "종료함") if ok else (False, "멈추기 실패")
    except Exception:  # noqa: BLE001 — 무슨 일이 있어도 감시 자체는 멈추지 않는다
        return False, "멈추기 시도 중 오류"


def proc_query(after_id=None, runner=_def_run, max_events=400, since_hours=None):
    """보안 로그에서 프로세스 만들기(4688)만 읽는다 → (사건[오래된 것 먼저], 오류글자). parse_def_events 를 함께 씀."""
    cond = "EventID=4688"
    if after_id is not None:
        cond += f" and EventRecordID>{int(after_id)}"
    if since_hours is not None:
        cond += f" and TimeCreated[timediff(@SystemTime) <= {int(since_hours) * 3600000}]"
    rc, out, err = runner(["wevtutil", "qe", _PROC_LOG, f"/q:*[System[{cond}]]", "/f:xml",
                           "/rd:true", f"/c:{int(max_events)}"])
    if rc != 0:
        return [], (err or out or f"wevtutil 종료코드 {rc}").strip()[:300]
    return sorted(parse_def_events(out), key=lambda e: e["rid"]), ""


def proc_latest_id(runner=_def_run):
    rc, out, err = runner(["wevtutil", "qe", _PROC_LOG, "/q:*[System[EventID=4688]]", "/f:xml", "/rd:true", "/c:1"])
    if rc != 0:
        return None, (err or out or f"wevtutil 종료코드 {rc}").strip()[:300]
    evs = parse_def_events(out)
    return (evs[0]["rid"] if evs else 0), ""


def _proc_destroy_hit(cmd_l):
    """명령줄(소문자)에서 '복구 수단 파괴' 자취를 찾는다 → 설명 or ''. 자식 프로그램과 무관(파일리스까지).
    섀도 삭제는 WMI(Win32_Shadowcopy)로도 하므로 '삭제·제거' 동사와 함께일 때만 본다('조회'는 조용)."""
    for label, needles in PROC_DESTROY_CMD:
        if any(n in cmd_l for n in needles):
            return label
    if "win32_shadowcopy" in cmd_l and any(v in cmd_l for v in ("delete", "remove", ".delete(")):
        return "섀도 복사본 삭제(WMI·파일리스)"
    return ""


def proc_describe(ev):
    """4688 하나 → (등급, 한 줄). 수상한 부모→자식 조합이면 alert, 아니면 ('','')."""
    d = ev.get("data") or {}
    child = os.path.basename((d.get("NewProcessName") or "")).lower()
    parent = os.path.basename((d.get("ParentProcessName") or d.get("ProcessName") or "")).lower()
    cmd_l = (d.get("CommandLine") or "").lower()
    # (A) 명령줄 자취로 — 자식이 powershell·cmd 든 직접 실행이든 잡는다(파일리스 대비)
    destroy = _proc_destroy_hit(cmd_l)
    # (B) cipher /w 처럼 명령줄만으론 흔한 건 자식 exe 로 못박아 본다
    if not destroy and child in PROC_DESTROY and any(w in cmd_l for w in PROC_DESTROY[child]):
        destroy = "복구 수단 파괴 시도"
    if destroy:
        t = ev.get("at", "")[11:16]
        who = (d.get("SubjectUserName") or "").strip()
        line = f"{t} {destroy}(랜섬웨어 전형): {parent or '?'} → {child or '?'}" + (f" (사용자 {who})" if who and who.lower() != "-" else "")
        return "alert", _clip(line + f" — {_clip((d.get('CommandLine') or '').strip(), 120)}", 300)
    if parent in PROC_PARENTS and child in PROC_CHILDREN:
        t = ev.get("at", "")[11:16]
        who = (d.get("SubjectUserName") or "").strip()
        cmd = _clip((d.get("CommandLine") or "").strip(), 120)
        line = f"{t} {parent} 가 {child} 를 띄움" + (f" (사용자 {who})" if who and who.lower() != "-" else "")
        if cmd:
            line += f" — {cmd}"
        return "alert", _clip(line, 300)
    return "", ""


def load_proc_state(folder):
    try:
        with open(os.path.join(folder, _PROC_STATE), encoding="utf-8") as f:
            st = json.load(f)
        return st if isinstance(st, dict) else {}
    except (OSError, ValueError):
        return {}


def save_proc_state(folder, st):
    tmp = os.path.join(folder, _PROC_STATE + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, ensure_ascii=False, indent=1)
    os.replace(tmp, os.path.join(folder, _PROC_STATE))


def proc_poll(state, runner=_def_run, now=None, responder=None):
    """한 번 읽기 → (알릴 줄들, 새 상태). 첫 실행은 책갈피만 꽂고 옛 기록은 안 알림.
    responder(ev) 가 있으면 수상한 프로세스마다 불러(일시정지·종료 등) 돌아온 짧은 설명을 경보 줄 뒤에 붙인다."""
    now = now or datetime.now()
    st = dict(state or {})
    st["last_poll"] = now.strftime("%Y-%m-%d %H:%M:%S")
    if st.get("bookmark") is None:
        rid, err = proc_latest_id(runner)
        st["error"] = err
        if rid is not None:
            st["bookmark"] = rid
        return [], st
    evs, err = proc_query(st["bookmark"], runner)
    st["error"] = err
    alerts = []
    for ev in evs:
        lv, line = proc_describe(ev)
        if lv == "alert":
            if responder:
                note = responder(ev)
                if note:
                    line += f" → {note}"
            alerts.append(line)
        st["bookmark"] = max(st.get("bookmark") or 0, ev["rid"])
    if evs:
        st["bookmark"] = max(st.get("bookmark") or 0, evs[-1]["rid"])
    return alerts, st


def fmt_proc_msg(lines, host=""):
    body = [f"· {ln}" for ln in lines[:12]] + ([f"· … {len(lines) - 12}건 더"] if len(lines) > 12 else [])
    tail = ["", "문서·메일·브라우저가 PowerShell·cmd 를 띄우는 것은 매크로·첨부 감염의 전형입니다. 해당 PC 를 바로 확인하세요."]
    return "\n".join([f"[{_BRAND}] 🔴 수상한 프로그램 실행 {len(lines)}건" + (f" — {host}" if host else "")] + body + tail)


def proc_problem(st):
    if st.get("error"):
        return "프로세스 감시 기록을 못 읽음: " + _clip(st["error"], 100)
    return ""


def _make_proc_responder(s, stop=_stop_pid):
    """설정 on_catch 가 suspend·kill 이면 '그 프로세스를 멈추는' 콜백을 만든다(alert 면 None = 경보만)."""
    mode = s.get("on_catch", "alert")
    if mode not in ("suspend", "kill"):
        return None

    def respond(ev):
        pid = _proc_pid(ev)
        if not pid:
            return ""
        ok, note = stop(pid, mode)
        return ("🧊 " if mode == "suspend" else "⛔ ") + note if note else ""
    return respond


def proc_check_once(s, runner=_def_run, send=None):
    send = send or (lambda text: send_notification(text) if notify_channels() else {})
    st = load_proc_state(s["state_dir"])
    alerts, st = proc_poll(st, runner, responder=_make_proc_responder(s))
    if alerts:
        host = (st.get("host") or os.environ.get("COMPUTERNAME") or "").strip()
        send(fmt_proc_msg(alerts, host))
    save_proc_state(s["state_dir"], st)
    return alerts, st



def build_dashboard_payload(results, dist, timeline=None):
    """탐지 결과(dict) → 화면이 읽을 JSON-안전 자료. '자료/보여주기 분리' 원칙 그대로.

    datetime 은 그대로는 JSON 이 못 되므로 문자열(_iso)로 바꾼다.
    timeline(개별 공격 시간 순 목록)은 바깥에서 만들어(로그 또는 DB) 넘겨준다.
    """
    alerts = [r for r in results if r["level"] == "alert"]
    watches = [r for r in results if r["level"] == "watch"]
    rows = []
    for r in results:
        rows.append({
            "ip": r["ip"], "score": r["score"], "level": r["level"],
            "distinct_paths": r["distinct_paths"], "nf": r["nf"],
            "auth": r["auth"], "probes": r["probes"], "tool": r["tool"],
            "rate": r["rate"], "reasons": r["reasons"], "reqs": r.get("reqs", 0),
            "first": _iso(r["first"]), "last": _iso(r["last"]),
            "time": r["last"].strftime("%H:%M:%S") if r["last"] else "—",
        })
    # Top 패널 (GoAccess 식) — 한눈에 '누가·어디를' 가장 많이 노렸는지.
    top_ips = sorted(
        ({"ip": r["ip"], "count": r.get("reqs") or (r["nf"] + r["auth"] + r["probes"]),
          "level": r["level"], "score": r["score"]} for r in rows),
        key=lambda x: (x["count"], x["score"]), reverse=True)[:6]
    top_paths = [{"path": p, "count": c}
                 for p, c in Counter(t["path"] for t in (timeline or [])).most_common(6)]
    return {
        "generated": datetime.now().strftime("%H:%M:%S"),
        "ip_count": len(results),                 # 공격 의심 IP 수
        "alert_count": len(alerts),               # 위험(경보)
        "watch_count": len(watches),              # 경고(관찰)
        # '공격 요청(건)' = 탐지된 공격자 IP 들이 보낸 요청 수(reqs).
        # 상태코드와 무관 — 리다이렉트(307) 서버에서도 실제 공격량이 숫자로 잡힌다.
        # (reqs 는 _SKIP·신뢰 IP 를 뺀 수라, 소음은 세지 않고 한 요청을 한 번만 센다.)
        "attempt_count": sum(r["reqs"] for r in results),
        "alerts": rows,
        "dist": dist,
        "timeline": timeline or [],   # 개별 공격 시간 순(최근 먼저) — 바깥에서 만들어 넘김
        "top_ips": top_ips,           # 가장 많이 공격한 IP (Top 6)
        "top_paths": top_paths,       # 가장 많이 노린 경로 (Top 6)
    }


# 상황판 화면 — 순수 HTML/CSS/JS 한 장(외부 라이브러리 0). 자료는 /api/alerts 로 받아온다.
_DASHBOARD_HTML = """<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__LS_BRAND__ 실시간 침입 감시</title>
<style>
  :root {
    color-scheme: dark;
    --bg:#0d1117; --panel:#161b22; --inset:#0d1117; --codebg:#010409;
    --border:#222b36; --border2:#30363d; --rowline:#1c232c;
    --text:#e6edf3; --muted:#8b949e; --faint:#6e7681;
    --hover:#1c2330; --stripe:#12171e; --accent:#58a6ff; --mono:#adbac7;
    --dist-bg:#1b1120; --dist-bd:#3d2340; --dist-fg:#e6b3ff;
    --danger:#f85149; --warn:#d29922; --green:#2ea043;
    --bdg-d-bg:#3d1518; --bdg-d-fg:#ff7b72; --bdg-w-bg:#3a2d10; --bdg-w-fg:#e3b341;
    --disc-bg:#1b1813; --disc-bd:#3a2d10; --disc-fg:#e3b341;
    --cmd-fg:#7ee787; --btn-bg:#21262d; --btn-fg:#c9d1d9; --overlay:rgba(0,0,0,.6);
  }
  :root[data-theme="light"] {
    color-scheme: light;
    --bg:#ffffff; --panel:#f6f8fa; --inset:#f6f8fa; --codebg:#f6f8fa;
    --border:#d0d7de; --border2:#d0d7de; --rowline:#eaeef2;
    --text:#1f2328; --muted:#656d76; --faint:#8c959f;
    --hover:#eaf2ff; --stripe:#f6f8fa; --accent:#0969da; --mono:#424a53;
    --dist-bg:#faf2ff; --dist-bd:#e5c8ff; --dist-fg:#8250df;
    --danger:#cf222e; --warn:#9a6700; --green:#1a7f37;
    --bdg-d-bg:#ffe3e1; --bdg-d-fg:#cf222e; --bdg-w-bg:#fff3cd; --bdg-w-fg:#7a5900;
    --disc-bg:#fff8e6; --disc-bd:#f0d98c; --disc-fg:#7a5900;
    --cmd-fg:#116329; --btn-bg:#eaeef2; --btn-fg:#24292f; --overlay:rgba(27,31,36,.35);
  }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--bg); color:var(--text);
         font-family:"Segoe UI",system-ui,sans-serif; }
  header { padding:16px 20px; border-bottom:1px solid var(--border);
           display:flex; align-items:center; justify-content:space-between; }
  header h1 { font-size:18px; margin:0; font-weight:600; display:flex; align-items:center; gap:10px; }
  .brand-emoji { font-size:20px; }
  .brand-logo-img { height:30px; background:#fff; border-radius:7px; padding:3px 8px;
                    box-shadow:0 0 0 1px rgba(0,0,0,.08); flex:none; }
  .hr { display:flex; align-items:center; gap:14px; }
  .tbtn { background:var(--btn-bg); color:var(--btn-fg); border:1px solid var(--border2);
          border-radius:6px; padding:5px 11px; font-size:12px; cursor:pointer; }
  .tbtn:hover { border-color:var(--accent); }
  .tbtn.rec { border-color:var(--danger); color:var(--danger); }
  .rbn { background:var(--danger); color:#fff; border-radius:9px; padding:0 6px; font-size:11px; font-weight:700; margin-left:2px; }
  #status { font-size:12px; color:var(--muted); }
  .dot { display:inline-block; width:8px; height:8px; border-radius:50%;
         background:var(--green); margin-right:6px; vertical-align:middle; animation:pulse 2s infinite; }
  @keyframes pulse { 0%{ box-shadow:0 0 0 0 rgba(46,160,67,.5); }
                     70%{ box-shadow:0 0 0 5px rgba(46,160,67,0); }
                     100%{ box-shadow:0 0 0 0 rgba(46,160,67,0); } }
  .tiles { display:grid; grid-template-columns:repeat(4,1fr); gap:12px; padding:14px 20px; }
  @media (max-width:640px){ .tiles{ grid-template-columns:repeat(2,1fr); } }
  .tile { background:var(--panel); border:1px solid var(--border); border-top:3px solid var(--border2);
          border-radius:10px; padding:15px 16px; }
  .tile.danger { border-top-color:var(--danger); }
  .tile.warn { border-top-color:var(--warn); }
  .tile .n { font-size:32px; font-weight:700; line-height:1; font-variant-numeric:tabular-nums; }
  .tile .l { font-size:12px; color:var(--muted); margin-top:8px; letter-spacing:.02em; }
  .tile .bs { font-size:11px; color:var(--faint); margin-top:5px; font-variant-numeric:tabular-nums; }
  .tile.danger .n { color:var(--danger); }
  .tile.warn .n { color:var(--warn); }
  .tile.clk { cursor:pointer; transition:border-color .15s, transform .15s; }
  .tile.clk:hover { border-color:var(--accent); transform:translateY(-1px); }
  .tile .more { float:right; color:var(--faint); font-size:11px; }
  .tile.clk:hover .more { color:var(--accent); }
  /* IP 목록 · 조치 기록 화면 (상세창 재사용) */
  .modal.wide { max-width:1040px; }
  .ltab { width:100%; border-collapse:collapse; font-size:13.5px; }
  .ltab th { text-align:left; color:var(--muted); font-weight:500; font-size:12px;
             padding:8px 10px; border-bottom:1px solid var(--border2); white-space:nowrap; }
  .ltab td { padding:9px 10px; border-bottom:1px solid var(--rowline); vertical-align:top; }
  .ltab tbody tr:nth-child(even) td { background:var(--stripe); }
  .ltab .mono { font-family:ui-monospace,Consolas,monospace; }
  .ltab .why { color:var(--muted); font-size:12.5px; }
  .ltab .det { color:var(--faint); font-size:12px; max-width:320px; word-break:break-all; }
  .lbtn { background:var(--btn-bg); color:var(--btn-fg); border:1px solid var(--border2);
          border-radius:7px; padding:3px 9px; font-size:12px; cursor:pointer; white-space:nowrap; }
  .lbtn:hover { border-color:var(--accent); }
  .lv { padding:2px 9px; border-radius:20px; font-size:11.5px; font-weight:600; white-space:nowrap; }
  .lv.alert, .lv.failed { background:var(--bdg-d-bg); color:var(--bdg-d-fg); }
  .lv.watch, .lv.refused { background:var(--bdg-w-bg); color:var(--bdg-w-fg); }
  .lv.ok { background:rgba(46,160,67,.15); color:var(--green); }
  .lv.na { background:var(--btn-bg); color:var(--muted); }
  .hsec { font-size:13px; font-weight:600; color:var(--muted); margin:18px 0 8px;
          display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
  .hsec:first-child { margin-top:0; }
  .hsec .cnt { color:var(--faint); font-weight:400; }
  .hfil { display:flex; gap:6px; flex-wrap:wrap; margin-left:auto; }
  .hempty { color:var(--faint); font-size:13px; padding:10px 2px; }
  .hscroll { max-height:46vh; overflow:auto; border:1px solid var(--border); border-radius:8px; }
  #dist { padding:0 20px; }
  #dist .d { background:var(--dist-bg); border:1px solid var(--dist-bd); color:var(--dist-fg);
             border-radius:8px; padding:9px 12px; margin:8px 0 0; font-size:13px; }
  .wrap { padding:8px 20px 28px; }
  h2 { font-size:12px; color:var(--faint); font-weight:600; letter-spacing:.04em;
       text-transform:uppercase; margin:18px 4px 10px; }
  h2 .h2sub { font-weight:400; letter-spacing:0; margin-left:8px; opacity:.85; }
  table { width:100%; border-collapse:collapse; font-size:14px; }
  th,td { text-align:left; padding:11px 12px; border-bottom:1px solid var(--rowline); }
  th { color:var(--muted); font-weight:500; font-size:12px; }
  tbody tr:nth-child(even) td { background:var(--stripe); }      /* 줄무늬로 행 구분 */
  tr.alert td:first-child { border-left:3px solid var(--danger); }
  tr.watch td:first-child { border-left:3px solid var(--warn); }
  .ip { font-family:ui-monospace,Consolas,monospace; }
  .path { font-family:ui-monospace,Consolas,monospace; color:var(--mono); font-size:13px; word-break:break-all; }
  td.st { color:var(--muted); }
  .badge { padding:2px 10px; border-radius:20px; font-size:12px; font-weight:600;
           white-space:nowrap; }
  .badge.alert { background:var(--bdg-d-bg); color:var(--bdg-d-fg); }
  .badge.watch { background:var(--bdg-w-bg); color:var(--bdg-w-fg); }
  .empty { padding:44px; text-align:center; color:var(--faint); }
  footer { padding:0 20px 24px; color:var(--faint); font-size:12px; }
  tr.clk { cursor:pointer; }
  tr.clk:hover td { background:var(--hover); }                   /* 마우스 올린 행 강조 */
  /* 상세창(모달) */
  #overlay { position:fixed; inset:0; background:var(--overlay); display:none;
             align-items:flex-start; justify-content:center; padding:28px 16px; z-index:50; }
  #overlay.on { display:flex; }
  .modal { background:var(--panel); border:1px solid var(--border2); border-radius:14px;
           max-width:820px; width:100%; max-height:90vh; overflow:auto; }
  .modal .mh { padding:18px 26px; border-bottom:1px solid var(--border);
               display:flex; align-items:center; justify-content:space-between; position:sticky; top:0;
               background:var(--panel); z-index:1; }
  .modal .mh h3 { margin:0; font-size:19px; }
  .modal .mx { cursor:pointer; color:var(--muted); font-size:22px; background:none; border:none; }
  .modal .mb { padding:22px 26px 26px; }
  .kv { display:grid; grid-template-columns:108px 1fr; column-gap:22px; font-size:14px; margin-bottom:18px; }
  .kv .k, .kv .v { padding:10px 0; border-bottom:1px solid var(--rowline); }   /* 줄마다 구분선 */
  .kv > div:nth-last-child(-n+2) { border-bottom:none; }                        /* 마지막 줄은 선 없음 */
  .kv .k { color:var(--muted); }
  .kv .v { word-break:break-all; }
  .rec { background:var(--inset); border:1px solid var(--border); border-radius:10px; padding:16px 18px; }
  .rec h4 { margin:0 0 10px; font-size:15px; color:var(--accent);
            display:flex; align-items:center; gap:8px; }
  .rec h4 .rtag { font-size:11.5px; font-weight:500; color:var(--faint); letter-spacing:.02em; }
  .disc { background:var(--disc-bg); border:1px solid var(--disc-bd); color:var(--disc-fg);
          border-radius:8px; padding:10px 13px; font-size:13px; line-height:1.55; margin-bottom:13px; }
  .rec ul { margin:10px 0 0; padding-left:20px; }
  .rec li { margin:7px 0; font-size:15px; line-height:1.55; }
  .caution { margin-top:13px; font-size:13.5px; color:var(--warn); line-height:1.55; }
  .rec .rhead { font-size:14.5px; font-weight:600; color:var(--text); line-height:1.55; }
  .recnote { margin-top:14px; padding-top:10px; border-top:1px solid var(--rowline); font-size:11.5px; color:var(--faint); line-height:1.5; }
  .sev { padding:2px 10px; border-radius:20px; font-size:12px; font-weight:600; }
  .sev.danger { background:var(--bdg-d-bg); color:var(--bdg-d-fg); }
  .sev.warn { background:var(--bdg-w-bg); color:var(--bdg-w-fg); }
  /* 종류별 보기 탭 */
  .filters { display:flex; flex-wrap:wrap; gap:8px; margin:4px 4px 14px; }
  .fbtn { background:var(--btn-bg); color:var(--btn-fg); border:1px solid var(--border2);
          border-radius:20px; padding:5px 13px; font-size:12.5px; cursor:pointer; }
  .fbtn:hover { border-color:var(--accent); }
  .fbtn.on { background:var(--accent); color:#fff; border-color:var(--accent); }
  .fbtn b { font-weight:700; margin-left:3px; }
  .badge.blk { background:var(--bdg-d-bg); color:var(--bdg-d-fg); margin-left:6px; }
  .badge.in { background:rgba(88,166,255,.15); color:var(--accent); margin-left:6px; font-weight:600; }
  td.when { white-space:nowrap; }
  td.when .day { color:var(--muted); margin-right:4px; }
  /* 관리 정보(차단·신뢰) 한 줄 — 덜 눈에 띄게 */
  .manage { margin:8px 20px 0; padding:8px 12px; background:var(--panel); border:1px solid var(--border);
            border-radius:9px; display:flex; flex-wrap:wrap; gap:14px; align-items:center; font-size:12.5px; }
  .manage:empty { display:none; }
  .mgrp { display:inline-flex; flex-wrap:wrap; gap:7px; align-items:center; }
  .mlab { font-weight:700; }
  .mlab.blk { color:var(--danger); }
  .mlab.tru { color:var(--green); }
  .bchip { background:var(--inset); border:1px solid var(--border2); border-radius:16px;
           padding:3px 6px 3px 11px; font-family:ui-monospace,Consolas,monospace; font-size:12.5px;
           display:inline-flex; align-items:center; gap:7px; }
  .bchip button { background:var(--btn-bg); color:var(--btn-fg); border:1px solid var(--border2);
                  border-radius:12px; padding:1px 9px; font-size:11px; cursor:pointer; }
  /* 상세창 안의 실제 조치 버튼 */
  .actions { margin-top:18px; }
  .actrow { display:flex; align-items:center; gap:8px; flex-wrap:wrap; padding:9px 0; }
  .actrow + .actrow { border-top:1px solid var(--rowline); }
  .actlbl { font-size:11px; color:var(--faint); min-width:40px; flex:none; letter-spacing:.02em; }
  /* 차분한 위계: 주 동작(차단/해제)만 채움, 나머지는 고스트 — 색 소음을 줄인다 */
  .actbtn { border:1px solid var(--border2); background:var(--btn-bg); color:var(--btn-fg);
            border-radius:8px; padding:8px 13px; font-size:13px; font-weight:600; cursor:pointer; }
  .actbtn:hover { border-color:var(--accent); }
  .actbtn.block { background:var(--danger); color:#fff; border-color:var(--danger); }
  .actbtn.unblock { background:var(--green); color:#fff; border-color:var(--green); }
  .actbtn.temp:hover { border-color:var(--warn); color:var(--warn); }
  .actbtn.subnet:hover { border-color:#8957e5; color:#a371f7; }
  .actbtn.trust:hover { border-color:var(--accent); color:var(--accent); }
  .actbtn.del:hover { border-color:var(--danger); color:var(--danger); }
  .actbtn:hover { opacity:.9; }
  .ahint { font-size:11.5px; color:var(--faint); line-height:1.45; width:100%; margin-top:4px; }
  /* 한 번 더 묻는 확인창 */
  #confirm { position:fixed; inset:0; background:var(--overlay); display:none;
             align-items:center; justify-content:center; padding:24px; z-index:60; }
  #confirm.on { display:flex; }
  .cfbox { background:var(--panel); border:1px solid var(--border2); border-radius:12px;
           max-width:440px; width:100%; overflow:hidden; }
  .cfh { padding:15px 20px; font-size:16px; font-weight:600; border-bottom:1px solid var(--border); }
  .cfb { padding:16px 20px; font-size:14px; line-height:1.6; }
  .cfb p { margin:0 0 8px; }
  .cfb .cf-warn { color:var(--danger); font-weight:600; margin-top:10px; }
  .cfb .cf-type { width:100%; margin-top:6px; padding:7px 9px; border-radius:6px; font-size:13px;
                  background:var(--inset); color:var(--text); border:1px solid var(--border2); }
  .cfbtn:disabled { opacity:.4; cursor:not-allowed; }
  .cff { display:flex; justify-content:flex-end; gap:10px; padding:14px 20px; border-top:1px solid var(--border); }
  .cfbtn { border:none; border-radius:8px; padding:9px 18px; font-size:13.5px; font-weight:600; cursor:pointer; }
  .cfbtn.ghost { background:var(--btn-bg); color:var(--btn-fg); border:1px solid var(--border2); }
  .cfbtn.danger { background:var(--danger); color:#fff; }
  .cfbtn.go { background:var(--green); color:#fff; }
  /* 되돌리기(실행 취소) 토스트 */
  #toast { position:fixed; left:50%; bottom:24px; transform:translateX(-50%);
           background:var(--panel); color:var(--text); border:1px solid var(--border2);
           border-radius:10px; padding:11px 14px; font-size:13.5px; display:none;
           align-items:center; gap:14px; box-shadow:0 6px 24px rgba(0,0,0,.35); z-index:70; max-width:92vw; }
  #toast.on { display:flex; }
  #toast span { word-break:break-all; }
  #toast button { background:var(--accent); color:#fff; border:none; border-radius:7px;
                  padding:5px 12px; font-size:12.5px; font-weight:600; cursor:pointer; white-space:nowrap; }
  /* Top 패널 (가장 많이 공격한 IP·경로) */
  .toppanels { display:grid; grid-template-columns:1fr 1fr; gap:12px; padding:4px 20px 0; }
  @media (max-width:640px){ .toppanels{ grid-template-columns:1fr; } }
  .panel { background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:14px 16px; }
  .panel h3 { margin:0 0 10px; font-size:13px; color:var(--muted); font-weight:600; }
  .prow { position:relative; display:flex; justify-content:space-between; align-items:center;
          gap:10px; padding:6px 8px; border-radius:6px; cursor:pointer; font-size:13px; overflow:hidden; }
  .prow:hover { background:var(--hover); }
  .prow .bar { position:absolute; left:0; top:0; bottom:0; background:var(--stripe); z-index:0; }
  .prow.alert .bar { background:var(--bdg-d-bg); }
  .prow .lbl { position:relative; z-index:1; font-family:ui-monospace,Consolas,monospace;
               white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  .prow .cnt { position:relative; z-index:1; color:var(--muted); font-weight:600; flex:none; }
  .panel .pempty { color:var(--faint); font-size:12.5px; padding:6px 8px; }
  /* 툴바(종류별 탭 + 검색) */
  .toolbar { display:flex; flex-wrap:wrap; gap:10px; align-items:center; justify-content:space-between; }
  .search { flex:1; min-width:180px; max-width:280px; background:var(--inset); color:var(--text);
            border:1px solid var(--border2); border-radius:8px; padding:7px 11px; font-size:13px; }
  .search:focus { outline:none; border-color:var(--accent); }
  /* 신뢰(오탐) IP 띠 — 차단 띠의 초록 버전 */
  #trusted { padding:0 20px; }
  .tstrip { background:var(--bdg-w-bg); border:1px solid var(--green); border-radius:8px;
            padding:9px 12px; margin-bottom:10px; font-size:13px;
            display:flex; flex-wrap:wrap; gap:8px; align-items:center; }
  .tlab { color:var(--green); font-weight:600; }

  /* ── 보안 콘솔 디자인 다듬기 (Wazuh/Grafana/CrowdSec 참고) ── */
  :root { --radius:10px; }
  body { font-family:"Pretendard","Segoe UI",system-ui,sans-serif;
         background:
           radial-gradient(900px 500px at 88% -8%, rgba(88,166,255,.06), transparent 60%),
           var(--bg); background-attachment:fixed; }
  /* 헤더: 아래 얇은 그라데이션 포인트 라인 */
  header { position:relative; }
  header::after { content:""; position:absolute; left:0; right:0; bottom:-1px; height:2px;
                  background:linear-gradient(90deg, var(--accent), transparent 55%); opacity:.5; }
  header h1 { letter-spacing:-.01em; }
  /* 숫자 타일 */
  .tile { position:relative; overflow:hidden; transition:border-color .15s, transform .15s, box-shadow .15s; }
  .tile .n { font-size:33px; letter-spacing:-.02em; }
  .tile .l { display:flex; align-items:center; gap:7px; }
  .tile .l::before { content:""; width:7px; height:7px; border-radius:50%; background:var(--faint); flex:none; }
  .tile.danger .l::before { background:var(--danger); box-shadow:0 0 7px var(--danger); }
  .tile.warn .l::before { background:var(--warn); box-shadow:0 0 7px var(--warn); }
  .tile.clk:hover { box-shadow:0 6px 20px rgba(0,0,0,.28); }
  /* 테이블 헤더: 소형 대문자 라벨 */
  th { text-transform:uppercase; letter-spacing:.05em; font-size:10.5px; font-weight:600;
       border-bottom:1px solid var(--border2); }
  tbody tr td { transition:background .1s; }
  tr.alert td:first-child { border-left:3px solid var(--danger); }
  tr.watch td:first-child { border-left:3px solid var(--warn); }
  tbody tr.clk:hover td { background:var(--hover); }
  /* 유형 = 심각도 알약 + 상태 점 */
  .kpill { display:inline-flex; align-items:center; gap:6px; padding:2px 10px 2px 8px;
           border-radius:20px; font-size:12px; font-weight:600; white-space:nowrap;
           border:1px solid transparent; }
  .kpill .sdot { width:7px; height:7px; border-radius:50%; flex:none; }
  .kpill.alert { background:var(--bdg-d-bg); color:var(--bdg-d-fg); border-color:rgba(248,81,73,.25); }
  .kpill.alert .sdot { background:var(--danger); box-shadow:0 0 6px var(--danger); }
  .kpill.watch { background:var(--bdg-w-bg); color:var(--bdg-w-fg); border-color:rgba(210,153,34,.25); }
  .kpill.watch .sdot { background:var(--warn); }
  td.st { font-variant-numeric:tabular-nums; }
  /* Top 패널: 막대에 은은한 그라데이션 */
  .panel { box-shadow:0 1px 0 rgba(0,0,0,.15); }
  .prow .bar { background:linear-gradient(90deg, var(--stripe), transparent); }
  .prow.alert .bar { background:linear-gradient(90deg, var(--bdg-d-bg), transparent); }
  .prow:hover { background:var(--hover); }
  /* 타임라인 '전체 삭제' 작은 버튼 */
  .tlbtn { float:right; text-transform:none; letter-spacing:0; font-weight:600; font-size:11px;
           background:var(--btn-bg); color:var(--muted); border:1px solid var(--border2);
           border-radius:7px; padding:3px 10px; cursor:pointer; }
  .tlbtn:hover { border-color:var(--danger); color:var(--danger); }
  /* 모달 */
  .modal { box-shadow:0 20px 60px rgba(0,0,0,.5); }
  .kv .k { text-transform:uppercase; letter-spacing:.04em; font-size:11px; }
  .kv .v.ip, .kv .v.path { font-family:ui-monospace,Consolas,monospace; }
  /* 상단 버튼(헤더) 간격 */
  .hr { gap:8px; }
  /* 앞단(Caddy)에서 거절된 공격 표시 */
  .badge.edge { background:rgba(46,160,67,.15); color:var(--green); border:1px solid rgba(46,160,67,.4);
                font-weight:700; white-space:nowrap; }
  /* 공격 IP 출처 꼬리표 — 차분하게(테두리 없이 옅은 배경, 글자색으로만 구분) */
  .where { display:inline-block; margin-left:6px; padding:1px 7px; border-radius:9px; vertical-align:1px;
           font:600 10.5px "Pretendard","Segoe UI",system-ui,sans-serif; white-space:nowrap;
           background:rgba(255,255,255,.05); color:var(--muted); }
  .where.k-cloud   { color:#b89cf0; }
  .where.k-scanner { color:#79b2e8; }
  .where.k-isp     { color:#5fc6cd; }
  :root[data-theme="light"] .where.k-cloud   { color:#8250df; }
  :root[data-theme="light"] .where.k-scanner { color:#0969da; }
  :root[data-theme="light"] .where.k-isp     { color:#1b7c83; }
  .knote { color:var(--muted); font-size:12px; }
  .hidenote { color:var(--muted); font-size:12.5px; margin:8px 20px 0; padding:9px 13px;
              background:var(--panel); border:1px solid var(--border); border-radius:9px; }
  .hidenote:empty { display:none; }
  .morebtn { margin:8px 20px 0; padding:6px 12px; background:transparent; color:var(--muted);
             border:1px dashed var(--border2); border-radius:8px; font-size:12px; cursor:pointer; display:block; }
  .morebtn:hover { border-color:var(--accent); color:var(--accent); }
  .morebtn .msub { color:var(--faint); margin-left:8px; font-size:11px; }
  .persist { margin:8px 20px 0; padding:10px 14px; background:var(--disc-bg); border:1px solid var(--disc-bd); border-radius:9px; }
  .persist .phead { font-size:13px; color:var(--disc-fg); font-weight:700; margin-bottom:8px; }
  .persist .psub { color:var(--muted); font-weight:400; font-size:11.5px; }
  .persist .prows { display:flex; flex-wrap:wrap; gap:7px; }
  .pchip { font-size:12.5px; font-family:inherit; color:var(--text); background:var(--panel);
           border:1px solid var(--border2); border-radius:7px; padding:5px 10px; cursor:pointer; }
  .pchip:hover { border-color:var(--warn); }
  .pchip b { color:var(--disc-fg); }
  .trendwrap { margin:8px 20px 12px; padding:11px 15px 9px; background:var(--panel); border:1px solid var(--border); border-radius:10px; }
  .trendwrap h3 { margin:0 0 9px; font-size:12px; color:var(--muted); font-weight:700; }
  .trendsub { color:var(--faint); font-weight:400; font-size:11px; letter-spacing:.02em; }
  .trend { display:flex; align-items:flex-end; gap:4px; height:64px;
           background:var(--inset); border:1px solid var(--rowline); border-radius:8px; padding:14px 8px 6px; }
  .tbar { flex:1 1 0; display:flex; align-items:flex-end; height:100%; min-width:0; position:relative; }
  .tbarfill { width:100%; background:linear-gradient(180deg, #58a6ff, #3b7fd4); border-radius:3px 3px 0 0;
              transition:height .25s; }
  .tbarfill.peak { background:linear-gradient(180deg, #ff6b63, var(--danger)); }
  .tbarfill .tpk { position:absolute; top:-13px; left:0; right:0; text-align:center; font-size:10px;
                   font-weight:700; color:var(--danger); }
  .trendaxis { display:flex; gap:4px; margin-top:5px; padding:0 8px; }
  .trendaxis span { flex:1 1 0; font-size:9px; color:var(--faint); text-align:center; white-space:nowrap; overflow:hidden; }
  /* 공격 추이 현황 화면 */
  .tsec { margin-bottom:22px; }
  .tsec h4 { margin:0 0 10px; font-size:14px; color:var(--text); font-weight:700; }
  .tssub { color:var(--faint); font-weight:400; font-size:11.5px; margin-left:4px; }
  .tsec .trend { height:96px; padding:0; background:var(--inset); border:1px solid var(--rowline); border-radius:8px; }
  .lchart { display:block; }
  .lchart .larea { fill:var(--accent); opacity:.14; }
  .lchart .lline { fill:none; stroke:var(--accent); stroke-width:2; stroke-linejoin:round; stroke-linecap:round; }
  .lchart .ld { fill:var(--accent); stroke:var(--inset); stroke-width:1.5; }
  .lchart .ld.pk { r:5; stroke:var(--panel); stroke-width:2; }
  .lchart .lpk { fill:var(--text); font-size:11px; font-weight:700; }
  /* 공격 지도 */
  .geowrap { }
  /* 홀로그램 느낌 — 어두운 바다 + 네온 대륙 윤곽 + 글로우 */
  .gmap { display:block; border:1px solid #11405b; border-radius:10px;
          background:radial-gradient(120% 130% at 50% 25%, #0b2436 0%, #061626 68%, #030c16 100%); }
  .gocean { fill:transparent; }
  .gland { fill:rgba(56,180,220,.09); stroke:#4bc9f2; stroke-width:0.7; stroke-linejoin:round;
           fill-rule:evenodd; filter:drop-shadow(0 0 2px rgba(75,201,242,.55)); }
  :root[data-theme="light"] .gmap { background:#e6f1fa; border-color:#b7cfe0; }
  :root[data-theme="light"] .gland { fill:#bcd6e8; stroke:#6fa6c6; filter:none; }
  .ggrid { stroke:#1c4863; stroke-width:1; opacity:.35; }
  .garc { fill:none; stroke:#ffb545; stroke-width:1.3; opacity:.5; stroke-linecap:round;
          filter:drop-shadow(0 0 2px rgba(255,160,50,.5)); }
  .gdot { fill:#fff1c2; filter:drop-shadow(0 0 4px #ffb545); }
  .gsrc { fill:#ffb545; filter:drop-shadow(0 0 4px rgba(255,160,50,.85)); }
  .glab { fill:#eaf6ff; font-size:12px; font-weight:600; filter:drop-shadow(0 0 2px rgba(0,0,0,.85)); }
  .gtgt { fill:#ff5a4d; stroke:#fff; stroke-width:1.5; filter:drop-shadow(0 0 6px #ff5a4d); }
  .gpulse { fill:#ff5a4d; }
  .gtlab { fill:#ff9488; font-size:12.5px; font-weight:700; filter:drop-shadow(0 0 2px rgba(0,0,0,.85)); }
  :root[data-theme="light"] .glab, :root[data-theme="light"] .gtlab { fill:#1f3550; filter:none; }
  .kindbars { display:flex; flex-direction:column; gap:10px; }
  .kbrow { display:flex; align-items:center; gap:13px; font-size:13px; }
  .kblab { width:96px; flex:none; color:var(--text); text-align:right; }
  .kbtrack { flex:1 1 0; height:14px; background:var(--inset); border-radius:7px; overflow:hidden; }
  .kbfill { display:block; height:100%; background:linear-gradient(90deg, #58a6ff, #4b93ec); border-radius:7px; min-width:4px; }
  :root[data-theme="light"] .kbfill { background:linear-gradient(90deg, #0969da, #3b86e0); }
  .kbval { width:46px; flex:none; text-align:right; color:var(--muted); font-variant-numeric:tabular-nums; font-weight:600; }
  .kinddesc { color:var(--muted); font-size:12px; font-weight:400; margin-top:3px; line-height:1.5; max-width:560px; }
  /* 맨 위 신호등 — 초록=조치 필요 없음 / 빨강=확인 필요(사고 의심) / 주황=감시 이상 */
  .lamp { margin:14px 20px 0; border-radius:12px; padding:11px 16px; border:1px solid var(--border2); background:var(--panel); }
  .lamp:empty { display:none; }
  .lamp .lhead { display:flex; align-items:center; gap:10px; flex-wrap:wrap; font-size:14px; }
  .lamp .ldot { width:11px; height:11px; border-radius:50%; flex:none; }
  .lamp .lsub { color:var(--muted); font-size:13px; }
  .lamp .lhead .lbtn { margin-left:auto; }
  .lamp.green { border-color:rgba(46,160,67,.45); background:rgba(46,160,67,.08); }
  .lamp.green .ldot { background:var(--green); box-shadow:0 0 8px var(--green); }
  .lamp.green b { color:var(--green); }
  .lamp.red { border-color:var(--danger); background:rgba(248,81,73,.08); }
  .lamp.red .ldot { background:var(--danger); box-shadow:0 0 10px var(--danger); animation:lpulse 1.4s infinite; }
  .lamp.red b { color:var(--danger); }
  .lamp.orange { border-color:var(--warn); background:rgba(210,153,34,.08); }
  .lamp.orange .ldot { background:var(--warn); box-shadow:0 0 8px var(--warn); }
  .lamp.orange b { color:var(--warn); }
  @keyframes lpulse { 50% { opacity:.35; } }
  @media (prefers-reduced-motion: reduce) { .lamp.red .ldot { animation:none; } }
  .lamp .lrow { display:flex; align-items:center; gap:12px; flex-wrap:wrap; padding:8px 0 2px; margin-top:8px;
                border-top:1px solid var(--rowline); font-size:13px; }
  .lamp .ltag { background:var(--bdg-d-bg); color:var(--bdg-d-fg); border-radius:10px; padding:1px 9px; font-weight:700; font-size:12px; }
  .lamp .ltitle { flex:1; min-width:200px; }
  .lamp .lbtns { display:flex; gap:6px; }
  .lbtn.ok { border-color:var(--green); color:var(--green); }
  .lamp .ltag.warn { background:var(--bdg-w-bg); color:var(--bdg-w-fg); }
  .lamp .lfoot { margin-top:8px; font-size:12px; color:var(--muted); display:flex; align-items:center; gap:6px; flex-wrap:wrap; }
  /* 여러 건 선택 삭제 */
  .chkcol { width:34px; text-align:center; padding-left:12px; }
  .rchk, #selall { width:15px; height:15px; cursor:pointer; accent-color:var(--accent); vertical-align:middle; }
  tr.sel td { background:rgba(88,166,255,.10) !important; }
  tr.sel td:first-child { border-left-color:var(--accent); }
  .selbar { display:none; }
  .selbar.on { display:flex; align-items:center; gap:10px; margin:0 4px 10px;
               background:var(--panel); border:1px solid var(--accent); border-radius:9px;
               padding:8px 13px; font-size:13px; }
  .selbar b { color:var(--accent); }
  .selbtn { margin-left:2px; border:1px solid var(--border2); background:var(--btn-bg); color:var(--btn-fg);
            border-radius:7px; padding:5px 12px; font-size:12.5px; font-weight:600; cursor:pointer; }
  .selbtn:hover { border-color:var(--accent); }
  .selbtn.del { background:var(--danger); color:#fff; border-color:var(--danger); }
  .selbtn.del:hover { opacity:.9; }
</style>
</head>
<body>
  <header>
    <h1>__LS_LOGO__ <span>__LS_BRAND__ — 실시간 침입 감시</span></h1>
    <div class="hr">
      <button class="tbtn rec" id="recbtn" onclick="openBlockRec()" style="display:none"></button>
      <button class="tbtn" onclick="openGeoMap()">🌍 공격 지도</button>
      <button class="tbtn" onclick="openTrends()">📈 추이 현황</button>
      <button class="tbtn" onclick="openHistory()">📋 조치 기록</button>
      <button class="tbtn" onclick="openDeleted()">🗑 삭제함</button>
      <button id="pauseBtn" class="tbtn" onclick="togglePause()">⏸ 일시정지</button>
      <button id="themeBtn" class="tbtn" onclick="toggleTheme()">☀ 밝게</button>
      <span id="status"><span class="dot"></span>연결 중…</span>
    </div>
  </header>

  <div id="lamp" class="lamp"></div>

  <div class="tiles">
    <div class="tile clk" onclick="tileClick('attempt')" title="클릭: 공격 요청 전체를 타임라인에서 보기">
      <div class="n" id="attempt">0</div><div class="l">공격 요청(외부·누적) <span class="more">보기 ›</span></div><div class="bs" id="attemptBs"></div></div>
    <div class="tile warn clk" onclick="tileClick('watch')" title="클릭: 경고 단계 IP 목록">
      <div class="n" id="warn">0</div><div class="l">경고 <span class="more">보기 ›</span></div><div class="bs lbs"></div></div>
    <div class="tile danger clk" onclick="tileClick('alert')" title="클릭: 위험 단계 IP 목록">
      <div class="n" id="danger">0</div><div class="l">위험 <span class="more">보기 ›</span></div><div class="bs lbs"></div></div>
    <div class="tile clk" onclick="tileClick('all')" title="클릭: 공격 의심 IP 전체 목록">
      <div class="n" id="ipc">0</div><div class="l">공격 의심 IP <span class="more">보기 ›</span></div><div class="bs lbs"></div></div>
  </div>

  <div id="toppanels" class="toppanels"></div>
  <div id="persist"></div>
  <div id="dist"></div>
  <button id="moreBtn" class="morebtn" onclick="toggleMore()" style="display:none"></button>
  <div id="moreWrap" class="morewrap" style="display:none">
    <div id="hidenote" class="hidenote"></div>
    <div id="manage"></div>
  </div>

  <div class="wrap">
    <h2>종류별로 보기</h2>
    <div class="toolbar">
      <div id="filters" class="filters"></div>
      <input id="search" class="search" type="search" oninput="onSearch(this.value)"
             placeholder="🔎 IP·경로·도구 검색…">
    </div>
    <h2>실시간 타임라인 <span class="h2sub">줄 클릭 → 상세·조치</span>
      <button class="tlbtn" onclick="doDeleteAll()">🗑 전체 삭제</button></h2>
    <div id="selbar" class="selbar"></div>
    <table>
      <thead><tr>
        <th class="chkcol"><input type="checkbox" id="selall" onclick="toggleSelAll(this)" title="보이는 줄 전체 선택"></th>
        <th>날짜·시각</th><th>IP</th><th>노린 경로</th><th>유형</th><th>상태</th></tr></thead>
      <tbody id="rows"></tbody>
    </table>
  </div>

  <footer>__LS_BRAND__ · 탐지 · 기록(DB) · 차단 · 3초마다 자동 갱신</footer>

  <div id="overlay" onclick="if(event.target===this)closeDetail()">
    <div class="modal">
      <div class="mh"><h3 id="m-title">침투 상세</h3><button class="mx" onclick="closeDetail()">✕</button></div>
      <div class="mb" id="m-body"></div>
    </div>
  </div>

  <!-- 한 번 더 묻는 확인창 -->
  <div id="confirm">
    <div class="cfbox">
      <div class="cfh" id="cf-title">확인</div>
      <div class="cfb" id="cf-body"></div>
      <div class="cff">
        <button class="cfbtn ghost" id="cf-cancel">취소</button>
        <button class="cfbtn danger" id="cf-ok">확인</button>
      </div>
    </div>
  </div>

  <!-- 되돌리기(실행 취소) 토스트 -->
  <div id="toast"></div>

<script>
function esc(s){ return String(s).replace(/[&<>"]/g,
  function(c){ return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]; }); }

// 밝게/어둡게 테마 전환 — 고른 값을 브라우저에 기억(다음에 켜도 유지)
function applyTheme(t){
  document.documentElement.setAttribute('data-theme', t);
  var b = document.getElementById('themeBtn');
  if(b){ b.textContent = (t === 'light') ? '🌙 어둡게' : '☀ 밝게'; }
  try { localStorage.setItem('ls-theme', t); } catch(e) {}
}
function toggleTheme(){
  var cur = document.documentElement.getAttribute('data-theme') || 'dark';
  applyTheme(cur === 'light' ? 'dark' : 'light');
}
(function(){ try { var s = localStorage.getItem('ls-theme'); if(s){ applyTheme(s); } } catch(e) {} })();

function setStatus(ok, t){
  var el = document.getElementById('status');
  el.innerHTML = ok
    ? '<span class="dot"></span>연결됨 · 갱신 ' + esc(t)
    : '<span class="dot" style="background:#f85149"></span>연결 끊김 — 재시도 중';
}

var LAST = [];          // 최근 타임라인(상세창·필터에서 꺼내 씀)
var BLOCKED = [];       // 현재 차단 중인 IP 목록
var TRUSTED = [];       // 신뢰(오탐 처리) IP 목록
var IPINFO = {}, IP_LOOKUP = false;   // 공격 IP 출처(나라·기관·종류) — 설정 ip_lookup 일 때 서버가 채움
var FILTER = '전체';    // 지금 고른 종류별 필터
var KINDS = [];         // 탭에 뜬 종류 순서
var SEARCH = '';        // 검색어(IP·경로·도구)
var PAUSED = false;     // 자동 새로고침 일시정지
var ALERTS = [];        // IP별 탐지 결과(단계·점수·이유) — 위 숫자 칸 클릭 시 목록
var LISTROWS = [];      // 지금 띄운 IP 목록(버튼은 인덱스로 참조 — 문자열을 onclick 에 넣지 않음)
var HISTORY_OPEN = false, HIST = null, HFILTER = 0;
var DASH = null;                 // 최신 상황판 자료(추이 현황 화면용)
var DETAIL = null;                 // 지금 상세창에 띄운 공격 한 건(삭제에 사용)
var DELETED_OPEN = false, DELROWS = [];   // 삭제함 화면 상태

function render(d){
  DASH = d;                                          // 추이 현황 화면이 쓰는 최신 자료
  if(TRENDS_OPEN){ renderTrendsBody(); }             // 추이 화면이 열려 있으면 실시간 갱신
  document.getElementById('attempt').textContent = d.attempt_count;
  document.getElementById('warn').textContent    = d.watch_count;
  document.getElementById('danger').textContent  = d.alert_count;
  document.getElementById('ipc').textContent     = d.ip_count;
  // 숫자의 '기준' — 누적은 DB(첫 기록부터), 경고·위험·의심 IP 는 현재 로그 파일(로그가 바뀌면 다시 셈)
  document.getElementById('attemptBs').textContent = d.db_since ? ('DB 누적 · ' + String(d.db_since).slice(5, 10) + '부터') : '현재 로그 기준';
  var lbs = d.log_since ? ('현재 로그 기준 · ' + String(d.log_since).slice(5, 16).replace('T', ' ') + '~') : '';
  document.querySelectorAll('.tile .lbs').forEach(function(el){ el.textContent = lbs; });

  var dist = d.dist || [];
  renderPersistent(d.persistent || []);
  CANDS = d.block_candidates || [];
  var rb = document.getElementById('recbtn');
  if(rb){ if(CANDS.length){ rb.style.display = ''; rb.innerHTML = '🚫 차단 추천 <span class="rbn">' + CANDS.length + '</span>'; }
          else { rb.style.display = 'none'; } }
  if(REC_OPEN){ renderBlockRec(); }
  if(GEO_OPEN){ renderGeo(document.getElementById('geomap')); }
  var hi = d.hidden_internal || {};
  document.getElementById('hidenote').innerHTML = (hi.reqs ?
    '🏠 사내 트래픽 ' + hi.reqs + '건(IP ' + hi.ips + '개)은 집계에서 제외했어요 — 공유기를 거친 직원·테스트예요. (설정 show_internal 로 포함 가능)' : '');
  document.getElementById('dist').innerHTML = dist.map(function(x){
    return '<div class="d">🌐 ' + esc(x.kind) + ' — 서로 다른 IP '
         + x.ips + '개 (한 ' + x.window + '초 창)</div>';
  }).join('');

  LAST = d.timeline || [];
  ALERTS = d.alerts || [];
  BLOCKED = d.blocked || [];
  TRUSTED = d.trusted || [];
  IPINFO = d.ipinfo || {}; IP_LOOKUP = !!d.ip_lookup;
  renderTop(d);
  renderLamp(d);
  renderManage();
  updateMore();
  renderFilters();
  renderRows();
}

// Top 패널 — 가장 많이 공격한 IP·경로(막대 길이=횟수). 클릭하면 그 값으로 검색.
// 끈질긴 공격자(여러 날 반복 = 느린 공격) 배너 — 60초 창엔 안 걸리는 것들
function renderPersistent(list){
  var el = document.getElementById('persist'); if(!el){ return; }
  if(!list.length){ el.className = ''; el.innerHTML = ''; return; }
  el.className = 'persist';
  el.innerHTML = '<div class="phead">🕒 끈질긴 공격자 ' + list.length + '명 '
    + '<span class="psub">— 60초 안엔 안 걸리지만, 여러 날에 걸쳐 조금씩 두드린 IP예요. 클릭하면 기록을 봅니다.</span></div>'
    + '<div class="prows">' + list.map(function(p){
      return '<button class="pchip" onclick="openIpTimeline(&#39;' + esc(p.ip) + '&#39;)">'
        + esc(p.ip) + whereHtml(p.ip) + ' <b>' + p.count + '건</b> · ' + p.days + '일</button>';
    }).join('') + '</div>';
}
// 시계열 라인 차트(area+line+점) — 추이 현황 화면. data=[{label,count,hour}]
// 왜곡을 막으려고 실제 그려질 폭(clientWidth)을 좌표로 쓴다(모달이라 폭 고정).
function renderLine(host, axisEl, data, every){
  if(!host){ return; }
  if(!data || !data.length){ host.innerHTML = '<div class="pempty">데이터 없음</div>'; if(axisEl){ axisEl.innerHTML=''; } return; }
  var n = data.length, W = Math.max(host.clientWidth || 820, 200), H = host.clientHeight || 96;
  var padX = 14, padT = 18, padB = 10, plotH = H - padT - padB;
  var max = 1, i;
  for(i = 0; i < n; i++){ if(data[i].count > max){ max = data[i].count; } }
  var smax = Math.sqrt(max), step = n > 1 ? (W - padX * 2) / (n - 1) : 0;
  var pts = data.map(function(t, i){
    var x = padX + i * step;
    var y = H - padB - (t.count ? Math.sqrt(t.count) / smax : 0) * plotH;   // 제곱근 스케일
    return {x: x, y: y, t: t};
  });
  var line = pts.map(function(p, i){ return (i ? 'L' : 'M') + p.x.toFixed(1) + ' ' + p.y.toFixed(1); }).join(' ');
  var area = line + ' L' + pts[n - 1].x.toFixed(1) + ' ' + (H - padB) + ' L' + pts[0].x.toFixed(1) + ' ' + (H - padB) + ' Z';
  var dots = pts.map(function(p){
    if(!p.t.count){ return ''; }
    var pk = (p.t.count === max && max > 1);
    return '<circle cx="' + p.x.toFixed(1) + '" cy="' + p.y.toFixed(1) + '" r="' + (pk ? 5 : 3.5) + '" class="ld' + (pk ? ' pk' : '') + '"><title>' + esc(p.t.hour) + ' · ' + p.t.count + '건</title></circle>'
      + (pk ? '<text x="' + p.x.toFixed(1) + '" y="' + (p.y - 10).toFixed(1) + '" class="lpk" text-anchor="middle">' + p.t.count + '</text>' : '');
  }).join('');
  host.innerHTML = '<svg class="lchart" viewBox="0 0 ' + W + ' ' + H + '" width="100%" height="' + H + '">'
    + '<path class="larea" d="' + area + '"/>'
    + '<path class="lline" d="' + line + '"/>' + dots + '</svg>';
  if(axisEl){ axisEl.innerHTML = data.map(function(t, i){
    return '<span>' + (i % (every || 3) === 0 ? esc(t.label) : '') + '</span>'; }).join(''); }
}
// 유형별 가로 막대 — 단일 색(건수 크기)
function renderKindBars(el, kinds){
  if(!el){ return; }
  if(!kinds || !kinds.length){ el.innerHTML = '<div class="pempty">데이터 없음</div>'; return; }
  var max = kinds[0].count || 1;
  el.innerHTML = kinds.map(function(k){
    var w = Math.max(Math.round(k.count / max * 100), 3);
    return '<div class="kbrow" title="' + esc(k.kind) + ' · ' + k.count + '건"><span class="kblab">' + esc(k.kind) + '</span>'
      + '<span class="kbtrack"><span class="kbfill" style="width:' + w + '%"></span></span>'
      + '<span class="kbval">' + k.count + '</span></div>';
  }).join('');
}
// 🌍 공격 지도 — 세계 평면(equirectangular)에 공격 나라 → 한국으로 화살표가 날아오게
var GEO_OPEN = false;
function openGeoMap(){
  GEO_OPEN = true; HISTORY_OPEN = false; DELETED_OPEN = false; TRENDS_OPEN = false; REC_OPEN = false;
  showModal('🌍 공격 지도 <span class="rtag">어느 나라에서 오나 · 외부 공격</span>',
    '<div id="geomap" class="geowrap"></div>', true);
  renderGeo(document.getElementById('geomap'));
}
// 세계 지도(Natural Earth 110m land, 공개도메인) — equirectangular 좌표로 변환해 인라인
var WORLD_LAND = "M334.5 472.3L333.7 473.7L332.9 475.0L327.1 474.6L320.9 474.8L317.4 473.9L317.4 473.7L315.9 472.9L322.1 473.0L328.1 473.3L330.2 472.2L331.6 471.2L334.5 472.3ZM57.8 470.8L52.4 471.2L48.8 470.2L47.1 469.2L47.0 469.1L45.2 468.3L45.2 468.3L46.9 467.3L52.1 467.7L54.9 468.6L57.0 469.6L57.8 470.8ZM374.6 466.8L378.0 468.0L379.2 469.7L379.5 470.9L379.6 472.3L375.3 473.2L370.8 473.9L365.6 474.5L359.8 475.1L353.2 474.9L349.5 474.0L350.0 472.8L356.0 472.1L358.4 471.2L360.1 470.0L361.3 468.9L363.0 467.9L364.8 466.8L364.8 466.8L366.2 466.8L370.4 466.2L374.6 466.8ZM163.3 454.2L166.9 454.6L170.2 454.1L168.6 455.1L166.0 455.8L162.2 455.6L159.4 454.6L159.4 454.6L160.0 453.7L163.3 454.2ZM151.2 454.1L155.5 455.2L153.8 455.1L150.2 454.8L146.4 454.1L146.4 454.1L148.4 453.5L151.2 454.1ZM225.1 449.8L228.1 450.2L231.1 449.9L232.8 451.4L230.6 451.2L227.2 451.3L223.8 451.2L220.0 451.4L217.2 450.8L215.7 449.7L215.7 449.7L217.5 449.2L221.0 449.6L225.1 449.8ZM309.9 447.1L310.2 448.4L309.7 449.4L308.9 450.5L305.7 450.9L302.6 451.4L298.9 451.3L300.3 450.3L297.0 450.6L293.9 451.0L291.8 450.2L291.6 449.1L294.7 448.0L294.7 448.0L296.6 447.6L299.8 447.8L300.6 446.3L300.8 445.3L300.7 443.1L302.3 441.8L304.9 441.3L306.3 442.4L307.0 443.4L308.2 444.7L309.1 445.8L309.9 447.1ZM337.2 428.2L336.0 428.8L333.9 428.4L331.6 428.6L329.7 429.3L327.7 430.0L326.4 430.8L326.0 431.9L326.1 432.9L327.4 433.9L325.5 434.5L322.9 434.7L321.4 435.7L319.8 436.5L318.0 437.7L317.6 438.8L318.6 439.9L320.0 440.8L322.3 441.4L324.5 442.3L325.6 443.4L326.2 444.4L327.0 445.5L328.3 446.4L329.1 447.5L329.5 450.0L330.3 451.1L330.5 452.2L331.4 453.2L331.0 454.7L329.5 455.9L327.9 456.8L324.2 457.2L322.9 458.1L321.2 459.1L317.1 460.1L313.4 460.5L309.9 461.1L306.1 461.7L303.9 462.9L299.4 463.0L294.5 462.9L290.1 463.1L285.4 463.1L286.3 464.2L290.6 464.7L293.7 465.4L295.4 466.4L292.3 467.3L287.5 467.0L283.5 467.7L283.4 468.9L283.3 469.9L286.5 470.9L287.1 471.9L290.7 472.9L296.5 473.4L301.5 474.1L305.5 475.0L310.6 475.9L317.5 476.3L324.3 477.1L329.0 477.9L334.2 478.8L336.9 480.1L338.3 481.2L341.6 480.2L346.2 479.4L351.1 478.5L356.8 477.8L361.8 477.0L368.7 477.0L375.5 477.4L381.1 478.0L382.9 476.8L386.7 476.0L393.8 475.9L399.3 475.3L404.5 474.7L410.2 474.4L416.4 473.9L420.7 473.2L418.7 472.2L417.5 471.2L417.5 470.2L412.2 470.3L406.4 470.7L401.0 470.7L400.2 469.7L400.6 467.6L401.9 467.0L405.8 466.4L410.5 465.7L413.9 464.9L417.3 464.1L419.8 463.0L423.6 462.5L427.3 462.1L429.2 461.9L433.5 461.8L437.6 461.4L441.0 460.9L444.4 460.2L447.5 459.6L451.3 458.7L453.8 457.8L456.4 456.9L457.2 455.9L454.3 455.2L455.2 454.1L457.1 453.2L460.0 452.6L463.0 452.0L465.9 451.1L468.0 450.0L469.4 448.7L471.4 448.0L474.7 448.1L476.1 449.0L479.4 449.2L479.5 448.1L480.9 447.0L483.9 447.3L484.6 448.3L487.9 448.5L491.5 448.0L495.0 447.7L498.2 447.9L499.4 449.0L502.4 448.1L505.2 447.6L508.4 447.2L511.5 446.8L514.3 446.2L517.4 445.7L519.8 445.1L521.5 444.1L523.6 444.9L526.5 444.5L528.5 445.8L530.0 446.8L533.2 446.2L534.5 445.1L537.3 444.4L540.9 444.5L542.0 445.6L544.3 444.5L547.3 444.2L550.6 444.1L553.5 444.1L556.6 444.5L559.6 444.6L560.9 445.6L562.7 446.4L565.7 445.9L569.0 445.8L572.2 445.8L575.3 445.7L578.0 445.3L581.0 445.0L583.4 444.3L586.0 443.8L588.9 443.5L591.0 442.7L592.5 441.2L594.1 440.3L597.0 440.7L598.1 441.7L600.5 442.4L603.3 442.1L605.3 443.1L607.4 443.8L610.2 443.2L611.2 442.0L613.7 441.5L616.6 440.6L619.3 440.2L622.5 439.6L624.7 439.0L627.0 438.4L629.2 437.8L631.8 438.1L634.3 437.1L636.1 436.4L638.7 436.4L641.0 435.8L641.5 434.8L643.9 434.0L646.2 433.5L648.9 433.0L651.5 432.8L653.9 433.0L656.5 433.3L658.8 434.0L659.0 435.2L661.5 436.1L663.2 436.9L666.5 437.2L668.3 438.0L670.6 438.8L673.3 438.9L675.5 438.4L677.9 437.2L680.5 437.8L683.3 438.2L685.9 438.5L688.6 438.7L691.4 438.7L693.6 441.6L693.5 442.3L693.2 443.6L690.5 444.3L688.4 445.3L688.7 446.4L691.9 446.3L691.5 447.4L690.1 448.4L688.7 449.6L690.9 450.5L694.1 450.7L697.3 450.2L698.8 449.2L699.7 448.1L701.3 447.3L703.0 446.4L703.7 445.5L705.2 444.1L706.9 443.8L710.1 443.7L712.9 443.4L715.7 443.0L717.0 441.9L717.9 440.8L719.8 439.8L722.5 439.1L724.8 438.5L726.3 437.6L727.9 437.1L729.9 436.7L732.7 437.0L735.2 436.7L737.9 436.4L741.0 436.5L743.0 435.8L744.4 433.9L745.4 434.7L746.7 436.0L749.1 436.5L751.8 436.7L754.4 436.4L757.2 436.6L759.9 436.7L761.6 436.4L763.9 436.6L766.1 437.2L768.6 436.8L771.6 436.8L774.1 436.4L777.0 436.8L778.8 435.9L780.3 435.0L782.2 434.2L785.6 432.1L787.4 432.5L789.6 433.3L791.4 434.2L794.9 435.9L797.7 436.0L800.2 436.0L803.2 435.7L806.2 435.3L808.5 434.5L810.4 433.7L813.5 433.6L815.6 433.0L817.7 433.5L819.2 434.4L821.1 435.3L824.2 435.2L826.1 435.9L829.4 436.6L832.9 436.9L835.8 436.6L837.9 435.8L839.8 434.9L842.3 434.7L844.8 435.1L847.7 435.3L850.3 434.9L852.8 434.9L855.2 435.2L857.8 435.4L860.3 435.0L863.3 434.5L866.1 434.4L869.3 434.4L871.8 434.1L874.3 433.9L875.1 432.6L875.2 431.4L876.9 432.2L877.4 433.4L878.4 434.6L879.5 435.5L881.8 436.0L885.0 435.8L888.6 435.8L891.1 435.6L894.8 435.6L897.4 435.5L901.0 435.7L904.1 435.9L906.1 436.7L905.6 437.8L907.4 438.6L910.3 439.3L913.4 440.0L917.0 440.4L920.8 440.9L923.6 441.3L926.8 441.4L928.6 440.4L931.0 441.2L933.1 442.1L935.6 442.7L939.0 443.0L942.2 443.3L943.5 444.4L946.7 445.1L948.8 446.1L951.9 446.5L955.1 446.4L958.1 446.6L961.4 446.5L964.7 446.8L967.8 447.1L970.7 447.8L973.6 448.3L975.6 449.2L975.2 450.2L973.8 451.2L972.5 452.5L971.5 453.5L970.2 454.6L966.6 455.0L965.0 456.0L961.4 456.6L960.1 457.7L958.2 458.7L956.2 459.6L955.1 460.8L954.4 461.8L954.1 463.0L954.1 464.1L955.7 465.2L956.3 466.2L957.6 467.2L962.8 467.6L963.9 468.8L958.9 469.2L954.6 469.8L949.4 469.9L947.0 471.5L946.5 472.8L945.3 473.8L943.9 474.8L947.6 475.8L949.0 476.9L951.4 478.0L954.7 478.9L958.6 479.7L962.8 480.6L969.2 481.5L970.6 482.8L978.6 483.4L979.1 483.7L981.2 484.5L988.8 483.8L995.2 484.6L1000.0 485.3L1000.0 500.0L0.0 500.0L0.0 485.3L0.2 485.3L2.6 483.7L7.6 484.6L7.9 484.5L8.7 484.3L9.7 484.0L10.5 483.7L10.9 483.6L11.3 483.6L11.6 483.7L15.6 484.8L19.1 483.7L19.8 483.5L27.9 483.0L30.6 483.7L31.9 484.0L36.0 484.9L43.9 485.6L50.2 486.5L60.9 487.1L68.9 486.4L80.7 486.9L87.4 487.8L94.8 487.0L102.5 486.2L103.1 484.9L92.1 484.8L83.2 484.2L80.8 483.1L73.4 482.5L73.9 481.2L74.9 480.1L75.9 479.0L75.4 477.9L70.8 477.1L68.6 476.2L64.3 475.3L71.1 475.4L77.5 475.0L81.5 475.9L86.5 475.1L91.1 474.1L93.3 473.2L92.3 472.0L88.7 471.3L84.6 470.4L78.9 470.3L73.9 469.9L68.5 469.6L66.7 468.6L63.1 467.7L61.0 466.7L60.1 463.6L61.5 463.9L64.0 464.7L68.5 464.5L72.9 464.1L75.2 465.3L79.6 465.0L83.3 464.4L86.8 463.6L90.0 462.7L94.2 462.4L94.0 461.4L93.1 460.4L93.9 459.4L97.5 458.9L99.1 459.8L103.3 459.3L106.6 458.6L110.5 458.5L114.3 458.2L118.0 457.6L121.0 457.0L124.4 456.4L126.6 456.6L128.5 456.8L132.6 456.4L136.3 456.9L140.1 456.8L143.8 456.5L147.5 456.7L151.7 457.0L155.5 456.9L159.5 456.9L163.7 457.0L167.5 456.9L170.3 456.1L173.7 455.6L177.2 456.2L180.5 455.7L183.5 454.8L185.3 455.6L186.3 456.6L188.1 457.5L190.9 456.7L194.3 457.8L198.0 458.1L201.2 458.8L205.1 458.7L208.7 458.2L212.9 458.3L216.6 458.7L220.4 459.2L221.9 458.0L220.1 457.0L218.7 456.1L215.2 455.9L213.6 454.8L213.0 453.8L212.0 451.7L214.1 452.1L217.8 452.3L221.4 452.1L224.6 452.5L227.4 453.3L228.6 454.3L232.4 454.5L236.0 454.1L239.8 453.6L243.2 453.2L246.1 453.9L249.8 453.7L252.1 451.6L254.4 452.8L257.6 453.3L261.1 453.0L263.4 454.1L267.0 454.2L270.4 454.5L273.7 455.1L275.9 454.1L277.0 453.1L279.7 454.2L283.5 453.9L286.4 454.5L288.3 455.5L292.0 455.2L294.9 454.6L297.7 453.9L301.1 453.5L305.0 453.2L308.5 452.8L311.2 452.2L312.9 451.3L313.5 450.1L313.2 449.0L312.3 447.9L311.3 446.8L310.5 445.7L309.8 444.7L309.6 443.7L309.9 442.6L311.2 441.5L312.3 440.4L312.7 439.3L312.2 438.1L311.8 437.0L313.2 435.8L314.7 435.0L316.5 433.9L318.4 433.0L320.6 432.2L321.7 431.0L323.3 430.3L325.0 429.6L327.7 429.4L329.4 428.5L331.4 428.0L333.6 427.7L335.7 426.9L337.2 426.1L339.4 425.8L341.0 426.5L340.0 427.4L337.2 428.2ZM311.8 399.6L315.4 401.2L319.3 401.9L318.1 403.3L315.4 403.5L314.0 402.5L313.1 403.6L310.7 404.5L307.7 404.2L305.7 403.3L302.8 402.9L299.3 401.4L296.4 399.9L292.6 396.8L294.9 397.4L298.8 399.2L302.5 400.2L303.9 398.9L304.8 397.0L307.4 395.9L309.3 396.2L309.3 396.2L310.4 397.5L311.8 399.6ZM337.4 391.9L339.6 393.2L338.8 394.2L335.0 395.0L333.8 394.0L331.4 395.3L330.0 394.0L333.3 392.4L335.7 393.1L337.4 391.9ZM695.2 388.1L691.0 388.3L690.9 386.8L691.3 385.6L691.5 385.1L693.3 385.9L695.9 386.3L696.0 386.8L695.2 388.1ZM903.9 363.3L906.6 364.3L908.1 363.9L910.2 363.4L911.9 363.5L912.1 366.8L911.2 367.8L910.9 370.0L909.9 369.3L908.0 371.2L907.4 371.1L905.7 371.0L904.0 368.6L903.6 366.8L902.0 364.3L902.1 363.1L903.9 363.3ZM980.6 363.7L981.2 364.8L983.2 363.7L984.0 364.9L984.0 366.0L983.0 367.3L981.2 369.4L979.8 370.5L980.8 371.8L978.6 371.8L976.3 372.9L975.5 374.7L973.9 377.5L971.8 378.8L970.4 379.6L967.8 379.5L966.0 378.6L963.0 378.4L962.5 377.4L964.0 375.3L967.5 372.6L969.3 372.0L971.3 371.0L973.7 369.5L975.3 368.1L976.6 366.0L977.6 365.3L978.0 363.8L980.0 362.5L980.6 363.7ZM985.0 350.4L987.0 353.4L987.1 351.5L988.4 352.2L988.8 354.3L991.0 355.2L992.9 355.4L994.5 354.4L995.9 354.7L995.2 357.2L994.4 358.8L992.2 358.7L991.5 359.6L991.8 360.8L991.3 361.3L990.3 362.8L988.9 364.7L986.8 365.8L986.3 365.1L985.1 364.7L986.7 362.4L985.8 360.9L982.8 359.7L982.9 358.7L984.9 357.8L985.4 355.6L985.3 353.8L984.1 352.0L984.2 351.5L982.9 350.3L980.7 347.9L979.5 345.9L980.6 345.7L982.1 347.2L984.2 348.0L985.0 350.4ZM964.2 311.6L963.2 312.2L961.6 311.5L959.7 310.2L957.9 308.7L956.0 306.8L955.6 305.8L956.8 305.9L958.4 306.8L959.6 307.8L960.5 308.6L962.8 310.3L964.2 311.6ZM995.5 298.2L996.4 299.0L996.0 300.4L994.3 300.8L992.7 300.5L992.5 299.2L993.5 298.3L994.8 298.6L995.5 298.2ZM998.2 296.7L996.5 297.3L996.1 296.2L997.5 295.6L998.4 295.5L1000.0 294.6L1000.0 296.0L998.2 296.7ZM0.2 295.8L0.0 296.0L0.0 294.6L0.6 294.5L0.2 295.8ZM966.2 295.7L965.3 296.1L964.4 294.9L964.5 294.1L966.2 295.7ZM964.2 291.5L964.6 293.7L963.9 293.4L963.3 293.5L962.9 292.8L962.9 290.6L964.2 291.5ZM639.0 287.7L639.5 291.0L640.2 292.3L639.9 293.6L639.4 294.4L638.5 292.8L638.0 293.6L638.5 295.7L638.3 296.9L637.5 297.5L637.3 299.9L636.2 303.1L634.9 306.9L633.1 312.2L632.1 316.1L630.8 319.3L628.6 319.9L626.1 321.1L624.5 320.4L622.3 319.4L621.6 317.9L621.4 315.5L620.4 313.3L620.2 311.3L620.6 309.3L621.9 308.8L621.9 307.9L623.3 305.8L623.5 304.0L622.9 302.7L622.3 300.9L622.1 298.4L623.1 296.8L623.5 295.0L624.8 294.9L626.4 294.4L627.4 293.9L628.6 293.8L630.2 292.3L632.5 290.5L633.3 289.1L633.0 288.0L634.1 288.3L635.7 286.4L635.7 284.7L636.7 283.4L637.6 284.6L638.4 285.8L639.0 287.7ZM898.8 288.2L899.8 290.4L901.6 289.4L902.5 290.5L903.8 291.6L903.5 292.9L904.1 295.2L904.5 296.6L905.2 297.0L906.0 299.3L905.7 300.8L906.6 302.7L909.6 304.1L911.6 305.4L913.5 306.6L913.1 307.3L914.7 309.1L915.8 312.1L916.9 311.5L918.0 312.7L918.7 312.2L919.2 315.2L921.1 316.9L922.4 317.9L924.6 320.2L925.4 322.4L925.4 324.0L925.3 325.7L926.6 328.1L926.4 330.5L925.9 331.8L925.2 334.3L925.2 335.9L924.7 337.9L923.5 340.4L921.4 341.8L920.4 343.9L919.5 345.3L918.7 347.7L917.6 349.1L916.9 351.2L916.5 353.1L916.7 354.0L915.1 354.9L912.0 355.0L909.4 356.2L908.1 357.2L906.4 358.4L904.1 357.2L902.4 356.7L902.9 355.3L901.3 355.8L898.9 357.8L896.5 357.1L894.9 356.6L893.4 356.4L890.7 355.6L888.9 353.9L888.4 351.8L887.7 350.4L886.3 349.3L883.7 348.9L884.6 347.6L883.9 345.5L882.6 347.4L880.1 347.9L881.5 346.4L882.0 344.8L883.0 343.4L882.8 341.4L880.5 343.8L878.8 344.7L877.7 346.9L875.6 345.8L875.7 344.3L873.9 342.3L872.5 341.2L873.0 340.6L869.4 338.9L867.5 338.8L864.8 337.5L859.8 337.8L856.2 338.7L853.1 339.7L850.4 339.5L847.5 340.9L845.1 341.6L844.5 343.0L843.5 344.1L841.1 344.2L839.4 344.5L836.9 343.9L834.9 344.3L833.0 344.4L831.4 345.9L830.6 345.7L829.2 346.5L827.8 347.4L825.8 347.3L824.0 347.3L821.0 345.5L819.5 345.0L819.6 343.4L821.0 343.0L821.4 342.4L821.3 341.4L821.7 339.5L821.4 337.8L819.9 335.0L819.4 333.4L819.6 331.8L818.4 330.0L818.4 329.2L817.1 328.1L816.8 325.9L815.2 323.7L814.8 322.5L816.1 323.7L815.1 321.2L816.5 322.0L817.3 323.1L817.3 321.6L815.9 319.4L815.6 318.6L815.0 317.7L815.3 316.1L815.9 315.4L816.2 314.1L815.9 312.4L817.1 310.4L817.3 312.5L818.5 310.6L820.7 309.7L822.1 308.5L824.2 307.5L825.5 307.3L826.2 307.6L828.4 306.6L830.1 306.3L830.5 305.7L831.3 305.4L832.8 305.5L835.7 304.7L837.2 303.4L837.9 302.0L839.6 300.5L839.7 299.4L839.8 297.9L841.7 295.6L842.9 298.0L844.1 297.4L843.1 296.1L843.9 294.8L845.2 295.4L845.5 293.2L847.0 291.9L847.7 290.8L849.1 290.3L849.1 289.5L850.3 289.9L850.4 289.2L851.6 288.8L853.0 288.4L855.0 289.7L856.6 291.3L858.3 291.3L860.1 291.6L859.5 290.1L860.8 287.8L862.1 287.1L861.6 286.4L862.8 284.8L864.5 283.8L865.9 284.2L868.3 283.7L868.2 282.2L866.2 281.3L867.7 280.9L869.5 281.6L871.0 282.7L873.3 283.5L874.1 283.2L875.8 284.0L877.5 283.2L878.5 283.5L879.1 282.9L880.4 284.3L879.7 285.8L878.6 286.9L877.7 287.0L878.0 288.1L877.2 289.5L876.2 290.9L876.4 291.7L878.6 293.2L880.7 294.1L882.2 295.0L884.2 296.7L885.0 296.7L886.4 297.4L886.8 298.3L889.5 299.2L891.3 298.2L891.9 296.8L892.4 295.5L892.8 294.0L893.6 291.8L893.2 290.4L893.4 289.6L893.1 288.1L893.5 286.0L894.0 285.4L893.6 284.5L894.2 283.0L894.8 281.5L894.8 280.7L895.9 279.6L896.7 281.0L896.9 282.7L897.5 283.1L897.7 284.2L898.7 285.7L898.9 287.2L898.8 288.2ZM950.3 279.1L951.1 280.1L949.2 280.1L948.1 278.3L949.8 279.0L950.3 279.1ZM835.3 278.4L834.2 278.5L830.5 276.5L833.1 276.0L834.5 276.8L835.5 277.7L835.3 278.4ZM946.8 277.4L945.7 277.5L944.0 277.2L943.4 276.8L943.6 275.7L945.5 276.1L946.4 276.7L946.8 277.4ZM949.1 276.7L948.7 277.2L946.6 274.8L946.1 273.1L947.0 273.1L948.0 275.3L949.1 276.7ZM845.7 278.2L843.3 278.8L842.9 278.4L843.2 277.5L844.4 275.8L847.1 274.7L847.5 274.0L849.9 273.4L851.8 273.3L852.7 273.0L853.7 273.3L852.7 274.1L849.8 275.3L847.5 276.1L845.7 278.2ZM827.5 272.5L828.5 273.2L830.2 273.0L830.9 274.2L827.7 274.7L825.8 275.1L824.3 275.1L825.2 273.5L826.8 273.5L827.5 272.5ZM841.4 272.5L841.0 274.0L836.8 274.8L833.1 274.5L833.1 273.5L835.3 272.9L837.1 273.7L838.9 273.5L841.4 272.5ZM944.1 273.2L944.2 273.7L942.0 272.5L940.5 271.5L939.5 270.6L939.9 270.3L941.2 271.0L943.4 272.3L944.1 273.2ZM937.6 270.4L937.1 270.6L935.8 269.9L934.7 268.8L934.8 268.3L936.5 269.5L937.6 270.4ZM801.7 268.8L807.1 269.1L807.7 268.0L812.8 269.3L813.8 271.1L818.0 271.6L821.4 273.3L818.2 274.3L815.2 273.2L812.7 273.3L809.8 273.1L807.2 272.6L804.0 271.5L801.9 271.2L800.8 271.6L795.7 270.4L795.2 269.2L792.7 269.0L794.6 266.4L798.0 266.5L800.2 267.6L801.4 267.8L801.7 268.8ZM874.2 267.3L872.8 269.2L872.5 267.1L873.0 266.1L873.6 265.1L874.2 265.9L874.2 267.3ZM933.0 268.9L932.2 269.2L931.0 268.2L929.8 266.4L929.2 264.3L929.6 264.0L929.9 264.8L930.7 265.5L932.1 267.2L933.4 268.2L933.0 268.9ZM922.2 265.2L920.7 265.4L920.3 266.2L918.8 266.9L917.3 267.5L915.9 267.5L913.6 266.7L912.0 266.0L912.2 265.1L914.7 265.5L916.2 265.3L916.7 264.0L917.1 263.9L917.3 265.4L918.9 265.2L919.7 264.2L921.2 263.2L920.9 261.6L922.6 261.5L923.2 262.0L923.1 263.5L922.2 265.2ZM853.5 259.6L852.4 260.5L850.5 260.0L850.0 258.8L852.8 258.7L853.5 259.6ZM862.4 258.6L863.4 260.7L861.1 259.6L858.8 259.3L857.2 259.5L855.3 259.4L855.9 257.9L859.4 257.8L862.4 258.6ZM925.4 262.5L924.5 263.2L924.0 261.6L923.4 260.5L922.1 259.6L920.5 258.4L918.5 257.6L919.3 256.9L920.8 257.7L921.7 258.3L922.9 259.0L924.0 260.2L925.1 261.1L925.4 262.5ZM872.6 253.2L873.4 257.7L876.3 259.4L878.6 256.4L881.8 254.7L884.2 254.7L886.6 255.7L888.7 256.7L891.7 257.2L896.5 259.1L901.6 260.7L903.5 262.1L905.1 263.5L905.5 265.2L910.1 266.9L910.8 268.4L908.3 268.7L908.9 270.5L911.3 272.3L913.2 275.3L914.7 275.2L914.6 276.4L916.8 276.9L915.9 277.4L918.9 278.6L918.6 279.4L916.7 279.6L916.1 278.9L913.7 278.6L910.9 278.1L908.7 276.4L907.1 274.8L905.7 272.4L902.1 271.2L899.7 272.0L898.0 272.9L898.4 275.0L896.2 275.9L894.6 275.4L891.8 275.3L889.3 273.0L886.5 272.5L885.8 273.3L882.3 273.4L883.4 271.1L885.2 270.3L884.5 267.3L883.1 265.0L877.7 262.6L875.5 262.4L871.3 259.8L870.5 261.2L869.4 261.4L868.8 260.4L868.8 259.2L866.6 257.8L869.6 256.8L871.6 256.9L871.4 256.2L867.3 256.1L866.2 254.5L863.7 254.0L862.6 252.6L866.3 251.9L867.7 251.0L872.2 252.2L872.6 253.2ZM847.9 246.1L845.7 248.8L843.6 249.3L840.9 248.8L836.3 248.9L833.8 249.3L833.4 251.4L835.9 253.9L837.4 252.7L842.6 251.7L842.4 253.0L841.2 252.6L840.0 254.2L837.5 255.3L840.2 258.9L839.6 259.8L842.1 263.0L842.1 264.8L840.6 265.7L839.5 264.7L840.9 262.4L838.2 263.5L837.5 262.7L837.8 261.6L835.8 260.0L836.0 257.3L834.2 258.1L834.4 261.4L834.5 265.4L832.8 265.8L831.6 264.9L832.4 262.4L831.9 259.7L830.8 259.7L829.9 257.8L831.1 256.0L831.5 253.8L832.8 249.6L833.4 248.4L835.8 246.4L838.0 247.2L841.5 247.6L844.7 247.5L847.4 245.4L847.9 246.1ZM857.5 246.9L857.3 249.3L855.9 249.0L855.5 250.7L856.6 252.2L855.8 252.5L854.7 250.7L853.9 247.2L854.4 245.0L855.4 244.0L855.6 245.5L857.2 245.7L857.5 246.9ZM793.9 266.3L790.9 266.3L788.5 264.0L785.0 261.7L783.8 260.0L781.7 257.8L780.3 255.7L778.2 251.8L775.7 249.5L774.9 247.1L773.9 244.9L771.4 243.2L769.9 240.8L767.8 239.3L764.9 236.2L764.7 234.8L766.5 234.9L770.8 235.4L773.2 238.1L775.4 240.0L776.9 241.2L779.6 244.2L782.4 244.2L784.7 246.1L786.3 248.4L788.4 249.7L787.3 252.0L788.9 252.9L789.9 253.0L790.4 255.0L791.4 256.5L793.4 256.7L794.7 258.5L794.0 262.0L793.9 266.3ZM827.4 244.9L830.5 247.5L827.3 247.8L826.3 249.7L826.4 252.2L823.8 254.1L823.7 256.9L822.6 261.1L822.2 260.2L819.1 261.4L818.0 259.7L816.0 259.6L814.6 258.7L811.3 259.7L810.3 258.3L808.5 258.5L806.2 258.2L805.8 254.4L804.4 253.7L803.0 251.3L802.6 248.8L803.0 246.3L804.6 244.4L806.7 245.4L808.8 244.9L809.4 242.5L810.5 242.0L813.9 241.4L815.9 239.2L817.2 237.4L818.3 236.4L820.7 234.9L822.8 232.9L824.2 230.8L825.4 230.8L826.8 232.2L826.9 233.4L828.7 234.1L831.1 235.0L830.9 236.1L829.0 236.2L829.5 237.6L827.5 238.5L825.9 241.0L827.9 243.6L827.4 244.9ZM851.0 226.6L851.3 228.5L851.5 230.0L850.5 232.6L849.5 229.7L848.2 231.1L849.1 233.2L848.3 234.5L845.1 232.9L844.3 230.9L845.1 229.6L843.4 228.2L842.5 229.4L841.2 229.3L839.1 230.8L838.7 230.0L839.8 227.7L841.5 226.9L843.0 225.9L844.0 227.1L846.1 226.3L846.6 225.1L848.5 225.0L848.4 222.9L850.6 224.2L850.9 225.6L851.0 226.6ZM725.6 232.8L723.2 233.4L721.9 231.2L721.4 227.2L722.6 222.7L724.6 224.3L725.8 226.2L727.2 229.1L726.8 232.0L725.6 232.8ZM330.7 221.9L328.4 222.2L327.9 222.0L328.7 221.2L328.7 220.1L330.3 219.8L330.8 219.8L330.7 221.9ZM844.4 221.4L843.4 222.4L842.5 224.1L841.7 224.9L839.9 223.0L840.5 222.3L841.2 221.5L841.5 219.8L843.1 219.6L842.6 221.5L844.7 218.8L844.4 221.4ZM829.2 224.1L825.5 226.8L826.8 224.8L828.9 223.1L830.5 221.2L832.0 218.4L832.5 220.7L830.6 222.2L829.2 224.1ZM838.6 217.0L840.2 217.8L842.0 217.8L841.9 219.0L840.7 220.2L838.9 221.0L838.8 219.7L839.0 218.3L838.6 217.0ZM848.6 216.2L849.4 219.3L847.3 218.6L847.3 219.5L848.0 221.2L846.7 221.8L846.6 219.9L845.7 219.8L845.3 218.1L846.9 218.3L846.9 217.2L845.2 215.1L847.9 215.2L848.6 216.2ZM837.6 213.7L836.8 216.1L835.6 214.7L834.2 212.6L836.6 212.7L837.6 213.7ZM837.0 198.6L838.7 199.4L839.6 198.7L839.8 199.4L839.4 200.5L840.3 202.5L839.6 204.8L838.0 205.7L837.5 208.0L838.1 210.2L839.6 210.5L840.8 210.2L844.3 211.7L844.0 213.2L844.9 213.9L844.7 215.2L842.5 213.8L841.5 212.4L840.8 213.4L839.0 211.7L836.5 212.1L835.1 211.5L835.2 210.4L836.1 209.7L835.3 209.0L834.9 210.0L833.5 208.4L833.1 207.2L833.0 204.5L834.1 205.5L834.4 201.1L835.3 198.6L837.0 198.6ZM317.8 199.4L317.1 200.1L315.0 200.1L313.4 200.1L313.2 199.0L313.6 198.6L315.9 198.6L317.3 198.8L317.8 199.4ZM286.4 200.4L285.5 200.8L284.0 200.4L282.4 199.4L282.7 198.7L283.9 198.5L284.5 198.6L286.4 198.9L287.9 199.6L288.3 200.3L286.4 200.4ZM298.4 194.8L300.8 195.2L301.1 194.8L303.3 194.8L305.0 195.5L305.7 195.4L306.2 196.4L307.7 196.4L307.6 197.2L308.9 197.3L310.2 198.3L309.2 199.4L307.9 198.8L306.6 198.9L305.7 198.8L305.2 199.3L304.1 199.5L303.7 198.8L302.8 199.2L301.7 201.1L301.0 200.7L300.8 199.9L299.0 199.4L297.7 199.6L296.0 199.4L294.7 199.9L293.2 199.0L293.4 198.2L296.0 198.5L298.1 198.8L299.1 198.1L297.8 196.9L297.8 195.9L296.1 195.4L296.7 194.7L298.4 194.8ZM806.5 198.1L804.1 199.5L801.8 198.6L801.7 196.2L803.1 194.9L806.1 194.2L807.7 194.2L808.4 195.3L807.1 196.5L806.5 198.1ZM67.9 197.0L67.5 197.5L66.8 197.1L66.9 196.3L66.5 195.3L66.6 195.0L67.1 194.5L66.9 194.0L67.1 193.7L67.3 193.8L68.3 194.2L68.8 194.5L69.3 194.8L70.0 195.8L69.9 196.0L68.8 196.6L67.9 197.0ZM66.4 192.7L65.5 192.9L65.0 192.3L64.7 192.0L64.7 191.9L65.0 191.6L66.0 191.9L66.7 192.3L66.4 192.7ZM64.6 191.2L64.5 191.5L63.0 191.4L63.2 191.1L64.6 191.2ZM62.1 190.8L61.9 190.9L61.7 190.9L60.8 190.8L60.4 190.2L60.3 190.1L61.0 189.7L61.3 189.9L62.1 190.8ZM57.4 188.9L57.0 189.2L56.1 188.7L56.3 188.5L56.7 188.2L57.3 188.3L57.4 188.9ZM278.7 186.8L279.8 187.8L282.4 187.5L283.4 188.1L285.7 189.8L287.4 191.1L288.3 191.1L290.0 191.6L289.8 192.4L291.9 192.5L293.9 193.7L293.6 194.3L291.8 194.7L289.9 194.8L288.0 194.6L284.0 194.8L285.9 193.3L284.7 192.6L283.0 192.4L282.0 191.6L281.3 190.0L279.8 190.1L277.2 189.4L276.3 188.8L272.7 188.4L271.8 187.8L272.8 187.1L270.1 187.0L268.1 188.4L266.9 188.5L266.5 189.1L265.1 189.4L264.0 189.2L265.4 188.3L266.0 187.3L267.3 186.7L268.7 186.2L270.8 185.9L271.5 185.6L273.9 185.8L276.1 185.8L278.7 186.8ZM284.6 184.0L283.9 184.1L283.2 182.5L282.2 181.7L282.8 180.0L283.6 180.1L284.6 182.4L284.6 184.0ZM836.6 186.7L835.4 189.0L833.9 186.6L833.6 184.6L835.3 181.8L837.5 179.7L838.8 180.6L838.3 182.2L836.6 186.7ZM283.8 176.2L280.8 176.6L280.6 175.6L281.9 175.4L283.8 175.4L283.8 176.2ZM286.1 176.1L285.6 178.1L285.1 177.8L285.2 176.3L283.9 175.2L283.9 174.9L286.1 176.1ZM874.0 155.1L874.4 156.1L872.8 157.8L871.6 156.9L870.2 157.5L869.5 159.2L867.7 158.4L867.7 157.0L869.2 155.4L870.8 155.7L872.0 154.5L874.0 155.1ZM596.0 150.9L594.2 152.1L594.4 152.6L594.5 152.8L591.6 154.0L590.3 153.6L589.6 152.5L590.9 152.4L591.1 152.4L591.5 151.7L593.5 151.7L596.0 150.9ZM565.8 150.8L567.4 151.8L569.5 151.6L571.6 151.8L571.5 152.3L573.0 151.9L572.7 152.8L568.7 153.0L568.7 152.5L565.3 152.0L565.8 150.8ZM543.1 143.8L542.1 146.0L542.5 146.8L541.9 148.3L539.8 147.2L538.4 146.9L534.5 145.5L534.9 144.1L538.2 144.3L541.0 144.0L543.1 143.8ZM525.6 135.5L527.2 137.5L526.9 141.2L525.6 141.0L524.5 141.9L523.4 141.2L523.3 137.8L522.7 136.2L524.2 136.4L525.6 135.5ZM891.6 146.8L890.6 149.0L891.0 150.4L889.6 152.4L886.0 153.7L881.2 153.9L877.2 157.0L875.3 156.0L875.2 153.9L870.4 154.5L867.1 155.8L863.9 155.9L866.7 157.9L864.8 162.6L863.0 163.8L861.7 162.7L862.4 160.2L860.6 159.4L859.5 157.5L862.1 156.7L863.6 154.9L866.3 153.5L868.4 151.6L873.9 150.7L876.9 151.3L879.8 146.4L881.6 147.7L885.7 144.9L887.3 143.8L889.0 140.4L888.6 137.3L889.7 135.6L892.7 135.1L894.2 138.9L894.1 141.2L891.6 144.0L891.6 146.8ZM526.6 132.9L525.6 135.1L524.4 134.5L523.7 132.6L524.3 131.6L526.1 130.5L526.6 132.9ZM899.8 127.3L901.7 127.9L903.7 126.7L904.3 129.8L900.2 130.6L897.7 133.3L893.4 131.4L891.9 134.5L888.8 134.5L888.4 131.8L889.8 129.6L892.7 129.5L893.5 125.6L894.4 123.5L897.6 126.4L899.8 127.3ZM323.2 120.7L325.2 121.1L327.7 121.0L326.4 122.1L325.3 122.3L321.8 121.1L321.1 120.2L322.2 119.3L323.2 120.7ZM328.3 113.6L327.0 113.6L323.4 112.8L320.8 111.5L321.7 111.2L325.4 111.9L328.2 113.1L328.3 113.6ZM156.9 115.2L155.5 115.6L151.0 114.4L150.1 113.4L147.6 112.4L147.1 111.6L144.3 111.1L143.2 109.6L143.4 109.0L146.4 109.6L148.1 110.0L150.7 110.3L151.6 111.2L153.0 112.6L155.8 113.7L156.9 115.2ZM344.1 109.2L342.2 111.6L344.0 110.7L345.9 111.3L344.9 112.3L347.4 113.0L348.7 112.3L351.5 113.2L350.6 115.2L352.5 114.8L352.9 116.2L353.8 118.0L352.6 120.4L351.3 120.5L349.5 120.0L350.1 117.7L349.3 117.4L346.1 119.8L344.5 119.7L346.4 118.4L343.7 117.7L340.8 117.9L335.4 117.8L334.9 116.9L336.7 116.0L335.5 115.2L337.8 113.5L340.7 109.1L342.4 107.5L344.8 106.6L346.1 106.7L345.6 107.5L344.1 109.2ZM131.4 99.9L131.4 99.9L131.4 99.9L131.4 99.9L134.0 99.7L133.2 102.8L135.6 105.1L134.5 105.0L132.8 103.8L131.8 102.5L130.4 101.6L129.9 100.4L130.1 99.5L131.4 99.9ZM899.0 109.0L901.8 114.0L897.7 113.0L896.0 117.1L898.7 119.9L898.6 121.8L896.5 120.2L894.7 122.3L894.2 120.0L894.5 117.3L894.2 114.3L894.8 112.2L894.9 108.5L893.3 105.7L893.6 101.9L896.1 100.7L895.0 99.4L896.3 99.0L897.0 100.8L897.9 103.5L897.9 106.2L899.0 109.0ZM481.1 104.8L476.2 106.5L472.3 106.1L474.5 103.2L473.1 100.3L476.9 98.2L479.0 96.9L481.3 96.7L484.3 98.5L482.8 100.4L483.2 102.4L481.1 104.8ZM535.3 95.5L533.6 97.8L530.7 96.2L530.3 95.1L534.4 94.1L535.3 95.5ZM75.0 91.3L72.2 92.4L70.8 91.7L70.4 90.4L72.9 89.4L74.4 89.0L76.2 89.2L77.4 90.0L75.0 91.3ZM491.7 87.1L488.7 90.1L491.5 89.7L494.6 89.8L493.8 92.0L491.3 94.5L494.2 94.7L496.9 98.3L498.8 98.7L500.5 101.9L501.3 103.0L504.7 103.5L504.3 105.3L502.9 106.1L504.0 107.5L501.5 109.0L497.8 109.0L493.1 109.7L491.8 109.2L490.0 110.5L487.4 110.2L485.4 111.2L484.0 110.7L488.0 107.7L490.5 107.1L486.2 106.7L485.4 105.6L488.3 104.7L486.7 103.2L487.3 101.4L491.4 101.7L491.8 100.0L489.9 98.3L486.5 97.8L485.9 97.1L486.9 95.8L486.0 95.0L484.5 96.4L484.3 93.7L482.9 92.3L483.9 89.4L486.1 87.1L488.3 87.4L491.7 87.1ZM40.1 83.6L38.4 84.0L36.5 83.5L34.8 82.7L37.6 82.3L39.8 82.5L40.1 83.6ZM279.8 77.3L278.7 78.8L277.5 78.6L276.8 77.7L276.9 77.5L278.0 76.7L279.1 76.8L279.8 77.3ZM272.5 75.8L269.3 77.3L267.3 77.3L266.7 76.5L268.7 75.2L272.6 75.3L272.5 75.8ZM23.0 72.8L24.7 73.4L26.4 73.1L28.7 73.8L31.4 74.2L31.2 74.5L29.1 75.1L27.0 74.5L25.9 74.0L23.5 74.1L22.8 73.9L23.0 72.8ZM263.4 67.6L264.0 68.8L265.4 68.4L267.0 69.1L270.0 70.1L273.2 71.0L273.5 72.3L275.5 72.1L277.5 73.0L275.0 73.9L270.7 73.2L269.1 71.9L266.4 73.4L262.4 74.9L261.5 73.2L257.7 73.5L260.1 72.1L260.5 69.9L261.4 67.4L263.4 67.6ZM459.7 65.4L459.1 67.2L462.2 69.1L458.6 71.2L450.6 73.1L448.2 73.6L444.5 73.2L436.8 72.3L439.5 71.1L433.5 69.7L438.4 69.2L438.3 68.4L432.4 67.7L434.3 65.9L438.5 65.5L442.8 67.4L447.1 65.9L450.6 66.7L455.1 65.2L459.7 65.4ZM289.3 63.5L286.1 63.6L285.5 62.3L286.6 60.7L289.2 60.3L291.3 61.1L291.4 62.3L291.1 62.7L289.3 63.5ZM13.8 65.0L15.7 65.7L15.1 63.7L22.6 64.1L28.1 66.7L25.3 67.9L20.7 68.2L20.7 70.9L19.6 71.5L17.0 71.4L14.9 70.5L11.2 69.7L10.5 68.5L7.7 68.0L4.6 68.4L3.0 67.4L3.6 66.4L0.3 67.0L1.6 68.3L0.0 69.5L0.0 58.4L6.8 60.6L14.1 63.3L13.8 65.0ZM234.3 58.0L232.6 59.0L228.8 58.2L226.6 58.5L222.8 57.2L225.2 56.4L227.2 55.2L230.1 55.9L231.8 56.4L232.6 57.0L234.3 58.0ZM1000.0 53.2L997.0 53.4L996.5 52.5L1000.0 51.3L1000.0 53.2ZM3.6 53.1L0.0 53.2L0.0 51.3L0.4 51.2L2.7 51.2L6.7 52.0L6.5 52.4L3.6 53.1ZM248.5 57.0L248.5 59.8L252.2 57.6L255.5 59.4L254.7 61.5L257.4 63.3L260.3 61.3L262.3 58.9L262.4 55.9L266.4 56.1L270.5 56.5L274.2 57.9L274.4 59.3L272.3 60.7L274.3 62.2L273.9 63.6L268.5 65.5L264.6 66.0L261.8 65.1L260.9 66.5L258.2 68.9L257.4 70.1L254.2 71.9L250.2 72.1L248.0 73.3L247.9 75.1L244.6 75.5L241.2 77.7L238.2 80.8L237.1 83.0L237.0 86.3L241.1 86.7L242.3 89.3L243.6 91.4L247.5 90.9L252.7 92.1L255.4 93.1L257.4 94.4L260.9 95.2L263.9 96.4L268.4 96.5L271.5 96.8L271.0 99.2L271.9 102.0L273.9 105.1L278.0 107.8L280.2 106.9L281.7 104.0L280.2 99.6L278.3 98.1L282.7 96.8L285.8 94.9L287.4 93.0L287.2 91.1L285.3 88.7L281.9 86.7L285.2 83.7L284.0 81.2L283.0 76.9L285.0 76.2L289.7 77.0L292.6 77.3L294.9 76.5L297.5 77.5L300.9 79.1L301.7 80.2L306.7 80.4L306.6 82.7L307.5 86.2L310.1 86.7L312.1 88.3L316.1 86.8L318.8 83.7L320.6 82.4L322.8 84.9L326.4 88.4L329.5 91.8L328.3 93.5L332.0 95.1L334.5 96.7L339.0 97.4L340.7 98.3L341.8 100.6L344.0 101.0L345.1 102.0L345.3 105.1L343.3 106.2L341.3 107.2L336.7 108.2L333.2 110.4L328.5 110.9L322.6 110.3L318.4 110.3L315.6 110.5L313.2 112.5L309.7 113.7L305.7 117.4L302.5 119.9L304.8 119.5L309.3 115.8L315.1 113.5L319.3 113.2L321.7 114.6L319.1 116.5L320.0 119.5L320.9 121.6L324.5 122.9L329.1 122.5L331.9 119.4L332.1 121.4L333.9 122.4L330.4 124.3L324.3 125.9L321.5 127.0L318.4 129.0L316.3 128.8L316.2 126.5L321.0 124.2L316.6 124.3L313.5 124.6L314.0 125.5L311.0 126.9L308.2 127.8L305.2 128.7L303.6 130.5L303.3 130.9L303.3 132.4L304.2 133.9L305.3 133.9L305.0 132.9L305.9 133.5L305.7 134.3L303.8 134.8L302.4 134.7L300.4 135.2L299.2 135.4L297.6 135.5L295.2 136.3L299.3 135.8L300.2 136.3L296.3 137.1L294.5 137.1L294.6 136.8L293.7 137.6L294.5 137.7L293.9 139.7L291.9 141.8L291.7 141.1L291.1 141.0L290.2 140.3L290.8 141.8L291.4 142.3L291.5 143.3L290.6 144.4L289.1 146.6L288.8 146.5L289.7 144.6L288.2 143.6L287.9 141.2L287.4 142.5L288.0 144.2L286.2 143.8L288.1 144.7L288.2 147.3L289.0 147.5L289.3 148.5L289.6 151.2L287.9 153.3L285.0 154.1L283.2 155.8L281.8 155.9L280.4 157.0L280.0 157.9L276.9 159.7L275.4 161.0L274.1 162.7L273.6 164.6L274.1 166.6L275.1 168.9L276.3 170.9L276.3 172.1L277.6 175.3L277.5 177.2L277.4 178.3L276.7 180.0L275.9 180.3L274.5 180.0L274.1 178.8L273.0 178.1L271.6 175.7L270.3 173.6L269.8 172.5L270.4 170.7L269.6 169.2L267.5 166.8L266.4 166.4L263.6 167.7L263.1 167.5L261.7 166.2L260.0 165.6L256.9 165.9L254.4 165.6L252.3 165.8L251.1 166.2L251.6 167.0L251.6 168.1L252.2 168.6L251.6 169.0L250.6 168.6L249.6 169.1L247.6 169.0L245.5 167.6L243.1 167.9L241.0 167.3L239.3 167.5L237.0 168.1L234.4 170.2L231.7 171.4L230.2 172.7L229.5 173.9L229.5 175.9L229.6 177.2L230.2 178.1L230.2 178.1L230.2 178.2L229.1 180.6L228.6 182.6L228.4 186.3L228.1 187.7L228.6 189.2L229.5 190.5L230.0 192.7L231.9 194.7L232.5 196.3L233.6 197.7L236.6 198.4L237.7 199.6L240.1 198.8L242.3 198.5L244.3 198.0L246.1 197.6L247.9 196.4L248.5 194.8L248.7 192.5L249.2 191.7L251.1 190.9L254.0 190.3L256.5 190.4L258.2 190.2L258.9 190.7L258.8 192.1L257.3 193.7L256.6 195.4L257.1 195.9L256.7 197.1L256.0 199.3L255.3 198.6L254.7 198.6L254.7 199.0L255.3 199.0L255.2 199.8L254.8 201.0L255.0 201.4L254.7 202.4L254.9 202.7L254.6 204.1L254.0 204.8L253.5 204.9L253.0 205.9L253.9 206.4L254.1 206.0L254.9 206.3L255.2 206.4L255.8 205.9L256.6 205.9L256.9 206.1L257.3 206.0L258.6 206.2L259.9 206.2L260.8 205.9L261.1 205.5L262.0 205.7L262.7 205.9L263.4 205.8L263.9 205.6L265.2 206.0L265.6 206.0L266.5 206.5L267.3 207.2L268.3 207.6L269.0 208.3L268.8 208.6L268.7 209.2L268.9 210.2L268.3 211.2L268.0 212.3L267.9 213.5L268.1 214.3L268.1 215.5L267.7 215.8L267.4 217.0L267.6 217.7L267.1 218.4L267.2 219.2L267.6 219.6L268.3 221.1L269.4 222.2L270.7 223.4L271.7 224.4L271.6 225.0L272.8 225.1L273.0 224.9L273.8 225.6L275.1 225.4L276.3 224.7L278.0 224.1L279.0 223.3L280.5 223.5L280.4 223.7L281.9 223.8L283.2 224.3L284.1 225.1L285.1 225.9L286.6 226.0L288.6 224.1L289.8 223.8L289.8 222.8L290.3 220.5L291.9 219.2L293.7 219.2L293.9 218.6L296.1 218.8L298.3 217.4L299.3 216.8L300.7 215.5L301.7 215.6L302.4 216.4L301.9 217.3L301.8 217.9L300.1 218.3L301.1 219.5L301.0 221.0L299.8 222.6L300.8 224.8L302.0 224.6L302.7 222.6L301.8 221.6L301.7 219.5L305.1 218.4L304.7 217.1L305.7 216.2L306.7 218.2L308.7 218.2L310.5 219.8L310.6 220.7L313.1 220.7L316.0 220.4L317.6 221.7L319.7 222.0L321.3 221.1L321.3 220.4L324.8 220.3L328.1 220.2L325.7 221.1L326.7 222.4L328.9 222.6L331.0 223.9L331.5 226.2L332.9 226.1L334.0 226.8L335.8 227.8L337.5 229.6L337.6 231.0L338.7 231.1L340.2 232.4L341.3 233.4L344.6 234.0L344.9 233.5L347.1 233.3L350.1 234.0L351.1 234.3L353.1 235.0L356.0 237.3L356.5 238.5L357.5 238.3L358.1 239.9L359.7 244.7L361.2 245.2L361.3 247.1L359.2 249.4L360.0 250.2L364.9 250.7L365.0 253.4L367.2 251.6L370.6 252.6L375.3 254.3L376.6 255.9L376.2 257.5L379.4 256.6L384.8 258.1L388.9 258.0L393.1 260.3L396.6 263.4L398.7 264.2L401.1 264.3L402.1 265.2L403.1 268.7L403.5 270.4L402.4 275.0L401.0 276.8L397.1 280.7L395.3 283.8L393.3 286.2L392.6 286.3L391.8 288.3L392.0 293.5L391.2 297.8L390.9 299.6L390.0 300.7L389.6 304.4L386.7 308.1L386.3 310.9L384.0 312.1L383.4 313.8L380.3 313.8L376.0 314.9L374.0 316.1L370.9 316.9L367.6 319.1L365.3 321.9L364.9 324.0L365.3 325.5L364.8 328.3L364.2 329.7L362.3 331.2L359.2 336.1L356.7 338.3L354.8 339.6L353.6 342.2L351.7 343.8L350.5 345.5L347.4 347.1L345.3 346.5L343.8 346.8L341.3 345.6L339.4 345.7L337.7 344.2L337.5 345.6L341.0 348.0L340.7 349.9L342.4 351.1L342.3 352.5L339.6 356.1L335.5 357.6L329.9 358.1L326.8 357.9L327.4 359.5L326.9 361.6L327.4 363.0L325.7 364.0L322.9 364.4L320.2 363.3L319.1 364.1L319.5 366.8L321.4 367.7L322.9 366.8L323.7 368.2L321.2 369.1L318.9 370.8L318.5 373.6L317.9 375.1L315.3 375.1L313.1 376.5L312.3 378.6L315.0 380.6L317.7 381.2L316.7 383.7L313.4 385.3L311.6 388.5L309.1 389.6L307.9 390.9L308.8 393.8L310.7 395.4L309.5 395.3L307.1 395.3L305.7 395.9L303.2 396.9L302.8 399.5L301.6 399.6L298.5 398.7L295.3 396.8L291.8 395.2L290.9 393.4L291.7 391.8L290.3 389.9L290.0 385.2L291.2 382.5L294.1 380.4L289.9 379.6L292.5 377.1L293.5 372.5L296.6 373.5L298.0 367.7L296.1 367.0L295.3 370.5L293.5 370.1L294.4 366.1L295.3 361.0L296.6 359.1L295.8 356.3L295.6 353.2L296.8 353.1L298.5 348.6L300.4 344.2L301.6 340.1L300.9 335.9L301.8 333.6L301.4 330.2L303.0 326.8L303.5 321.4L304.4 315.6L305.3 309.4L305.1 304.9L304.5 301.0L301.7 299.4L301.5 298.2L296.0 295.4L291.0 292.4L288.9 290.7L287.7 288.4L288.2 287.6L285.8 284.0L283.1 278.8L280.5 273.3L279.3 272.0L278.4 270.0L276.3 268.2L274.3 267.0L275.2 265.8L273.9 263.2L274.7 261.2L276.9 259.5L278.4 257.4L277.8 256.2L276.8 257.5L275.1 256.2L275.7 255.5L275.2 252.9L276.2 252.5L276.7 250.8L277.7 249.0L277.5 247.9L279.0 247.3L281.0 246.2L280.6 245.3L281.6 245.1L281.5 243.7L282.1 242.7L283.5 242.5L284.7 240.8L285.8 239.3L284.7 238.6L285.3 237.0L284.6 234.5L285.2 233.8L284.8 231.4L283.7 229.9L282.7 229.1L282.1 227.6L282.8 226.9L282.1 226.7L281.6 225.8L280.2 225.0L279.0 225.2L278.4 226.2L277.3 226.9L276.7 226.9L276.4 227.5L277.8 229.0L277.0 229.4L276.6 229.8L275.3 229.9L274.8 228.3L274.5 228.8L273.6 228.6L273.0 227.5L271.9 227.3L271.1 227.0L269.9 227.0L269.9 227.6L269.5 227.2L268.0 226.5L267.5 226.0L267.8 225.5L267.7 224.9L266.9 224.2L265.8 223.6L264.9 223.3L264.7 222.5L264.0 222.0L264.1 222.8L263.6 223.5L262.9 222.7L262.1 222.4L261.7 221.8L261.7 221.0L262.1 220.1L261.3 219.7L261.9 219.2L260.9 218.3L259.7 217.2L259.0 216.3L257.9 215.4L256.5 214.1L256.8 213.7L257.2 214.1L257.5 213.9L257.0 213.1L256.1 212.8L255.8 213.5L254.2 213.4L253.2 213.2L252.1 212.6L250.5 212.4L249.7 211.8L248.3 211.4L246.6 211.3L245.3 210.8L243.8 209.6L240.7 206.6L239.2 205.7L237.0 205.0L235.4 205.2L233.2 206.2L231.8 206.5L229.8 205.8L227.7 205.3L225.1 204.0L223.1 203.6L219.9 202.3L217.6 201.0L216.9 200.2L215.3 200.1L212.5 199.2L211.3 197.9L208.4 196.3L207.0 194.6L206.3 193.2L207.2 193.0L206.9 192.2L207.6 191.5L207.6 190.5L206.7 189.2L206.4 188.1L205.5 186.7L203.0 184.0L200.2 181.8L198.9 180.1L196.5 178.9L196.0 178.3L196.4 176.5L195.0 175.9L193.4 174.5L192.7 172.6L191.2 172.4L189.6 170.9L188.3 169.6L188.1 168.7L186.6 166.6L185.7 164.5L185.7 163.4L183.7 162.3L182.8 162.4L181.2 161.7L180.7 162.8L181.2 164.1L181.5 166.2L182.4 167.4L184.5 169.3L184.9 169.9L185.4 170.1L185.7 171.1L186.2 171.0L186.8 172.8L187.6 173.5L188.2 174.5L190.0 175.9L190.9 178.5L191.7 179.7L192.5 181.0L192.6 182.5L194.0 182.6L195.1 183.9L196.1 185.1L196.0 185.6L194.8 186.6L194.4 186.6L193.6 184.9L191.8 183.3L189.8 182.0L188.4 181.3L188.5 179.2L188.1 177.7L186.7 176.9L184.8 175.6L184.5 176.0L183.8 175.3L182.0 174.6L180.4 173.0L180.6 172.8L181.7 172.9L182.8 171.9L182.9 170.6L180.7 168.7L179.1 167.9L178.1 166.2L177.1 164.3L175.8 162.1L174.6 159.6L174.2 158.2L172.4 156.6L171.1 156.3L170.8 155.5L169.2 155.3L168.2 154.6L165.6 154.3L164.9 153.9L164.6 152.3L161.9 149.6L159.6 145.7L159.7 145.0L158.5 144.1L156.3 141.8L155.9 139.5L154.4 138.0L155.1 135.7L155.0 133.3L154.1 131.2L155.2 128.6L155.8 123.5L155.3 119.8L154.5 117.4L153.6 116.2L154.0 115.6L158.0 116.6L159.5 119.2L160.2 118.4L159.7 116.2L158.8 113.9L158.4 113.9L153.0 111.2L151.0 110.0L146.0 108.8L144.5 106.3L144.9 104.6L141.3 103.5L140.8 101.2L137.5 99.2L137.4 97.8L135.9 96.7L133.4 95.8L132.6 93.4L129.1 91.2L127.6 88.5L124.9 88.4L120.5 88.3L117.2 87.5L111.5 84.6L108.8 84.1L104.0 83.1L100.1 83.3L94.7 82.1L91.3 80.9L88.3 81.5L88.8 83.4L87.3 83.6L84.1 84.2L81.6 85.1L78.6 85.7L78.2 84.0L79.4 81.3L82.4 80.5L81.6 79.8L78.1 81.3L76.2 83.2L72.2 85.1L74.2 86.5L71.6 88.5L68.6 89.6L65.8 90.5L65.1 91.7L60.8 93.2L59.9 94.5L56.7 95.6L54.8 95.4L52.2 96.2L49.3 97.2L47.0 98.1L42.3 98.9L41.8 98.4L44.9 97.1L47.6 96.3L50.5 94.7L54.0 94.4L55.4 93.3L59.2 91.6L59.8 91.1L61.9 90.1L62.4 88.0L63.8 86.3L60.6 87.2L59.7 86.7L58.2 87.7L56.4 86.3L55.6 87.3L54.6 85.9L51.8 87.0L50.1 87.0L49.8 85.4L50.3 84.4L48.6 83.4L44.9 83.9L42.6 82.6L40.7 81.9L40.7 80.4L38.6 79.2L39.6 77.6L41.9 76.0L42.9 74.6L45.1 74.4L47.0 74.8L49.3 73.5L51.3 73.7L53.4 72.9L52.9 71.6L51.3 71.1L53.4 70.0L51.7 70.1L48.7 70.7L47.9 71.3L45.7 70.7L41.8 71.0L37.7 70.3L36.5 69.2L33.0 67.6L36.9 66.4L43.1 65.1L45.4 65.1L45.0 66.5L50.9 66.3L48.6 64.6L45.2 63.6L43.2 62.2L40.6 61.0L36.8 60.1L38.3 58.7L43.2 58.6L46.8 57.3L47.4 55.9L50.3 54.6L53.0 54.3L58.2 53.1L60.8 53.3L65.1 51.8L69.3 52.4L71.3 53.6L72.5 53.1L77.2 53.2L77.0 53.9L81.3 54.4L84.1 54.1L90.0 55.0L95.3 55.2L97.4 55.6L101.1 55.1L105.4 56.0L108.4 56.4L113.6 57.0L117.9 58.4L120.8 58.6L123.3 57.5L126.6 56.6L130.8 56.9L134.9 55.7L139.5 55.0L141.4 56.2L143.4 55.5L144.1 54.2L146.0 54.5L150.7 57.0L154.4 55.1L154.8 57.2L158.2 56.8L159.2 56.0L162.6 56.1L166.8 57.3L173.3 58.3L177.1 58.8L179.9 58.6L183.6 60.0L179.7 61.4L184.7 62.0L192.2 61.6L194.6 61.2L197.6 62.8L200.6 61.4L197.7 60.2L199.5 59.3L202.9 59.2L205.1 58.9L207.4 59.6L210.2 61.1L213.3 60.8L218.2 62.1L222.5 61.7L226.5 61.7L226.2 60.0L228.7 59.5L233.0 60.4L233.0 63.1L234.8 60.9L237.0 60.9L238.2 58.1L235.3 56.4L232.0 55.3L232.2 52.2L235.5 50.2L239.2 50.7L242.0 51.9L245.8 55.0L243.3 56.4L248.5 57.0ZM182.9 46.9L181.5 48.2L187.7 47.3L191.5 48.7L194.7 47.3L197.2 48.2L199.5 51.0L200.9 49.8L198.9 47.0L201.3 46.6L204.1 47.0L207.2 48.1L209.0 50.8L209.8 52.8L214.5 54.2L219.5 55.5L219.2 56.7L214.6 56.9L216.4 58.0L215.5 59.0L210.4 58.6L205.7 57.8L202.4 58.0L197.2 58.9L189.0 59.4L185.2 59.6L183.7 58.3L179.9 57.6L177.5 57.9L174.1 55.7L175.9 55.4L180.2 54.9L184.1 55.0L187.7 54.5L182.4 53.9L176.4 54.1L172.5 54.1L171.0 53.0L177.5 51.9L173.2 52.0L168.3 51.2L170.7 49.1L172.6 48.0L180.0 46.3L182.9 46.9ZM209.7 46.1L207.3 47.9L202.9 45.9L203.9 45.6L207.6 45.4L209.7 46.1ZM287.9 46.9L288.2 47.7L285.2 47.6L282.2 47.6L279.2 47.9L278.4 47.8L275.3 46.3L275.5 45.3L276.8 45.1L283.2 45.4L287.9 46.9ZM259.5 46.8L261.7 48.5L264.3 46.3L271.3 45.1L276.1 48.0L275.7 49.8L281.2 49.0L283.8 47.9L290.0 49.3L293.8 50.6L294.2 51.9L299.3 51.2L302.2 53.0L308.9 54.1L311.3 55.2L314.0 57.8L308.9 59.1L315.4 60.9L319.8 61.5L323.8 64.1L328.2 64.3L327.3 66.2L322.4 69.4L319.0 68.3L314.7 65.6L311.1 65.9L310.7 67.5L313.6 69.1L317.4 70.4L318.6 71.2L320.4 73.9L319.4 75.9L315.9 75.2L308.9 72.9L312.9 75.3L315.8 77.0L316.2 78.0L308.7 76.9L302.7 75.2L299.3 73.9L300.3 73.1L296.2 71.7L292.1 70.3L292.2 71.1L284.1 71.6L281.8 70.6L283.6 68.6L288.8 68.5L294.6 68.2L293.6 67.2L294.6 65.8L298.2 63.1L297.4 61.9L296.4 60.9L292.1 59.6L286.5 58.6L288.3 57.9L285.3 56.2L282.9 56.0L280.7 55.1L279.2 55.9L274.2 56.3L264.0 55.6L258.2 54.8L253.7 54.4L251.4 53.4L254.3 52.2L250.3 52.2L249.4 49.3L251.6 46.9L254.4 45.7L261.6 45.0L259.5 46.8ZM221.2 44.9L224.5 45.5L229.5 45.1L230.2 45.9L227.6 47.2L231.8 48.4L231.3 50.9L226.8 52.0L224.1 51.8L222.2 50.7L215.3 48.6L215.3 47.7L221.0 48.0L217.9 46.2L221.2 44.9ZM898.9 46.6L894.7 46.7L889.0 46.3L888.5 46.2L891.1 45.1L894.6 44.8L898.6 45.9L898.9 46.6ZM241.1 47.9L238.1 49.9L235.0 49.8L233.2 47.4L233.3 46.0L234.7 44.8L237.5 44.1L243.3 44.2L248.6 44.8L244.4 47.3L241.1 47.9ZM165.4 51.7L158.1 53.1L156.6 51.8L150.2 50.4L151.1 49.5L153.3 47.2L155.7 45.3L153.0 43.6L162.4 43.2L166.4 43.8L173.5 43.9L176.2 44.7L179.1 45.9L175.6 46.6L168.8 48.6L165.4 50.5L165.4 51.7ZM918.7 41.4L915.5 42.5L911.0 42.3L905.9 41.2L906.6 40.3L911.7 40.7L918.7 41.4ZM240.0 41.7L238.5 42.8L234.4 42.6L231.1 41.9L232.5 40.6L236.5 39.9L239.0 40.8L240.0 41.7ZM903.0 40.1L900.8 42.2L890.6 42.1L886.0 42.7L880.5 40.9L882.0 39.0L885.6 38.5L893.0 38.6L903.0 40.1ZM226.4 36.9L228.5 38.2L228.6 39.6L227.3 41.7L222.8 42.0L219.8 41.5L219.8 39.9L215.3 40.1L215.1 38.0L218.1 38.0L222.3 37.1L226.2 37.3L226.4 36.9ZM199.4 38.3L200.5 39.3L203.0 38.9L205.9 39.0L206.4 40.3L204.7 41.7L195.3 42.1L188.3 43.3L184.0 43.3L183.7 42.4L189.5 41.2L176.9 41.5L173.0 41.0L176.8 38.3L179.4 37.6L187.2 38.5L192.2 40.1L197.0 40.4L193.1 37.7L195.6 36.7L198.5 37.0L199.4 38.3ZM659.8 53.6L658.2 53.8L649.1 53.4L648.4 52.2L643.3 51.5L642.9 50.0L645.8 49.4L645.7 47.8L651.2 45.5L648.6 45.1L655.3 42.7L654.5 41.4L660.7 40.0L669.9 38.2L679.2 37.7L683.9 36.6L689.3 36.3L691.3 37.4L689.4 38.2L679.5 39.6L671.1 40.9L662.4 43.6L658.3 46.3L653.9 49.0L654.5 51.3L659.8 53.6ZM237.0 35.8L240.1 36.7L245.5 36.7L247.9 37.6L247.3 38.7L250.5 39.3L252.3 40.0L256.0 40.1L260.1 40.3L264.5 39.7L270.1 39.5L274.6 39.7L277.6 40.7L278.2 41.9L276.5 42.6L272.4 43.2L268.8 42.9L260.8 43.3L255.1 43.4L250.7 43.0L243.3 42.1L242.3 40.6L242.0 39.2L239.2 38.0L233.4 37.7L230.2 36.8L231.3 35.7L237.0 35.8ZM177.2 34.3L176.8 36.5L174.7 37.4L172.1 37.6L166.9 38.7L162.5 39.2L158.7 38.6L158.7 38.6L163.5 36.5L169.2 34.7L173.4 34.7L177.2 34.3ZM797.1 36.2L797.9 37.6L800.4 36.9L808.5 36.9L814.8 38.3L817.0 39.3L816.3 40.8L813.3 41.6L806.0 43.1L803.9 43.9L807.3 44.3L811.4 45.0L813.9 44.5L815.4 46.3L816.6 45.6L821.0 45.1L829.9 45.6L830.6 46.9L842.2 47.3L842.4 45.2L848.3 45.7L852.7 45.7L857.2 47.1L858.5 48.9L856.8 50.1L860.3 52.2L864.7 53.4L867.4 50.5L871.8 51.7L876.6 51.0L881.9 51.8L884.0 51.0L888.5 51.4L886.5 48.8L890.2 47.6L915.3 49.4L917.6 51.1L924.9 53.2L936.1 52.7L941.7 53.1L944.0 54.3L943.6 56.3L947.1 57.1L950.8 56.5L955.7 56.5L960.9 57.0L966.2 56.7L971.0 59.2L974.5 58.3L972.2 56.5L973.5 55.3L982.3 56.1L988.1 55.9L996.1 57.2L1000.0 58.4L1000.0 69.5L1000.0 69.5L996.4 70.7L992.8 70.5L995.3 72.0L997.0 74.3L998.3 75.0L998.6 76.2L997.9 76.9L992.7 76.3L984.9 78.4L982.4 78.7L978.2 80.7L974.2 82.4L973.1 83.7L969.2 81.7L961.9 83.9L960.7 82.9L958.0 84.1L954.3 83.7L953.4 85.5L950.0 88.2L950.1 89.3L953.3 90.0L952.9 94.0L950.4 94.1L949.2 96.4L950.3 97.6L945.5 99.0L944.5 102.2L940.4 102.9L939.5 105.7L935.5 108.3L934.5 106.4L933.3 102.3L931.8 96.2L933.1 92.3L935.4 90.7L935.6 89.4L939.9 88.7L944.9 85.2L949.6 82.4L954.6 80.2L956.9 76.2L953.5 76.5L951.8 78.8L944.8 81.8L942.5 78.4L935.3 79.3L928.4 84.0L930.7 85.7L924.5 86.4L920.2 86.7L920.4 84.7L916.1 84.3L912.6 85.7L904.1 85.2L895.0 86.0L886.0 91.4L875.4 98.0L879.7 98.3L881.1 100.1L883.8 100.7L885.6 99.3L888.6 99.5L892.6 102.5L892.7 104.9L890.5 107.7L890.3 111.0L889.1 115.4L884.9 119.4L883.9 121.4L880.2 124.6L876.4 127.8L874.6 129.4L870.9 131.1L869.2 131.1L867.4 129.8L863.7 131.8L863.3 132.7L862.2 132.6L861.0 133.5L860.2 134.4L860.3 136.4L858.9 137.1L858.4 137.5L857.3 138.4L855.5 138.8L854.3 139.6L854.2 140.8L853.8 141.1L855.0 141.5L856.5 142.7L858.9 146.0L859.6 147.8L859.6 151.0L858.6 152.5L856.1 153.1L853.9 154.2L851.3 154.5L851.0 153.0L851.6 150.9L850.3 148.0L852.4 147.5L850.5 145.1L849.1 144.6L848.8 145.1L848.0 145.4L847.9 144.8L847.2 144.6L846.4 144.1L847.2 142.9L847.8 142.6L847.6 142.1L848.3 140.6L848.1 140.1L846.5 139.8L845.2 139.1L841.3 139.9L839.3 141.2L836.3 142.0L837.7 140.7L837.2 139.6L839.4 137.7L837.9 136.3L835.5 137.2L832.3 139.2L830.6 141.0L827.9 141.1L826.5 142.4L827.9 144.3L830.2 144.7L830.3 146.0L832.5 146.8L835.6 144.8L838.1 145.9L839.9 146.0L840.3 147.4L836.4 148.2L835.1 149.7L832.4 151.1L831.0 153.0L834.0 154.6L835.1 157.3L836.7 159.8L838.6 162.0L838.6 164.0L836.8 164.8L837.5 166.3L839.1 167.1L838.7 169.4L838.0 171.6L836.5 171.8L834.4 174.9L832.2 178.5L829.6 181.8L825.8 184.4L821.9 186.7L818.8 187.0L817.1 188.3L816.1 187.4L814.6 188.7L810.7 190.1L807.7 190.6L806.8 193.5L805.2 193.7L804.5 191.6L805.2 190.6L801.5 189.7L800.1 190.1L796.4 192.5L794.1 195.1L793.5 197.1L795.6 200.0L798.2 203.6L800.7 205.3L802.4 207.6L803.7 212.7L803.3 217.6L801.0 219.4L797.8 221.2L795.6 223.5L792.1 226.1L791.1 224.3L791.9 222.4L789.8 220.9L787.5 220.5L786.4 219.0L785.0 216.1L782.5 214.9L780.1 214.9L780.5 212.7L778.0 212.8L777.8 215.8L776.3 219.9L775.4 222.3L775.6 224.3L777.4 224.4L778.6 227.0L779.1 229.4L780.6 231.0L782.3 231.3L783.7 232.7L784.4 233.0L786.0 234.7L787.2 236.5L787.3 238.4L787.0 239.6L787.3 240.6L787.5 242.2L788.5 243.0L789.6 245.5L789.5 246.4L787.6 246.6L784.9 244.5L781.6 242.3L781.3 240.9L779.7 239.1L779.3 236.8L778.3 235.2L778.6 233.2L778.0 232.0L776.9 231.0L776.4 229.6L775.0 228.0L773.6 226.7L773.2 228.3L772.6 226.8L772.9 225.1L773.8 222.4L773.5 220.3L774.3 218.2L773.4 216.6L773.6 213.5L772.5 212.1L771.6 208.8L771.1 205.3L769.9 203.0L768.1 204.4L764.9 206.3L763.4 206.1L761.6 205.4L762.6 202.0L762.0 199.4L759.8 196.2L760.2 195.2L758.6 194.8L756.6 192.6L755.8 191.1L755.6 189.7L755.1 188.4L753.9 186.8L751.4 186.7L751.6 187.8L750.8 189.3L749.6 188.8L749.2 189.3L748.4 189.0L747.3 188.7L746.9 189.7L745.0 189.7L741.6 190.3L741.8 192.4L740.3 194.0L736.3 195.9L733.2 199.2L731.1 200.9L728.3 202.7L728.3 204.0L726.9 204.7L724.4 205.7L723.1 205.8L722.3 208.0L722.9 211.6L723.0 213.9L721.8 216.5L721.8 221.2L720.4 221.4L719.1 223.5L720.0 224.4L717.4 225.2L716.5 227.1L715.4 227.9L712.8 225.3L711.5 221.4L710.4 218.6L709.4 217.3L708.0 214.6L707.3 211.1L706.8 209.4L704.3 205.6L703.1 200.2L702.3 196.6L702.3 193.3L701.8 190.7L697.7 192.3L695.8 192.0L692.1 188.6L693.5 187.6L692.6 186.5L689.4 184.2L687.3 183.5L686.5 181.5L684.4 179.4L679.3 179.9L674.7 179.9L670.8 180.3L665.6 179.5L662.6 178.9L659.4 178.5L658.3 175.1L656.9 174.6L654.8 175.1L652.0 176.4L648.6 175.5L645.8 173.4L643.1 172.6L641.3 170.0L639.2 166.3L637.7 166.7L635.9 165.8L634.9 166.9L633.3 166.7L633.8 168.0L633.6 168.6L634.5 170.7L635.6 173.1L636.9 173.7L637.4 174.7L639.3 175.9L639.5 177.0L639.2 177.9L639.6 178.9L640.4 179.6L640.7 180.6L641.1 181.2L641.0 179.2L641.7 177.8L642.5 177.5L643.3 178.3L643.4 180.0L642.7 181.6L643.3 182.7L643.8 182.5L643.9 183.3L646.0 182.8L648.3 182.9L650.0 183.0L651.9 181.1L654.0 179.3L655.8 177.6L656.6 176.7L656.9 176.9L656.6 178.1L656.3 178.6L656.7 180.8L657.9 182.7L659.5 183.7L661.5 184.0L663.1 184.5L664.4 186.1L665.1 187.1L666.1 187.4L666.1 188.0L665.1 189.7L664.7 190.5L663.5 191.3L662.5 193.3L661.2 193.1L660.6 193.8L660.2 195.2L660.5 197.0L660.3 197.4L659.0 197.4L657.2 198.4L657.0 199.8L656.3 200.3L654.6 200.3L653.5 201.0L653.5 202.1L652.2 202.9L650.7 202.7L648.8 203.6L647.5 203.7L645.5 204.5L645.0 205.7L644.9 206.7L642.1 207.8L637.7 209.1L635.2 211.1L634.0 211.3L633.2 211.1L631.5 212.2L629.8 212.8L627.4 212.9L626.7 213.1L626.1 213.8L625.4 214.0L625.0 214.7L623.6 214.7L622.7 215.0L620.8 214.9L620.1 213.3L620.1 211.8L619.7 210.9L619.1 208.9L618.3 207.7L618.9 207.6L618.6 206.3L619.0 205.8L618.8 204.6L618.5 203.4L617.6 202.6L617.4 201.5L616.0 200.5L614.5 198.1L613.7 195.9L611.8 194.0L610.6 193.5L608.7 190.9L608.4 188.9L608.5 187.3L606.9 184.2L605.6 183.1L604.1 182.5L603.2 180.9L603.4 180.3L602.6 178.9L601.8 178.3L600.7 176.2L599.0 174.0L597.6 172.0L596.2 172.1L596.6 170.5L596.8 169.6L597.1 168.5L597.0 168.1L596.2 169.2L595.6 171.3L594.9 172.7L594.2 173.2L593.3 172.3L592.0 171.1L590.1 167.1L589.8 167.3L590.9 170.3L592.6 173.1L594.7 177.4L595.8 178.9L596.7 180.5L599.1 183.5L598.6 184.0L598.7 185.8L601.9 188.3L602.4 188.9L603.3 191.6L602.7 192.1L603.1 195.0L604.1 198.3L605.2 199.0L606.7 200.0L608.3 203.2L609.1 205.8L610.6 207.1L614.4 209.7L615.9 211.3L617.4 212.9L618.3 213.9L619.7 214.7L620.3 215.6L620.2 216.7L618.7 217.4L619.8 218.2L620.8 218.7L621.3 219.8L622.5 221.0L623.9 221.0L626.5 220.3L629.6 220.0L632.0 219.1L633.4 218.9L634.4 218.4L636.0 218.3L636.9 218.2L638.1 217.8L639.6 217.6L640.9 216.6L642.0 216.6L642.0 217.4L641.8 219.0L641.8 220.4L641.2 221.4L640.4 224.4L639.1 227.6L637.4 231.1L635.0 235.2L632.6 238.3L629.3 242.1L626.6 244.3L622.4 247.1L619.8 249.2L616.8 252.6L616.1 254.0L615.5 254.7L613.6 255.8L612.9 256.9L611.8 257.1L611.4 259.1L610.6 260.2L610.0 262.1L608.9 263.0L607.6 266.4L607.8 268.0L609.6 269.0L609.6 269.7L608.9 271.4L609.0 272.2L608.9 273.6L609.8 275.3L611.0 278.1L612.0 278.7L612.4 279.9L612.3 282.7L612.7 285.1L612.8 289.4L613.3 290.8L612.4 292.8L611.4 294.7L609.6 296.4L607.1 297.5L603.9 298.9L600.8 301.8L599.7 302.3L597.8 304.3L596.6 305.0L596.4 306.9L597.7 309.0L598.3 310.7L598.3 311.5L598.8 311.4L598.7 314.1L598.3 315.4L598.9 315.9L598.5 317.0L597.3 318.0L595.0 318.9L591.7 320.4L590.5 321.5L590.7 322.6L591.4 322.8L591.2 324.3L590.5 326.3L590.2 328.6L589.5 329.9L587.6 331.3L587.0 331.7L585.8 333.1L585.1 334.5L583.5 336.5L580.3 339.4L578.4 341.0L576.3 342.3L573.4 343.4L572.0 343.5L571.6 344.3L569.9 343.9L568.5 344.4L565.5 343.9L563.9 344.2L562.7 344.1L559.8 345.2L557.5 345.6L555.8 346.7L554.5 346.7L553.3 345.7L552.4 345.7L551.2 344.4L551.0 344.8L550.7 344.1L550.7 342.4L549.8 340.6L550.7 340.1L550.6 337.9L548.8 335.3L547.4 333.0L547.4 333.0L545.4 329.4L543.3 327.3L542.3 325.3L541.6 322.5L541.0 320.5L540.0 316.3L540.0 312.9L539.6 311.4L538.5 310.3L537.1 308.0L535.6 304.6L535.0 302.9L532.8 300.2L532.6 298.1L532.3 296.3L532.7 293.9L533.7 291.3L533.8 290.1L534.7 287.6L535.4 286.5L537.0 284.7L537.9 283.4L538.2 281.4L538.0 279.8L537.2 278.8L536.4 277.1L535.8 275.5L535.9 274.9L536.8 273.8L535.9 271.1L535.4 269.2L534.0 267.5L534.2 266.9L533.8 266.1L533.1 264.0L530.8 261.1L528.0 258.2L526.1 256.0L524.4 253.1L524.5 252.2L525.1 251.3L525.8 249.3L526.4 247.2L525.8 246.8L526.8 243.7L527.2 241.5L526.1 239.6L524.9 239.2L524.3 237.9L523.6 237.5L523.6 236.7L520.7 237.7L519.7 237.6L518.6 238.2L516.4 238.2L514.9 236.4L514.0 234.4L512.0 232.6L509.9 232.6L507.5 232.6L505.2 232.9L502.9 233.5L498.6 235.2L497.0 236.1L494.5 236.9L492.1 236.1L490.8 236.2L488.9 235.6L487.1 235.6L483.8 236.1L481.9 236.9L479.1 237.9L478.6 237.9L477.8 237.9L475.0 236.6L472.5 234.5L470.1 232.9L468.2 231.2L467.5 230.9L465.5 229.8L464.0 228.3L463.5 227.3L463.2 225.3L462.0 223.6L460.9 222.5L460.2 222.2L459.5 221.6L459.2 220.4L458.8 219.8L458.0 219.3L456.5 218.2L455.3 218.0L454.7 217.2L454.7 216.8L453.9 216.2L453.7 215.6L453.2 213.5L453.6 212.2L452.4 210.1L451.0 209.1L452.3 208.6L453.6 206.6L454.3 205.2L454.0 203.7L454.8 202.3L455.1 199.7L454.8 197.0L454.5 195.6L454.8 194.2L454.1 192.9L452.6 191.7L452.7 190.5L452.9 189.2L453.9 188.4L454.8 187.0L454.6 186.1L455.6 184.1L457.1 182.3L458.1 181.9L458.8 180.3L458.9 178.8L459.9 177.1L461.7 176.1L463.5 173.2L464.9 172.1L467.5 171.8L469.7 169.9L471.1 169.2L473.4 166.9L472.7 163.4L473.8 161.0L474.2 159.5L476.0 157.7L478.7 156.4L480.8 155.2L482.7 152.4L483.5 150.7L485.6 150.7L487.2 151.9L489.9 151.7L492.8 152.3L494.0 152.3L496.6 150.8L499.6 150.3L501.4 149.2L504.1 148.3L508.8 147.8L513.4 147.6L514.8 148.0L517.4 146.9L520.4 146.9L521.5 147.5L523.4 147.4L526.4 146.2L528.4 146.6L528.3 148.0L530.6 147.0L530.8 147.5L529.4 148.9L529.4 150.1L530.4 150.8L530.0 153.2L528.2 154.6L528.7 156.2L530.2 156.2L530.9 157.5L531.9 158.0L535.2 158.9L536.3 158.7L538.7 159.1L542.3 160.4L543.6 162.8L546.1 163.4L550.1 164.5L553.0 165.9L554.4 165.2L555.7 163.9L555.1 161.8L555.9 160.4L557.9 159.1L559.8 158.8L563.6 159.3L564.5 160.6L565.6 160.6L566.5 161.1L569.2 161.4L569.9 162.3L573.6 162.3L576.3 163.0L579.0 163.8L580.3 164.2L582.5 163.4L583.6 162.6L586.0 162.3L588.0 162.7L588.8 164.1L589.4 163.2L591.6 163.8L593.8 164.0L595.2 163.3L596.0 162.4L595.8 162.2L596.5 160.9L597.1 158.8L597.5 158.1L597.6 158.1L598.6 155.8L599.9 153.9L600.0 153.8L599.7 151.6L600.4 150.5L599.4 149.2L600.4 148.2L598.8 148.4L596.4 147.8L594.5 149.4L590.3 149.7L588.1 148.2L585.1 148.1L584.4 149.3L582.5 149.6L579.8 148.1L576.8 148.2L575.1 145.4L573.1 143.9L574.5 141.7L572.7 140.4L575.8 137.7L580.1 137.6L581.2 135.5L586.5 135.9L589.9 134.1L593.1 133.3L597.7 133.2L602.5 135.2L606.5 136.3L609.8 135.8L612.1 136.1L615.4 134.6L615.8 133.4L615.1 131.5L613.5 130.5L612.0 130.2L611.0 129.3L607.4 127.0L604.3 126.0L601.9 124.3L603.9 123.9L606.2 121.6L604.6 120.5L608.7 119.3L608.7 118.7L606.2 119.2L604.0 119.4L602.1 120.3L599.5 120.4L597.1 121.5L597.3 123.2L598.6 123.9L601.5 123.7L600.9 124.7L597.9 125.2L594.1 126.8L592.6 126.2L593.2 124.9L590.2 124.1L590.6 123.6L593.3 122.6L592.5 122.0L588.2 121.3L588.0 120.3L585.4 120.6L584.4 122.1L582.2 124.2L582.3 124.9L580.9 125.5L580.1 125.2L579.3 128.6L577.9 129.7L576.9 131.7L577.8 133.3L578.1 134.4L580.5 135.3L580.0 136.0L576.7 136.1L575.5 137.0L573.2 138.5L572.3 137.2L572.4 136.6L570.7 136.5L569.2 136.3L565.9 137.0L567.8 138.5L566.4 139.0L564.8 139.0L563.4 137.6L562.9 138.2L563.5 139.8L564.9 141.1L563.8 141.7L565.4 143.0L566.7 143.8L566.8 145.4L564.2 144.7L565.0 146.1L563.3 146.4L564.3 148.8L562.5 148.9L560.2 147.7L559.2 145.4L558.7 143.6L557.6 142.3L556.2 140.7L556.0 139.9L555.5 139.7L555.4 139.1L553.9 138.2L553.7 136.9L553.9 135.0L554.3 134.1L553.8 133.7L553.2 133.5L552.5 132.6L551.3 132.0L548.6 131.0L547.0 130.0L544.5 129.1L542.2 127.1L542.7 126.9L541.4 125.7L541.4 124.8L539.6 124.4L538.8 125.5L537.9 124.6L538.0 123.7L538.1 123.6L538.7 123.4L536.5 123.0L534.2 123.9L534.4 125.3L534.1 126.1L535.0 127.5L537.6 128.9L539.0 131.2L542.1 133.5L544.2 133.4L544.9 134.1L544.1 134.6L546.6 135.6L548.7 136.5L551.0 137.9L551.3 138.4L550.8 139.4L549.3 138.1L546.9 137.7L545.7 139.5L547.7 140.5L547.4 141.9L546.2 142.1L544.7 144.5L543.6 144.7L543.6 143.8L544.1 142.4L544.7 141.8L543.7 140.2L542.8 138.8L541.7 138.4L540.8 137.2L539.1 136.7L537.9 135.6L535.8 135.4L533.6 134.2L531.1 132.3L529.2 130.7L528.3 128.0L527.0 127.7L524.7 126.8L523.4 127.1L521.8 128.4L520.7 128.6L518.1 130.2L512.7 129.4L508.6 130.3L508.3 132.0L508.4 133.6L505.8 135.5L502.3 136.1L502.0 137.0L500.3 138.5L499.2 140.8L500.3 142.4L498.7 143.6L498.1 145.4L496.0 146.0L494.0 148.1L490.5 148.2L487.9 148.1L486.1 149.1L485.1 150.1L483.7 149.9L482.7 149.0L481.9 147.4L479.3 147.0L478.2 147.7L476.7 147.3L475.3 147.6L475.7 145.4L475.4 143.7L474.2 143.4L473.5 142.4L473.8 140.6L474.9 139.6L475.1 138.4L475.6 136.8L475.6 135.6L475.0 134.6L474.9 133.7L475.0 131.7L473.9 130.5L477.8 128.5L481.2 129.0L485.0 129.0L487.9 129.4L490.2 129.3L494.7 129.4L496.2 127.7L496.7 122.2L493.8 119.3L491.8 117.9L487.5 116.8L487.2 114.8L490.8 114.2L495.5 114.9L494.6 111.7L497.3 112.9L503.7 110.8L504.6 108.5L507.0 107.9L509.2 107.4L510.6 106.6L513.1 102.5L516.9 101.4L519.2 101.4L519.7 100.9L522.0 100.7L522.6 101.3L524.4 99.9L523.8 98.9L523.7 97.3L522.6 95.8L522.5 92.9L522.9 92.2L523.7 91.4L526.2 91.2L527.2 90.4L529.4 89.6L529.3 91.1L528.5 92.0L528.8 92.7L530.3 93.2L529.6 94.2L528.8 93.9L526.8 95.9L527.6 97.3L527.6 98.3L530.4 99.0L530.4 100.0L533.2 99.5L534.8 98.7L537.9 99.8L539.2 100.7L541.1 99.9L545.5 98.6L549.0 97.6L551.7 98.1L551.9 98.8L554.6 98.8L555.2 97.6L559.1 96.7L558.5 94.4L558.6 92.3L559.9 90.5L562.6 89.6L564.8 91.6L567.0 91.6L567.5 89.5L567.9 87.8L566.8 88.2L565.1 87.2L564.8 85.6L568.3 84.8L571.8 84.4L574.9 84.9L577.7 84.8L580.9 83.3L578.0 81.9L572.9 82.2L568.0 83.2L563.5 83.8L561.9 82.2L559.2 81.3L559.8 78.6L558.5 76.1L559.8 74.5L562.3 72.7L568.7 69.7L570.6 69.1L570.3 68.0L566.4 66.6L561.6 67.4L558.9 69.4L559.4 71.1L554.9 73.3L549.6 75.7L547.6 79.6L549.5 81.6L552.2 83.1L549.6 86.2L546.7 86.9L545.7 91.6L544.1 94.2L540.7 93.9L539.2 96.1L536.0 96.2L535.1 93.6L532.7 90.4L530.6 86.5L528.8 84.8L523.3 88.0L519.6 88.7L515.7 87.3L514.7 84.3L513.9 77.9L516.4 76.1L523.8 73.7L529.2 70.9L534.3 67.0L541.0 61.6L545.7 59.5L553.3 56.1L559.4 54.8L564.0 55.0L568.2 52.7L573.3 52.8L578.2 52.3L586.9 54.3L583.3 55.0L586.4 56.8L589.3 55.8L593.8 57.5L601.4 58.2L611.9 61.3L614.1 62.6L614.2 64.5L611.2 65.9L606.6 66.7L594.2 64.6L592.2 64.9L596.7 66.9L597.1 71.1L600.6 71.9L602.8 72.6L603.2 71.3L601.4 70.1L603.3 69.0L610.0 70.8L612.3 70.1L610.5 68.1L616.9 65.3L619.5 65.5L622.1 66.5L623.7 64.6L621.4 62.9L622.7 61.2L620.7 59.5L628.5 60.4L630.1 62.0L626.5 62.3L626.6 63.9L628.7 64.8L633.0 64.2L633.7 62.4L639.5 61.1L649.2 58.7L651.3 58.9L648.6 60.6L652.0 60.8L654.0 59.9L659.2 59.8L663.3 58.7L666.5 60.3L669.7 58.5L666.8 56.9L668.2 56.0L676.4 56.8L680.2 57.7L690.3 60.9L692.2 59.4L689.3 57.9L689.3 57.3L685.9 57.1L686.8 55.8L685.3 53.6L685.3 52.7L690.4 50.2L692.2 47.7L694.3 47.1L701.6 47.8L702.2 49.4L699.6 51.6L701.3 52.5L702.2 54.5L701.6 58.3L704.6 60.0L703.4 61.8L698.0 65.8L701.2 66.2L702.3 65.2L705.3 64.5L706.1 63.1L708.5 61.8L706.9 60.2L708.2 58.4L705.1 58.1L704.4 56.6L706.7 53.8L703.1 51.5L708.0 49.7L707.4 47.7L708.8 47.6L710.2 49.2L709.1 51.8L712.1 52.4L710.8 50.3L715.5 49.3L721.3 49.1L726.4 50.7L723.9 48.4L723.6 45.4L728.5 44.9L735.2 45.0L741.2 44.6L738.9 43.2L742.1 41.3L745.3 41.3L750.7 39.9L758.1 39.5L759.0 38.8L766.3 38.5L768.6 39.1L774.8 37.6L779.9 37.7L780.7 36.5L783.3 35.3L789.9 34.2L794.6 35.1L790.8 35.8L797.1 36.2ZM636.4 135.3L637.8 137.3L639.1 137.4L640.0 138.2L637.7 138.4L637.2 140.6L636.7 141.5L635.7 142.2L635.8 143.6L636.7 145.6L639.3 146.2L641.2 147.6L645.2 148.1L649.5 147.3L649.8 146.7L649.3 144.7L649.7 141.8L647.5 140.9L648.2 139.0L646.4 138.8L647.0 136.5L649.6 137.1L652.0 136.2L650.0 134.6L649.2 133.0L647.0 133.7L646.7 135.7L645.8 133.9L645.7 133.3L646.4 132.1L645.8 131.1L642.6 130.2L641.4 127.7L639.8 127.0L639.7 126.1L642.4 126.3L642.5 124.3L644.9 123.9L647.3 124.3L647.8 121.6L647.3 119.9L644.6 120.0L642.2 119.3L639.0 120.5L636.4 121.1L635.1 122.8L632.4 123.2L629.7 126.1L632.2 128.7L631.9 130.6L635.0 133.9L636.4 135.3ZM239.3 34.7L238.1 34.7L232.9 34.6L232.1 33.8L237.7 33.8L239.7 34.3L239.3 34.7ZM193.9 34.2L188.7 35.0L184.6 34.1L186.9 33.2L190.9 32.9L194.8 33.3L193.9 34.2ZM568.7 33.7L562.5 34.9L557.6 34.2L559.5 33.5L557.8 32.6L563.6 32.1L564.7 33.1L568.7 33.7ZM195.4 31.7L192.0 32.2L187.4 32.2L187.4 31.8L190.3 31.0L191.8 31.1L195.4 31.7ZM233.8 33.2L229.7 33.7L227.4 33.1L226.2 32.1L226.0 30.9L229.6 31.0L231.2 31.2L234.6 32.2L233.8 33.2ZM222.1 32.4L223.1 33.6L218.6 33.3L214.0 32.4L207.8 32.3L210.5 31.5L207.2 30.8L207.0 29.7L212.4 30.1L219.9 31.1L222.1 32.4ZM791.9 32.5L776.2 33.6L781.3 29.9L783.6 29.6L785.7 29.8L792.7 31.4L791.9 32.5ZM550.7 28.6L559.8 30.7L552.9 31.8L551.3 33.8L548.9 34.3L547.6 36.6L544.2 36.7L538.2 35.1L540.7 34.1L536.6 33.3L531.2 30.9L529.0 28.7L536.6 27.7L538.1 28.7L542.1 28.7L543.1 27.7L547.2 27.6L550.7 28.6ZM570.7 26.6L576.1 27.6L572.0 29.1L564.0 29.4L555.8 29.0L555.3 28.2L551.3 28.2L548.2 26.9L556.8 26.1L560.9 26.8L563.7 26.0L570.7 26.6ZM642.0 26.3L638.3 26.6L635.8 26.8L635.4 27.3L632.2 27.7L629.2 27.1L630.8 26.2L624.6 26.1L630.0 25.6L634.2 25.6L634.8 26.3L636.4 25.7L639.0 25.2L643.1 25.8L642.0 26.3ZM777.6 30.9L771.5 31.2L763.8 30.4L759.2 29.4L757.1 27.4L753.3 26.8L760.5 24.9L766.5 24.3L771.9 25.7L778.3 28.4L777.6 30.9ZM258.3 28.7L261.6 29.6L257.8 30.4L252.7 32.5L247.8 32.7L242.0 32.4L239.0 31.2L239.1 30.2L241.3 29.5L236.2 29.5L233.1 28.6L231.4 27.3L233.3 26.1L235.2 25.3L238.1 25.1L236.8 24.4L243.3 24.3L246.9 25.8L251.5 26.4L256.1 26.9L258.3 28.7ZM309.7 19.1L317.1 19.4L323.1 19.7L328.2 20.5L328.1 21.2L321.3 22.4L314.6 23.0L312.1 23.6L318.1 23.6L311.6 25.3L307.0 26.1L302.3 28.3L296.5 28.8L294.8 29.4L286.4 29.7L290.2 30.0L288.3 30.5L290.6 31.9L287.9 32.8L283.6 33.6L282.3 34.7L278.4 35.5L278.8 36.2L283.6 36.0L283.6 36.7L276.2 38.4L269.0 37.6L260.8 38.1L256.7 37.7L251.4 37.6L251.1 36.2L256.2 35.6L254.8 33.6L256.5 33.4L264.0 34.6L260.2 32.8L255.7 32.3L257.9 31.2L262.8 30.6L263.6 29.6L259.7 28.5L258.5 27.1L266.1 27.2L268.3 27.5L272.6 26.5L266.4 26.2L256.7 26.3L251.8 25.4L249.4 24.3L246.2 23.5L245.6 22.5L249.7 22.0L253.0 21.9L258.4 21.4L262.5 20.4L265.9 20.6L268.9 21.3L271.1 19.8L274.7 19.4L279.7 19.1L288.2 19.0L289.7 19.3L297.7 18.8L303.7 19.0L309.7 19.1ZM424.7 18.0L442.1 20.2L437.0 21.3L426.3 21.4L411.4 21.7L412.8 22.2L422.6 21.9L431.0 22.8L436.4 22.0L438.7 23.0L435.6 24.6L442.7 23.5L456.2 22.5L464.5 23.0L466.1 24.2L454.8 26.2L453.2 26.8L444.3 27.3L450.7 27.4L447.5 29.4L445.3 31.2L445.4 34.3L448.7 36.2L444.3 36.3L439.8 37.1L444.9 38.6L445.6 41.0L442.6 41.2L446.2 43.6L440.0 43.8L443.2 45.0L442.3 45.9L438.4 46.4L434.5 46.4L438.0 48.3L438.1 49.5L432.6 48.3L431.1 49.1L434.9 49.8L438.5 51.5L439.6 53.7L434.6 54.2L432.5 53.2L429.0 51.6L430.0 53.5L426.8 54.9L434.1 55.0L437.9 55.2L430.5 57.6L422.9 59.8L414.8 60.8L411.7 60.8L408.9 61.8L405.0 64.8L399.0 66.7L397.1 66.8L393.4 67.5L389.4 68.2L387.0 69.9L387.0 71.8L385.6 73.7L381.1 75.9L382.2 78.1L380.9 80.3L379.5 83.1L375.6 83.2L371.5 81.0L365.9 80.9L363.2 79.4L361.4 76.7L356.6 73.3L355.2 71.4L354.8 69.0L350.9 66.4L351.9 64.3L350.1 63.4L352.8 60.1L357.0 59.1L358.1 57.9L358.7 55.8L355.5 56.7L354.0 57.1L351.5 57.5L348.1 56.6L347.9 54.8L349.0 53.3L351.6 53.2L357.2 54.0L352.5 52.2L350.0 51.3L347.2 51.6L344.9 51.0L348.0 48.4L346.3 47.3L344.1 45.4L340.8 42.5L337.2 41.4L337.3 40.2L329.8 38.6L323.9 38.4L316.5 38.5L309.7 38.7L306.5 37.8L301.7 36.1L309.0 35.2L314.5 35.1L302.7 34.3L296.4 33.2L296.8 32.1L307.3 30.8L317.5 29.5L318.5 28.4L311.0 27.5L313.5 26.3L323.1 24.4L327.1 24.1L326.0 22.9L332.5 22.1L341.1 21.7L349.6 21.7L352.7 22.5L360.0 21.0L366.7 22.0L370.6 22.3L376.3 23.2L369.7 21.7L370.1 20.5L379.4 18.8L389.2 18.9L392.7 17.9L402.5 17.7L424.7 18.0Z";
function renderGeo(host){
  if(!host){ return; }
  var geo = (DASH && DASH.geo) || [];
  var W = 1000, H = 500, sx = 854, sy = 147;      // 한국(서울) 좌표
  function gx(lon){ return +(((lon + 180) / 360) * W).toFixed(1); }
  function gy(lat){ return +(((90 - lat) / 180) * H).toFixed(1); }
  if(!geo.length){
    host.innerHTML = '<div class="hempty">아직 나라별 공격 데이터가 없어요. 출처 조회(설정 ip_lookup)가 켜져 있어야 나라가 보여요.</div>';
    return;
  }
  var land = '<path class="gland" d="' + WORLD_LAND + '"/>';
  var grid = '', lon, lat;
  for(lon = -150; lon <= 150; lon += 30){ grid += '<line class="ggrid" x1="' + gx(lon) + '" y1="0" x2="' + gx(lon) + '" y2="' + H + '"/>'; }
  for(lat = -60; lat <= 60; lat += 30){ grid += '<line class="ggrid" x1="0" y1="' + gy(lat) + '" x2="' + W + '" y2="' + gy(lat) + '"/>'; }
  var top = geo.slice(0, 12), maxc = top[0].count || 1, arcs = '', pts = '', labels = '';
  // 라벨 겹침 회피 — 글자 폭을 재서 이미 놓인 라벨과 안 겹치는 자리를 찾는다
  var placed = [];
  function wof(t){ var w = 0; for(var i = 0; i < t.length; i++){ w += t.charCodeAt(i) > 0x2000 ? 10.5 : 6.5; } return w; }
  function hit(a, b){ return !(a.x2 < b.x1 || a.x1 > b.x2 || a.y2 < b.y1 || a.y1 > b.y2); }
  function place(cx, cy, w, anc){
    var x1 = anc === 'middle' ? cx - w / 2 : (anc === 'end' ? cx - w : cx);
    var box = { x1: x1 - 2, y1: cy - 12, x2: x1 + w + 2, y2: cy + 3 };
    for(var i = 0; i < placed.length; i++){ if(hit(box, placed[i])){ return null; } }
    return box;
  }
  // 한국(타겟) 라벨은 먼저 자리 확보
  placed.push({ x1: sx - wof('한국 (우리 서버)') / 2 - 2, y1: sy + 8, x2: sx + wof('한국 (우리 서버)') / 2 + 2, y2: sy + 24 });
  top.forEach(function(g){
    var x1 = gx(g.lon), y1 = gy(g.lat);
    var mx = (x1 + sx) / 2, my = (y1 + sy) / 2 - Math.abs(x1 - sx) * 0.22 - 24;   // 위로 띄운 곡선
    var d = 'M' + x1 + ' ' + y1 + ' Q' + mx.toFixed(1) + ' ' + my.toFixed(1) + ' ' + sx + ' ' + sy;
    var dur = (2.6 - Math.min(g.count / maxc, 1) * 1.2).toFixed(1);               // 많이 올수록 빠르게
    arcs += '<path class="garc" d="' + d + '"/>'
      + '<circle class="gdot" r="3.2"><animateMotion dur="' + dur + 's" repeatCount="indefinite" path="' + d + '"/></circle>';
    var r = 3 + Math.round(Math.min(g.count / maxc, 1) * 4);
    pts += '<circle class="gsrc" cx="' + x1 + '" cy="' + y1 + '" r="' + r + '"><title>' + esc(g.country_ko) + ' · ' + g.count + '건</title></circle>';
    var txt = g.country_ko + ' ' + g.count, w = wof(txt);
    // 후보: 위 · 아래 · 더 위 · 더 아래 · 오른쪽 · 왼쪽 순으로 안 겹치는 자리
    var cand = [[x1, y1 - r - 5, 'middle'], [x1, y1 + r + 13, 'middle'], [x1, y1 - r - 18, 'middle'],
                [x1, y1 + r + 26, 'middle'], [x1 + r + 6, y1 + 4, 'start'], [x1 - r - 6, y1 + 4, 'end']];
    for(var c = 0; c < cand.length; c++){
      var box = place(cand[c][0], cand[c][1], w, cand[c][2]);
      if(box){
        placed.push(box);
        labels += '<text class="glab" x="' + cand[c][0].toFixed(1) + '" y="' + cand[c][1].toFixed(1) + '" text-anchor="' + cand[c][2] + '">' + esc(txt) + '</text>';
        break;
      }   // 자리가 없으면 라벨 생략(점 hover 로 확인) — 겹쳐서 안 보이는 것보다 낫다
    }
  });
  pts += labels;
  var tgt = '<circle class="gpulse" cx="' + sx + '" cy="' + sy + '" r="5"><animate attributeName="r" values="5;26" dur="1.8s" repeatCount="indefinite"/><animate attributeName="opacity" values="0.7;0" dur="1.8s" repeatCount="indefinite"/></circle>'
    + '<circle class="gtgt" cx="' + sx + '" cy="' + sy + '" r="5"/>'
    + '<text class="gtlab" x="' + sx + '" y="' + (sy + 20) + '" text-anchor="middle">한국 (우리 서버)</text>';
  host.innerHTML = '<svg class="gmap" viewBox="0 0 ' + W + ' ' + H + '" width="100%">'
    + '<rect x="0" y="0" width="' + W + '" height="' + H + '" class="gocean"/>' + land + grid + arcs + pts + tgt + '</svg>';
}
// 차단 추천 — 여러 날 반복한 '확실한 공격자'만 근거와 함께(실제 차단은 사람이 누름)
var CANDS = [], REC_OPEN = false;
function openBlockRec(){
  REC_OPEN = true; HISTORY_OPEN = false; DELETED_OPEN = false; TRENDS_OPEN = false;
  showModal('🚫 차단 추천 <span class="rtag">여러 날 반복 · 통신사 IP 제외</span>', '<div class="hempty">불러오는 중…</div>', true);
  renderBlockRec();
}
function renderBlockRec(){
  if(!document.getElementById('m-body')){ return; }
  if(!CANDS.length){
    document.getElementById('m-body').innerHTML = '<div class="hempty">지금은 추천할 공격자가 없어요 👍 (며칠에 걸쳐 끈질기게 반복하는 확실한 IP만 올라와요)</div>';
    return;
  }
  document.getElementById('m-body').innerHTML =
    '<div class="disc">여러 날에 걸쳐 반복한 <b>확실한 공격자</b>만 골랐어요. 통신사·가정 IP는 직원·고객이 막힐 수 있어 <b>뺐어요</b>. '
    + '차단은 사람이 직접 눌러요(바로 차단되진 않아요).</div>'
    + '<div class="hscroll"><table class="ltab"><thead><tr><th>IP</th><th>출처</th><th>반복</th><th>확신</th><th>근거</th><th></th></tr></thead><tbody>'
    + CANDS.map(function(c, i){
        var cf = c.confidence === '높음' ? '<span class="lv alert">높음</span>' : '<span class="lv watch">보통</span>';
        return '<tr><td class="mono">' + esc(c.ip) + '</td><td>' + esc(c.where || '-') + '</td>'
          + '<td class="mono">' + c.count + '회 · ' + c.days + '일</td><td>' + cf + '</td>'
          + '<td class="why">' + esc((c.reasons || []).join(' · ')) + '</td>'
          + '<td style="white-space:nowrap">'
          + '<button class="lbtn" onclick="doBlock(&#39;' + esc(c.ip) + '&#39;,&#39;ip&#39;,0)">🚫 차단</button> '
          + '<button class="lbtn" onclick="doTrust(&#39;' + esc(c.ip) + '&#39;)">🟢 관찰(신뢰)</button> '
          + '<button class="lbtn" onclick="openIpTimeline(&#39;' + esc(c.ip) + '&#39;)">기록</button></td></tr>';
      }).join('') + '</tbody></table></div>';
}
// 공격 추이 현황 — 그래프만 모은 별도 화면
var TRENDS_OPEN = false;
function openTrends(){
  TRENDS_OPEN = true; HISTORY_OPEN = false; DELETED_OPEN = false;
  showModal('📈 공격 추이 현황 <span class="rtag">외부 공격 기준 · 사내 제외</span>',
    '<div class="tsec"><h4>최근 24시간 <span class="tssub">1시간 단위</span></h4>'
    + '<div id="t24" class="trend"></div><div id="t24ax" class="trendaxis"></div></div>'
    + '<div class="tsec"><h4>최근 7일 <span class="tssub">하루 단위</span></h4>'
    + '<div id="t7" class="trend"></div><div id="t7ax" class="trendaxis"></div></div>'
    + '<div class="tsec"><h4>유형별 분포 <span class="tssub">무엇으로 들어오나</span></h4>'
    + '<div id="tkind" class="kindbars"></div></div>', true);
  renderTrendsBody();
}
function renderTrendsBody(){
  if(!DASH){ return; }
  renderLine(document.getElementById('t24'), document.getElementById('t24ax'), DASH.trend, 3);
  renderLine(document.getElementById('t7'), document.getElementById('t7ax'), DASH.trend7, 1);
  renderKindBars(document.getElementById('tkind'), DASH.kind_counts);
}
function renderTop(d){
  var ips = d.top_ips || [], paths = d.top_paths || [];
  var maxI = ips.length ? ips[0].count : 1;
  var maxP = paths.length ? paths[0].count : 1;
  var ipRows = ips.length ? ips.map(function(x){
    var w = Math.max(6, Math.round(x.count / maxI * 100));
    return '<div class="prow ' + (x.level === 'alert' ? 'alert' : '') + '" title="클릭=이 IP로 검색" '
      + 'onclick="openIpTimeline(&#39;' + esc(x.ip) + '&#39;)">'
      + '<span class="bar" style="width:' + w + '%"></span>'
      + '<span class="lbl">' + esc(x.ip) + inBadge(x.ip) + whereHtml(x.ip) + '</span><span class="cnt">' + x.count + '</span></div>';
  }).join('') : '<div class="pempty">아직 없음 👍</div>';
  var pathRows = paths.length ? paths.map(function(x){
    var w = Math.max(6, Math.round(x.count / maxP * 100));
    return '<div class="prow" title="클릭=이 경로로 검색" '
      + 'onclick="onSearch(&#39;' + esc(x.path) + '&#39;, true)">'
      + '<span class="bar" style="width:' + w + '%"></span>'
      + '<span class="lbl">' + esc(x.path) + '</span><span class="cnt">' + x.count + '</span></div>';
  }).join('') : '<div class="pempty">아직 없음 👍</div>';
  document.getElementById('toppanels').innerHTML =
      '<div class="panel"><h3>🎯 가장 많이 공격한 IP</h3>' + ipRows + '</div>'
    + '<div class="panel"><h3>📂 가장 많이 노린 경로</h3>' + pathRows + '</div>';
}

// 신뢰(오탐) IP 띠 — 각 IP 옆에 '다시 탐지'(되돌리기) 버튼
// 위협 신호(끈질긴 공격자·분산 스캔)만 항상 보이고, 나머지 안내(사내 제외·차단/신뢰)는 접는다
var MORE_OPEN = false;
(function(){ try { MORE_OPEN = localStorage.getItem('ls-more') === '1'; } catch(e){} })();
function updateMore(){
  var btn = document.getElementById('moreBtn'), wrap = document.getElementById('moreWrap');
  if(!btn || !wrap){ return; }
  var hn = document.getElementById('hidenote'), mg = document.getElementById('manage');
  var has = (hn && hn.innerHTML) || (mg && mg.innerHTML);   // 접이식 안에 보여줄 게 있나
  if(!has){ btn.style.display = 'none'; wrap.style.display = 'none'; return; }
  btn.style.display = '';
  wrap.style.display = MORE_OPEN ? '' : 'none';
  btn.innerHTML = (MORE_OPEN ? '▾ 상태·관리 접기' : '▸ 상태·관리 보기')
    + '<span class="msub">사내 제외 · 차단 · 신뢰</span>';
}
function toggleMore(){
  MORE_OPEN = !MORE_OPEN;
  try { localStorage.setItem('ls-more', MORE_OPEN ? '1' : '0'); } catch(e){}
  updateMore();
}
// 관리 정보(차단·신뢰)를 한 줄로 합쳐 — 덜 중요한 정보라 공간을 적게
function renderManage(){
  var el = document.getElementById('manage'); if(!el){ return; }
  if(!BLOCKED.length && !TRUSTED.length){ el.className = ''; el.innerHTML = ''; return; }
  el.className = 'manage';
  var parts = '';
  if(BLOCKED.length){
    parts += '<span class="mgrp"><span class="mlab blk">🚫 차단 ' + BLOCKED.length + '</span>'
      + BLOCKED.map(function(ip){ return '<span class="bchip">' + esc(ip)
          + '<button onclick="unblockIp(&#39;' + esc(ip) + '&#39;)">해제</button></span>'; }).join('') + '</span>';
  }
  if(TRUSTED.length){
    parts += '<span class="mgrp"><span class="mlab tru">✅ 신뢰 ' + TRUSTED.length + '</span>'
      + TRUSTED.map(function(ip){ return '<span class="bchip">' + esc(ip)
          + '<button onclick="untrustIp(&#39;' + esc(ip) + '&#39;)">다시 탐지</button></span>'; }).join('') + '</span>';
  }
  el.innerHTML = parts;
}

// 종류별 보기 탭 — 현재 타임라인에서 유형별 개수를 세어 버튼으로
function renderFilters(){
  var counts = {}, order = [];
  LAST.forEach(function(e){
    if(!(e.kind in counts)){ counts[e.kind] = 0; order.push(e.kind); }
    counts[e.kind]++;
  });
  KINDS = order;
  if(FILTER !== '전체' && order.indexOf(FILTER) < 0){ FILTER = '전체'; }
  var h = '<button class="fbtn' + (FILTER === '전체' ? ' on' : '')
        + '" onclick="setFilter(-1)">전체<b>' + LAST.length + '</b></button>';
  order.forEach(function(k, idx){
    h += '<button class="fbtn' + (FILTER === k ? ' on' : '')
       + '" onclick="setFilter(' + idx + ')">' + esc(k) + '<b>' + counts[k] + '</b></button>';
  });
  document.getElementById('filters').innerHTML = h;
}
function setFilter(idx){ FILTER = (idx < 0) ? '전체' : KINDS[idx]; renderFilters(); renderRows(); }

// 검색창 입력(또는 Top 패널 클릭). focus=true면 검색창에 값을 채워 맞춰 준다.
function onSearch(v, focus){
  SEARCH = (v || '').toLowerCase().trim();
  if(focus){ var s = document.getElementById('search'); if(s){ s.value = v; } }
  renderRows();
}
function matchSearch(e){
  if(!SEARCH){ return true; }
  return (e.ip + ' ' + e.path + ' ' + (e.ua || '') + ' ' + e.kind).toLowerCase().indexOf(SEARCH) >= 0;
}

// 타임라인 표 — FILTER + 검색어로 추려 그린다(원래 인덱스를 유지해 상세창이 정확히 열림)
function renderRows(){
  var out = [], shown = 0;
  for(var i = 0; i < LAST.length; i++){
    var e = LAST[i];
    if(FILTER !== '전체' && e.kind !== FILTER){ continue; }
    if(!matchSearch(e)){ continue; }
    shown++;
    var cls = e.severity === '위험' ? 'alert' : 'watch';   // 위험=빨강, 경고=주황
    var kpill = '<span class="kpill ' + cls + '"><span class="sdot"></span>' + esc(e.kind) + '</span>';
    if(e.edge_blocked){ kpill += ' <span class="badge edge" title="앞단(Caddy)에서 거절 — 앱까지 안 감">🛡 앞단 차단</span>'; }
    var tool = e.tool ? ' <span class="badge watch">도구</span>' : '';
    var blk = (BLOCKED.indexOf(e.ip) >= 0) ? ' <span class="badge blk">차단됨</span>' : '';
    var chk = SEL[rowKey(e)] ? ' checked' : '';
    out.push('<tr class="clk ' + cls + (chk ? ' sel' : '') + '" onclick="openDetail(' + i + ')">'
      + '<td class="chkcol"><input type="checkbox" class="rchk"' + chk
      + ' onclick="event.stopPropagation();toggleSel(' + i + ')"></td>'
      + '<td class="ip when">' + whenHtml(e) + '</td>'
      + '<td class="ip">' + esc(e.ip) + inBadge(e.ip) + whereHtml(e.ip) + blk + '</td>'
      + '<td class="path">' + esc(e.path) + '</td>'
      + '<td>' + kpill + tool + '</td>'
      + '<td class="st">' + e.status + '</td>'
      + '</tr>');
  }
  document.getElementById('rows').innerHTML = out.length ? out.join('')
    : '<tr><td colspan="6" class="empty">' + (SEARCH ? '검색 결과가 없습니다' : '해당 종류의 공격 기록이 없습니다 👍') + '</td></tr>';
  renderSelBar();
  syncSelAll();
}

// ── 여러 건 선택 삭제 ── (선택은 줄 고유키로 기억 → 새로고침돼도 체크 유지)
var SEL = {};
function rowKey(e){ return (e.ip || '') + '|' + (e.ts_iso || '') + '|' + (e.path || '') + '|' + e.status; }
function selItems(){
  var out = [];
  for(var k in SEL){ var e = SEL[k]; out.push({ts: e.ts_iso || '', ip: e.ip, path: e.path, status: e.status}); }
  return out;
}
function selCount(){ return Object.keys(SEL).length; }
function toggleSel(i){
  var e = LAST[i]; if(!e){ return; }
  var k = rowKey(e);
  if(SEL[k]){ delete SEL[k]; } else { SEL[k] = e; }
  renderRows();   // 선택 표시·선택바·전체선택 체크를 한 번에 갱신
}
function toggleSelAll(box){
  // 지금 '보이는'(필터·검색 통과) 줄 전체를 선택/해제
  var any = box.checked;
  for(var i = 0; i < LAST.length; i++){
    var e = LAST[i];
    if(FILTER !== '전체' && e.kind !== FILTER){ continue; }
    if(!matchSearch(e)){ continue; }
    var k = rowKey(e);
    if(any){ SEL[k] = e; } else { delete SEL[k]; }
  }
  renderRows();
}
function syncSelAll(){
  var box = document.getElementById('selall'); if(!box){ return; }
  var vis = 0, sel = 0;
  for(var i = 0; i < LAST.length; i++){
    var e = LAST[i];
    if(FILTER !== '전체' && e.kind !== FILTER){ continue; }
    if(!matchSearch(e)){ continue; }
    vis++; if(SEL[rowKey(e)]){ sel++; }
  }
  box.checked = vis > 0 && sel === vis;
  box.indeterminate = sel > 0 && sel < vis;
}
function clearSel(){ SEL = {}; renderRows(); }
function renderSelBar(){
  var n = selCount();
  var el = document.getElementById('selbar');
  if(!n){ el.className = 'selbar'; el.innerHTML = ''; return; }
  el.className = 'selbar on';
  el.innerHTML = '<span><b>' + n + '건</b> 선택됨</span>'
    + '<button class="selbtn del" onclick="doDeleteSelected()">🗑 선택 삭제</button>'
    + '<button class="selbtn" onclick="clearSel()">선택 해제</button>';
  syncSelAll();
}
function doDeleteSelected(){
  var items = selItems(); if(!items.length){ return; }
  askConfirm({title:'선택 삭제', confirmLabel:'삭제', danger:true, twoStep:false,
    lines:[items.length + '건을 목록에서 지웁니다.', '삭제함으로 옮겨져 복구할 수 있어요.']})
    .then(function(ok){
      if(!ok){ return; }
      postJSON('/api/log/delete_many', {items: items}).then(function(res){
        SEL = {};
        showUndo((res.ok ? '✅ ' : '⚠ ') + (res.message || ''),
          res.ok ? function(){ postJSON('/api/log/restore_many', {items: items}).then(function(){ tick(); }); } : null);
        afterAction();
      });
    });
}

// ── 조치 공통 도구: 서버 요청 / 한 번 더 묻는 확인창 / 되돌리기 토스트 ──
var LS_TOKEN = '__LS_TOKEN__';   // 서버가 화면을 내줄 때 심는 비밀 표(조치 요청 확인용)
function postJSON(url, obj){
  return fetch(url, {method:'POST', headers:{'Content-Type':'application/json', 'X-LogSentry-Token': LS_TOKEN},
                     body: JSON.stringify(obj)})
    .then(function(r){
      if(r.status === 403){   // 상황판이 다시 켜져 비밀 표가 바뀐 경우가 대부분
        return {ok:false, message:'상황판이 다시 시작돼서 보안 표가 바뀌었어요. Ctrl+Shift+R 로 새로고침한 뒤 다시 눌러주세요.'};
      }
      return r.json();
    })
    .catch(function(){ return {ok:false, message:'요청 실패 — 서버 연결을 확인하세요.'}; });
}
// 사내·이 PC 주소인가 — 화면에 '사내' 표시(공격자로 오해하지 않게). 정규식 없이(파이썬 문자열 안이라 역슬래시 회피)
// 공격 IP 출처 표시 — IP 옆 작은 꼬리표(나라 · 종류). 등록 정보는 남이 쓴 글이라 반드시 esc.
function whereHtml(ip){
  var i = IPINFO[ip];
  if(!i || !i.ok){ return ''; }
  var c = i.country_ko || i.country || '';
  var t = (c ? c + ' · ' : '') + (i.kind_short || '');
  var tip = [i.kind_label, i.org, i.net, i.rdns].filter(function(x){ return x; }).join(' · ');
  return ' <span class="where k-' + esc(i.kind || 'unknown') + '" title="' + esc(tip) + '">' + esc(t) + '</span>';
}
// 상세창용 출처 줄들(출처·네트워크·역방향 이름·추정 유형)
function ipDetailRows(ip){
  if(isLocalIp(ip)){ return '<div class="k">출처</div><div class="v">사내·사설 주소 (밖에 조회하지 않음)</div>'; }
  if(!IP_LOOKUP){ return ''; }
  var i = IPINFO[ip];
  if(!i){ return '<div class="k">출처</div><div class="v knote">조회 중… 잠시 뒤 다시 열어 보세요</div>'; }
  if(!i.ok){ return '<div class="k">출처</div><div class="v knote">조회 실패 — 1시간 뒤 자동으로 다시 시도</div>'; }
  var c = (i.country_ko || '') + (i.country ? ' (' + i.country + ')' : '');
  return '<div class="k">출처</div><div class="v">' + esc(c || '나라 정보 없음') + (i.org ? ' · ' + esc(i.org) : '') + '</div>'
    + '<div class="k">네트워크</div><div class="v ip">' + esc(i.net || '-') + (i.cidr ? ' · ' + esc(i.cidr) : '') + '</div>'
    + (i.rdns ? '<div class="k">역방향 이름</div><div class="v ip">' + esc(i.rdns) + '</div>' : '')
    + '<div class="k">추정 유형</div><div class="v"><span class="where k-' + esc(i.kind || 'unknown') + '">'
    + esc(i.kind_label || '') + '</span> <span class="knote">' + esc(i.kind_note || '') + '</span></div>';
}
function isLocalIp(ip){
  ip = String(ip || '');
  if(ip === '::1' || ip.indexOf('fe80:') === 0 || ip.indexOf('fc') === 0 || ip.indexOf('fd') === 0){ return true; }
  var p = ip.split('.');
  if(p.length !== 4){ return false; }
  var a = parseInt(p[0], 10), b = parseInt(p[1], 10);
  return a === 10 || a === 127 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31);
}
function inBadge(ip){ return isLocalIp(ip) ? ' <span class="badge in" title="사무실 안 또는 이 PC 주소">사내</span>' : ''; }
// 타임라인 날짜·시각 — 오늘이면 '오늘', 아니면 '월-일'
function pad2(n){ return (n < 10 ? '0' : '') + n; }
function todayStr(){ var d = new Date(); return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()); }
function whenHtml(e){
  var day = String(e.ts_iso || '').slice(0, 10);
  if(day.length !== 10){ return esc(e.time); }
  var label = (day === todayStr()) ? '오늘' : day.slice(5);
  return '<span class="day">' + esc(label) + '</span>' + esc(e.time);
}
function subnet24(ip){ var p = ip.split('.'); return p[0]+'.'+p[1]+'.'+p[2]+'.0/24'; }

// 한 번 더 묻는 확인창(심각한 건 twoStep=첫 클릭은 '한 번 더'). 약속(Promise)으로 true/false 반환.
function askConfirm(opts){
  return new Promise(function(resolve){
    var ov = document.getElementById('confirm');
    var btn = document.getElementById('cf-ok');
    var cancel = document.getElementById('cf-cancel');
    document.getElementById('cf-title').textContent = opts.title || '확인';
    document.getElementById('cf-body').innerHTML =
      (opts.lines || []).map(function(l){ return '<p>' + esc(l) + '</p>'; }).join('');
    btn.className = 'cfbtn ' + (opts.danger ? 'danger' : 'go');
    btn.textContent = opts.confirmLabel || '확인';
    var armed = !opts.twoStep;
    btn.disabled = false;
    if(opts.typeWord){                               // 확인 문구를 직접 입력해야 버튼이 살아남(전체 삭제류)
      armed = true;
      document.getElementById('cf-body').innerHTML +=
        '<p class="cf-warn">확인하려면 아래 칸에 <b>' + esc(opts.typeWord) + '</b> 라고 입력하세요.</p>'
        + '<input id="cf-type" class="cf-type" autocomplete="off" placeholder="' + esc(opts.typeWord) + '">';
      btn.disabled = true;
      var inp = document.getElementById('cf-type');
      inp.oninput = function(){ btn.disabled = (inp.value.trim() !== opts.typeWord); };
      setTimeout(function(){ inp.focus(); }, 0);
    }
    var finish = function(v){ ov.classList.remove('on'); btn.onclick = null; cancel.onclick = null; btn.disabled = false; resolve(v); };
    btn.onclick = function(){
      if(btn.disabled){ return; }
      if(!armed){ armed = true;
        btn.textContent = '한 번 더 확인 — ' + (opts.confirmLabel || '확인');
        document.getElementById('cf-body').innerHTML +=
          '<p class="cf-warn">⚠ 되돌리려면 직접 해제해야 합니다. 정말 진행할까요?</p>';
        return; }
      finish(true);
    };
    cancel.onclick = function(){ finish(false); };
    ov.classList.add('on');
  });
}

// 조치 후 8초간 '실행 취소' 버튼을 띄운다(실수로 눌러도 되돌릴 수 있게).
var __toastTimer = null;
// ── 맨 위 신호등 + '뚫렸나?' 사고 목록 — 비전문가가 10초 안에 '괜찮은지' 알게 ──
var INCIDENTS = [], INCHIST = [], TODAY = null;
var INC_TYPE_KO = {exposure:'노출 의심', attack_ok:'공격 성공 의심', login:'수상한 로그인', honey:'미끼 접근'};
function renderLamp(d){
  INCIDENTS = d.incidents || [];
  TODAY = d.today || null;
  var el = document.getElementById('lamp');
  if(!el){ return; }
  var H = d.health || {}, probs = H.problems || [], ch = d.notify || [];
  var hist = '<button class="lbtn" onclick="openIncidentHistory()">사고 기록</button>';
  var probRows = probs.map(function(p){
    return '<div class="lrow"><span class="ltag warn">감시 이상</span><span class="ltitle">' + esc(p) + '</span></div>';
  }).join('');
  var foot = '<div class="lfoot">'
    + (ch.length ? '🔔 알림: ' + esc(ch.join('·')) + ' <button class="lbtn" onclick="testNotify()">알림 시험</button>'
                 : '🔕 알림 미설정 — 화면을 봐야만 알 수 있어요(설정 notify)')
    + (H.watching ? ' · 🩺 사이트·로그 감시 중' + (H.at ? ' (' + esc(H.at) + ')' : '') : '')
    + '</div>';
  if(INCIDENTS.length){
    el.className = 'lamp red';
    el.innerHTML = '<div class="lhead"><span class="ldot"></span><b>확인 필요 ' + INCIDENTS.length + '건</b>'
      + '<span class="lsub">막힌 시도가 아니라 실제 사고일 수 있는 기록이에요. 하나씩 보고 [확인함]을 눌러 주세요.</span>' + hist + '</div>'
      + INCIDENTS.map(function(x, i){
          return '<div class="lrow"><span class="ltag">' + esc(INC_TYPE_KO[x.type] || x.type) + '</span>'
            + '<span class="mono">' + esc(fmtTs(x.ts)) + '</span>'
            + '<span class="mono">' + esc(x.ip) + inBadge(x.ip) + whereHtml(x.ip) + '</span>'
            + '<span class="ltitle">' + esc(x.title) + '</span>'
            + '<span class="lbtns"><button class="lbtn" onclick="openIncident(' + i + ')">자세히</button>'
            + '<button class="lbtn ok" onclick="ackIncident(' + i + ', true)">확인함</button></span></div>';
        }).join('') + probRows + foot;
  } else if(probs.length){
    el.className = 'lamp orange';
    el.innerHTML = '<div class="lhead"><span class="ldot"></span><b>감시 이상 ' + probs.length + '건</b>'
      + '<span class="lsub">공격 사고는 아니지만, 사이트나 기록이 멈췄을 수 있어요. 서버를 확인해 주세요.</span>' + hist + '</div>'
      + probRows + foot;
  } else {
    el.className = 'lamp green';
    var t = TODAY ? ('오늘 공격 시도 ' + TODAY.attempts + '건 — 사고 의심 0건'
                     + (TODAY.attempts ? ' (그중 차단·거절 ' + TODAY.blocked + '건)' : '')) : '사고 의심 0건';
    el.innerHTML = '<div class="lhead"><span class="ldot"></span><b>조치 필요 없음</b><span class="lsub">'
      + esc(t) + '</span>' + hist + '</div>' + foot;
  }
  openWantedIncident();
}
function testNotify(){
  postJSON('/api/notify/test', {}).then(function(res){
    showUndo((res.ok ? '✅ 알림 시험 보냄 — ' : '⚠ ') + (res.message || ''), null);
  });
}
// 메일 바로가기(?inc=사고키)로 들어오면 그 사고 상세를 바로 연다(처음 한 번만)
var WANT_INC = (function(){ try { return new URLSearchParams(location.search).get('inc'); } catch(e){ return null; } })();
function openWantedIncident(){
  if(!WANT_INC){ return; }
  var key = WANT_INC; WANT_INC = null;
  try { history.replaceState(null, '', location.pathname); } catch(e){}   // 새로고침해도 다시 안 열리게
  for(var i = 0; i < INCIDENTS.length; i++){
    if(INCIDENTS[i].id === key || INCIDENTS[i].key === key){ openIncident(i); return; }
  }
  fetch('/api/incidents', {cache:'no-store'})                              // 이미 '확인함'이면 사고 기록에서
    .then(function(r){ return r.json(); })
    .then(function(d){
      INCHIST = d.rows || [];
      for(var j = 0; j < INCHIST.length; j++){
        if(INCHIST[j].id === key || INCHIST[j].key === key){ histIncident(j); return; }
      }
      showUndo('메일에 적힌 사고 기록을 찾지 못했어요.', null);
    });
}
function incidentBody(x){
  var rs = (x.reasons || []).map(function(r){ return '<li>' + esc(r) + '</li>'; }).join('');
  return '<div class="kv">'
    + '<div class="k">종류</div><div class="v">' + esc(INC_TYPE_KO[x.type] || x.type) + ' — ' + esc(x.title) + '</div>'
    + '<div class="k">시각</div><div class="v ip">' + esc(x.ts) + '</div>'
    + '<div class="k">IP</div><div class="v ip">' + esc(x.ip) + inBadge(x.ip) + '</div>'
    + ipDetailRows(x.ip)
    + '<div class="k">요청</div><div class="v path">' + esc(x.method) + ' ' + esc(x.path) + ' → ' + esc(x.status) + '</div>'
    + '</div>'
    + '<div class="rec"><h4>왜 사고로 봤나</h4><ul>' + rs + '</ul>'
    + '<h4>지금 할 일</h4><div>' + esc(x.advice) + '</div></div>';
}
function openIncident(i){
  var x = INCIDENTS[i]; if(!x){ return; }
  HISTORY_OPEN = false; DELETED_OPEN = false;
  showModal('🔴 사고 의심 — 확인 필요', incidentBody(x)
    + '<div class="actions">'
    + '<button class="actbtn unblock" onclick="ackIncident(' + i + ', true)">✅ 확인함(처리 완료)</button>'
    + (isLocalIp(x.ip) ? '' : '<button class="actbtn temp" onclick="doBlock(&#39;' + esc(x.ip) + '&#39;,&#39;ip&#39;,0)">🚫 이 IP 차단</button>')
    + '<button class="actbtn evic" onclick="doEvidence(&#39;' + esc(x.ip) + '&#39;)">💾 증거 저장</button>'
    + '<div class="ahint">확인함은 지우는 게 아니에요 — 사고 기록에서 다시 열 수 있어요</div></div>', false);
}
function ackIncident(i, flag){
  var x = INCIDENTS[i]; if(!x){ return; }
  postJSON('/api/incident/ack', {key: x.key, ack: flag}).then(function(res){
    showUndo((res.ok ? '✅ ' : '⚠ ') + (res.message || ''),
      res.ok ? function(){ postJSON('/api/incident/ack', {key: x.key, ack: !flag}).then(function(){ tick(); }); } : null);
    afterAction();
  });
}
function openIncidentHistory(){
  HISTORY_OPEN = false; DELETED_OPEN = false;
  showModal('📕 사고 기록', '<div class="hempty">불러오는 중…</div>', true);
  fetch('/api/incidents', {cache:'no-store'})
    .then(function(r){ return r.json(); })
    .then(function(d){ INCHIST = d.rows || []; renderIncidentHistory(); })
    .catch(function(){ document.getElementById('m-body').innerHTML = '<div class="hempty">불러오지 못했어요.</div>'; });
}
function renderIncidentHistory(){
  if(!INCHIST.length){
    document.getElementById('m-body').innerHTML = '<div class="hempty">사고 의심 기록이 없어요 👍 (막힌 공격은 여기 오지 않아요)</div>';
    return;
  }
  document.getElementById('m-body').innerHTML =
    '<div class="disc">성공 응답을 받은 공격과 수상한 로그인 성공만 모아요. 막힌 시도는 타임라인에 있어요.</div>'
    + '<div class="hscroll"><table class="ltab"><thead><tr><th>시각</th><th>종류</th><th>IP</th><th>내용</th><th>상태</th><th></th></tr></thead><tbody>'
    + INCHIST.map(function(x, i){
        return '<tr><td class="mono">' + esc(fmtTs(x.ts)) + '</td><td>' + esc(INC_TYPE_KO[x.type] || x.type) + '</td>'
          + '<td class="mono">' + esc(x.ip) + whereHtml(x.ip) + '</td><td class="why">' + esc(x.title) + '</td>'
          + '<td>' + (x.ack ? '<span class="lv watch">확인함</span>' : '<span class="lv alert">확인 필요</span>') + '</td>'
          + '<td style="white-space:nowrap"><button class="lbtn" onclick="histIncident(' + i + ')">자세히</button> '
          + '<button class="lbtn" onclick="histAck(' + i + ')">' + (x.ack ? '다시 열기' : '확인함') + '</button></td></tr>';
      }).join('') + '</tbody></table></div>';
}
function histIncident(i){
  var x = INCHIST[i]; if(!x){ return; }
  showModal('📕 사고 기록 — ' + esc(INC_TYPE_KO[x.type] || x.type), incidentBody(x)
    + '<div class="actions"><button class="actbtn" onclick="openIncidentHistory()">← 목록으로</button></div>', false);
}
function histAck(i){
  var x = INCHIST[i]; if(!x){ return; }
  postJSON('/api/incident/ack', {key: x.key, ack: !x.ack}).then(function(res){
    showUndo((res.ok ? '✅ ' : '⚠ ') + (res.message || ''), null);
    openIncidentHistory(); tick();
  });
}
function showUndo(msg, undoFn){
  var t = document.getElementById('toast');
  t.innerHTML = '<span>' + esc(msg) + '</span>' + (undoFn ? '<button id="undoBtn">실행 취소</button>' : '');
  t.classList.add('on');
  if(undoFn){ document.getElementById('undoBtn').onclick = function(){ t.classList.remove('on'); undoFn(); }; }
  clearTimeout(__toastTimer);
  __toastTimer = setTimeout(function(){ t.classList.remove('on'); }, 8000);
}

// 차단(영구 ttl=0 / 임시 ttl=초 / 대역 scope='subnet'). 심각한 건 2단계 확인, 성공 시 실행취소 제공.
function doBlock(ip, scope, ttl){
  var title, lines;
  if(scope === 'subnet'){
    title = '대역 차단 (매우 신중히)';
    lines = ['대역 ' + subnet24(ip) + ' 전체(약 254개 IP)를 막습니다.',
             '공격자가 IP를 바꿔가며 올 때 쓰는 강한 조치입니다.',
             '사내 직원 IP가 포함될 수 있으니 특히 신중하세요.'];
  } else if(ttl){
    title = '임시 차단 (' + (ttl/60) + '분)';
    lines = [ip + ' 를 ' + (ttl/60) + '분간 막고 자동으로 풉니다.',
             '실수로 눌러도 시간이 지나면 저절로 해제됩니다.'];
  } else {
    title = '영구 차단';
    lines = [ip + ' 의 들어오는 연결을 계속 막습니다(직접 해제 전까지).',
             '실제 차단은 관리자 권한이 필요합니다.'];
  }
  var severe = (scope === 'subnet') || !ttl;      // 영구·대역 = 한 번 더(2단계)
  askConfirm({title:title, lines:lines, confirmLabel:'차단', danger:true, twoStep:severe})
    .then(function(ok){
      if(!ok){ return; }
      postJSON('/api/block', {ip:ip, scope:scope, ttl:ttl}).then(function(res){
        if(res.ok){
          var key = res.key || ip;
          showUndo('✅ ' + (res.message || '차단됨'), function(){
            postJSON('/api/unblock', {ip:key}).then(function(){ tick(); });
          });
        } else {
          showUndo('⚠ ' + (res.message || '') + (res.detail ? ('  (' + res.detail + ')') : ''), null);
        }
        closeDetail(); tick();
      });
    });
}

// 증거 저장 — 그 IP 침투 기록을 파일로(간단·안전). 경로를 보여줘야 해서 alert 사용.
function doEvidence(ip){
  askConfirm({title:'증거 저장', confirmLabel:'저장', danger:false, twoStep:false,
    lines:[ip + ' 관련 침투 기록을 파일로 내보냅니다.', '보고·신고용 증거로 쓸 수 있어요.']})
    .then(function(ok){
      if(!ok){ return; }
      postJSON('/api/evidence', {ip:ip}).then(function(res){
        alert((res.ok ? '✅ ' : '⚠ ') + (res.message || ''));
      });
    });
}

// 차단 해제(되돌리기) — 차단된 IP 띠와 상세창에서 호출.
function unblockIp(key){
  askConfirm({title:'차단 해제', confirmLabel:'해제', danger:false, twoStep:false,
    lines:[key + ' 차단을 해제하고 다시 연결을 허용합니다.']})
    .then(function(ok){
      if(!ok){ return; }
      postJSON('/api/unblock', {ip:key}).then(function(res){
        showUndo((res.ok ? '✅ ' : '⚠ ') + (res.message || ''), null);
        afterAction();
      });
    });
}

// 오탐 처리(신뢰 IP) — 이건 공격이 아님. 이후 세지도 보여주지도 않는다. 되돌리기 제공.
function doTrust(ip){
  askConfirm({title:'오탐 처리 (신뢰 IP)', confirmLabel:'신뢰', danger:false, twoStep:false,
    lines:[ip + ' 를 신뢰 IP로 표시합니다 — 이건 공격이 아니라고 보는 거예요.',
           '이후 이 IP는 공격으로 세지도, 타임라인에 보이지도 않습니다.']})
    .then(function(ok){
      if(!ok){ return; }
      postJSON('/api/trust', {ip:ip}).then(function(res){
        showUndo((res.ok ? '✅ ' : '⚠ ') + (res.message || ''),
          res.ok ? function(){ postJSON('/api/untrust', {ip:ip}).then(function(){ tick(); }); } : null);
        closeDetail(); tick();
      });
    });
}
function untrustIp(ip){
  askConfirm({title:'신뢰 해제', confirmLabel:'다시 탐지', danger:false, twoStep:false,
    lines:[ip + ' 신뢰를 풀고 다시 탐지 대상으로 되돌립니다.']})
    .then(function(ok){
      if(!ok){ return; }
      postJSON('/api/untrust', {ip:ip}).then(function(res){
        showUndo((res.ok ? '✅ ' : '⚠ ') + (res.message || ''), null);
        afterAction();
      });
    });
}

// 자동 새로고침 일시정지 — 보는 중 화면이 튀지 않게(다시 누르면 즉시 갱신).
function togglePause(){
  PAUSED = !PAUSED;
  var b = document.getElementById('pauseBtn');
  if(b){ b.textContent = PAUSED ? '▶ 재생' : '⏸ 일시정지'; }
  if(!PAUSED){ tick(); }
}

// 상세창(#overlay)을 목록·기록 화면으로도 재사용 — 넓게/보통 전환
function showModal(titleHtml, bodyHtml, wide){
  document.querySelector('#overlay .modal').classList.toggle('wide', !!wide);
  document.getElementById('m-title').innerHTML = titleHtml;
  document.getElementById('m-body').innerHTML = bodyHtml;
  document.getElementById('overlay').classList.add('on');
}
// 조치 후: 보고 있던 화면(삭제함/기록)을 새로 그리고, 아니면 창을 닫는다
function afterAction(){
  if(DELETED_OPEN){ openDeleted(); }
  else if(HISTORY_OPEN){ openHistory(); }
  else if(REC_OPEN){ tick(); }            // 차단 추천 화면은 열어둔 채 갱신(다음 tick 이 renderBlockRec)
  else { closeDetail(); }
  tick();
}
function fmtTs(s){ return s ? String(s).replace('T', ' ').slice(0, 19) : '—'; }
function scrollToTimeline(){
  var t = document.getElementById('rows');
  if(t){ t.scrollIntoView({behavior:'smooth', block:'start'}); }
}

// 위 숫자 칸 클릭
function tileClick(kind){
  if(kind === 'attempt'){            // 공격 요청 → 필터 풀고 타임라인 전체로
    closeDetail();
    FILTER = '전체'; renderFilters();
    onSearch('', true);
    scrollToTimeline();
    return;
  }
  openIpList(kind);                  // 경고 / 위험 / 전체 → IP 목록
}

var LEVEL_KO = {alert:'위험', watch:'경고'};
function openIpList(kind){
  var title = {alert:'🔴 위험 단계 IP', watch:'🟡 경고 단계 IP', all:'🎯 공격 의심 IP 전체'}[kind];
  LISTROWS = ALERTS.filter(function(r){ return kind === 'all' || r.level === kind; })
                   .sort(function(a, b){ return b.score - a.score; });
  var body = '<div class="hsec">' + LISTROWS.length + '개 IP '
    + '<span class="cnt">· 위험 = 종합 점수가 문턱 이상 · 경고 = 의심 신호는 있지만 점수가 낮음</span></div>';
  if(!LISTROWS.length){
    body += '<div class="hempty">해당 단계의 IP가 없습니다 👍</div>';
  } else {
    body += '<table class="ltab"><thead><tr><th>IP</th><th>단계</th><th>점수</th><th>요청</th>'
      + '<th>탐지 이유</th><th>마지막 공격</th><th></th></tr></thead><tbody>'
      + LISTROWS.map(function(r, i){
          var blk = BLOCKED.indexOf(r.ip) >= 0 ? ' <span class="badge blk">차단됨</span>' : '';
          return '<tr><td class="mono">' + esc(r.ip) + inBadge(r.ip) + whereHtml(r.ip) + blk + '</td>'
            + '<td><span class="lv ' + esc(r.level) + '">' + (LEVEL_KO[r.level] || esc(r.level)) + '</span></td>'
            + '<td>' + r.score + '</td><td>' + (r.reqs || 0) + '</td>'
            + '<td class="why">' + esc((r.reasons || []).join(' · ')) + '</td>'
            + '<td class="mono">' + esc(fmtTs(r.last)) + '</td>'
            + '<td><button class="lbtn" onclick="viewRow(' + i + ')">타임라인 보기 ›</button></td></tr>';
        }).join('')
      + '</tbody></table>';
  }
  HISTORY_OPEN = false;
  showModal(title, body, true);
}
function viewRow(i){
  var r = LISTROWS[i]; if(!r){ return; }
  closeDetail();
  FILTER = '전체'; renderFilters();
  onSearch(r.ip, true);
  scrollToTimeline();
}

// ── 조치 기록 화면: 지금 차단 중 · 신뢰 IP · 조치 이력 ──
var ACT_KO = {block:'차단', unblock:'해제', trust:'신뢰(오탐)', untrust:'신뢰 해제', evidence:'증거 저장',
              log_delete:'기록 삭제', log_restore:'기록 복구', log_purge:'영구 삭제'};
var RES_KO = {ok:'성공', failed:'실패', refused:'거부'};
var HTABS = [
  {name:'전체',      f:function(a){ return true; }},
  {name:'차단',      f:function(a){ return a.action === 'block'; }},
  {name:'해제',      f:function(a){ return a.action === 'unblock' || a.action === 'untrust'; }},
  {name:'신뢰',      f:function(a){ return a.action === 'trust'; }},
  {name:'증거',      f:function(a){ return a.action === 'evidence'; }},
  {name:'실패·거부', f:function(a){ return a.result !== 'ok'; }},
  {name:'삭제·복구', f:function(a){ return String(a.action).indexOf('log_') === 0; }}
];
function openHistory(){
  HISTORY_OPEN = true;
  showModal('📋 조치 기록', '<div class="hempty">불러오는 중…</div>', true);
  fetch('/api/history', {cache:'no-store'})
    .then(function(r){ return r.json(); })
    .then(function(h){ HIST = h; renderHistory(); })
    .catch(function(){ HIST = null;
      document.getElementById('m-body').innerHTML = '<div class="hempty">불러오지 못했어요 — 서버 연결을 확인하세요.</div>'; });
}
function setHistFilter(i){ HFILTER = i; renderHistory(); }
function histUnblock(i){ var b = HIST && HIST.blocked[i]; if(b){ unblockIp(b.ip); } }
function histUntrust(i){ var t = HIST && HIST.trusted[i]; if(t){ untrustIp(t.ip); } }
function renderHistory(){
  var h = HIST || {blocked:[], trusted:[], audit:[], db:false};
  var out = '';
  if(!h.db){
    out += '<div class="disc">※ 기록 저장(DB)이 꺼져 있어서 남은 기록이 없어요. 상황판을 --db 옵션과 함께 켜면 쌓입니다.</div>';
  }
  // 1) 지금 차단 중
  out += '<div class="hsec">🚫 지금 차단 중 <span class="cnt">' + h.blocked.length + '</span></div>';
  out += h.blocked.length
    ? '<table class="ltab"><thead><tr><th>대상</th><th>차단 시각</th><th>사유</th><th></th></tr></thead><tbody>'
      + h.blocked.map(function(b, i){
          return '<tr><td class="mono">' + esc(b.ip) + '</td><td class="mono">' + esc(fmtTs(b.blocked_at)) + '</td>'
            + '<td class="why">' + esc(b.reason || '—') + '</td>'
            + '<td><button class="lbtn" onclick="histUnblock(' + i + ')">해제</button></td></tr>';
        }).join('') + '</tbody></table>'
    : '<div class="hempty">차단 중인 IP가 없어요.</div>';
  // 2) 신뢰 IP
  out += '<div class="hsec">✅ 신뢰 IP (오탐 처리) <span class="cnt">' + h.trusted.length + '</span></div>';
  out += h.trusted.length
    ? '<table class="ltab"><thead><tr><th>IP</th><th>등록 시각</th><th></th></tr></thead><tbody>'
      + h.trusted.map(function(t, i){
          return '<tr><td class="mono">' + esc(t.ip) + '</td><td class="mono">' + esc(fmtTs(t.added_at)) + '</td>'
            + '<td><button class="lbtn" onclick="histUntrust(' + i + ')">다시 탐지</button></td></tr>';
        }).join('') + '</tbody></table>'
    : '<div class="hempty">신뢰 IP가 없어요.</div>';
  // 3) 조치 이력
  var tab = HTABS[HFILTER] || HTABS[0];
  var rows = h.audit.filter(tab.f);
  out += '<div class="hsec">🧾 조치 이력 <span class="cnt">' + rows.length + ' / ' + h.audit.length + '</span>'
    + '<div class="hfil">' + HTABS.map(function(t, i){
        return '<button class="fbtn' + (i === HFILTER ? ' on' : '') + '" onclick="setHistFilter(' + i + ')">' + t.name + '</button>';
      }).join('') + '</div></div>';
  out += rows.length
    ? '<div class="hscroll"><table class="ltab"><thead><tr><th>시각</th><th>대상</th><th>조치</th><th>결과</th><th>상세</th></tr></thead><tbody>'
      + rows.map(function(a){
          var rc = a.result === 'ok' ? 'ok' : (a.result === 'failed' ? 'failed' : (a.result === 'refused' ? 'refused' : 'na'));
          return '<tr><td class="mono">' + esc(fmtTs(a.ts)) + '</td><td class="mono">' + esc(a.ip) + '</td>'
            + '<td>' + esc(ACT_KO[a.action] || a.action) + '</td>'
            + '<td><span class="lv ' + rc + '">' + esc(RES_KO[a.result] || a.result) + '</span></td>'
            + '<td class="det" title="' + esc(a.detail) + '">' + esc(a.detail) + '</td></tr>';
        }).join('') + '</tbody></table></div>'
    : '<div class="hempty">해당하는 조치 기록이 없어요.</div>';
  document.getElementById('m-title').innerHTML =
    '📋 조치 기록 <button class="lbtn" onclick="openHistory()">↻ 새로고침</button>';
  document.getElementById('m-body').innerHTML = out;
}

// 유형별 '이게 어떤 공격인지' 쉬운 한 줄 설명 (처음 보는 사람도 알게)
var KIND_DESC = {
  '공격 페이로드': '요청 안에 공격 문자열(SQL 인젝션·XSS·경로 순회·명령 주입)을 담아 직접 노린 거예요. 성공하면 데이터 유출·서버 장악으로 이어질 수 있는 위험한 공격이에요.',
  '탐침경로': '.env·관리자 페이지처럼 숨은 주소를 콕 집어 찔러본 거예요. 뭔가 열려 있나 떠보는 전형적인 스캔이에요.',
  '미끼 접근': '정상 사용자는 절대 갈 일 없는, 일부러 심어 둔 가짜 주소에 들어온 거예요. 숨은 주소를 뒤지는 확실한 공격자라는 뜻이에요.',
  'AI 통로 탐색': 'AI 비서가 회사 시스템에 붙는 통로(MCP)나 AI 설정 파일을 찾아본 거예요. 열려 있으면 AI 권한으로 시스템을 조작하거나 AI 키를 훔쳐 갈 수 있어요. 요즘 인터넷 전체를 훑는 새 유형이에요.',
  '인증거부': '로그인이나 권한이 필요한 곳에 들어가려다 거부당한 거예요. 같은 IP가 반복하면 비밀번호 추측(무차별 대입)일 수 있어요.',
  '의심 헤더': '프레임워크 취약점을 노리는 특수한 요청(헤더)이에요. 서버에서 코드를 몰래 실행시키려는 위험한 유형이에요.',
  '비표준 메서드': '정상 브라우저는 안 쓰는 이상한 방식(HTTP 메서드)으로 서버 종류를 떠본 거예요.',
  '권한 밖 경로': '로그인도 안 한 채 보호된 주소들을 둘러본 거예요. 뭐가 있는지 미리 정찰하는 단계예요.',
  '없는 주소': '존재하지도 않는 주소들을 마구 두드려 본 거예요. 서버 구조를 떠보는 초기 정찰이에요.',
  '도구 접근': '사람이 아니라 자동 공격 도구(스캐너)로 접근한 흔적이에요(도구 지문이 드러남).'
};
// Top IP(또는 목록)에서 한 IP를 클릭 → 그 IP 기록만 모아 보기 + 바로 조치 (타임라인에 없어도 DB에서 꺼냄)
var IPROWS = [];
function openIpTimeline(ip){
  HISTORY_OPEN = false; DELETED_OPEN = false;
  showModal('📍 ' + esc(ip), '<div class="hempty">이 IP의 기록을 불러오는 중…</div>', true);
  fetch('/api/ip?ip=' + encodeURIComponent(ip), {cache:'no-store'})
    .then(function(r){ return r.json(); })
    .then(function(d){ IPROWS = d.rows || []; renderIpTimeline(ip); })
    .catch(function(){ document.getElementById('m-body').innerHTML = '<div class="hempty">불러오지 못했어요.</div>'; });
}
function renderIpTimeline(ip){
  var ipq = esc(ip), isblk = BLOCKED.indexOf(ip) >= 0, local = isLocalIp(ip);
  document.getElementById('m-title').innerHTML = '📍 ' + ipq + inBadge(ip) + whereHtml(ip)
    + ' <span class="cnt" style="font-weight:400;color:var(--faint)">이 IP 기록 ' + IPROWS.length + '건</span>';
  var acts = '<div class="actions"><div class="actrow">'
    + (isblk
        ? '<button class="actbtn unblock" onclick="unblockIp(&#39;' + ipq + '&#39;)">✅ 차단 해제</button>'
        : (local ? ''
            : '<button class="actbtn block" onclick="doBlock(&#39;' + ipq + '&#39;,&#39;ip&#39;,0)">🚫 영구 차단</button>'
              + '<button class="actbtn temp" onclick="doBlock(&#39;' + ipq + '&#39;,&#39;ip&#39;,600)">⏱️ 임시 10분</button>'))
    + '<button class="actbtn evic" onclick="doEvidence(&#39;' + ipq + '&#39;)">💾 증거 저장</button>'
    + '<button class="actbtn trust" onclick="doTrust(&#39;' + ipq + '&#39;)">🟢 오탐(신뢰)</button>'
    + '</div><div class="ahint">' + (local
        ? '사내·사설 주소예요. 오탐(신뢰)으로 두면 집계에서 빠져 숫자가 깔끔해져요.'
        : '조치는 누르면 한 번 더 확인 · 되돌리기 가능') + '</div></div>';
  if(!IPROWS.length){
    document.getElementById('m-body').innerHTML = acts + '<div class="hempty">이 IP의 기록이 없어요(최근 삭제됐거나 신뢰 처리됨).</div>';
    return;
  }
  document.getElementById('m-body').innerHTML = acts
    + '<div class="hscroll"><table class="ltab"><thead><tr><th>날짜·시각</th><th>노린 경로</th><th>유형</th><th>상태</th></tr></thead><tbody>'
    + IPROWS.map(function(e, i){
        var cls = e.severity === '위험' ? 'alert' : 'watch';
        return '<tr class="clk" onclick="openDetailEntry(IPROWS[' + i + '])"><td class="ip when">' + whenHtml(e) + '</td>'
          + '<td class="path">' + esc(e.path) + '</td>'
          + '<td><span class="kpill ' + cls + '"><span class="sdot"></span>' + esc(e.kind) + '</span></td>'
          + '<td class="st">' + e.status + '</td></tr>';
      }).join('') + '</tbody></table></div>';
}
function openDetail(i){ openDetailEntry(LAST[i]); }
function openDetailEntry(e){
  if(!e) return;
  HISTORY_OPEN = false; DELETED_OPEN = false; DETAIL = e;
  document.querySelector('#overlay .modal').classList.remove('wide');
  var sc = e.severity === '위험' ? 'danger' : 'warn';
  var rec = e.rec || {};
  var ipq = esc(e.ip);                               // onclick 에 넣을 IP(검증된 IPv4)
  var isblk = BLOCKED.indexOf(e.ip) >= 0;            // 이미 차단된 IP 인가
  var acts = (rec.actions || []).map(function(a){ return '<li>' + esc(a) + '</li>'; }).join('');
  document.getElementById('m-title').innerHTML =
    '침투 상세 <span class="sev ' + sc + '">' + esc(e.severity) + '</span>'
    + (e.edge_blocked ? ' <span class="badge edge">🛡 앞단에서 차단됨(403)</span>' : '');
  document.getElementById('m-body').innerHTML =
      '<div class="kv">'
    +   '<div class="k">시각</div><div class="v ip">' + esc(e.ts_iso || e.time) + '</div>'
    +   '<div class="k">공격자 IP</div><div class="v ip">' + esc(e.ip) + '</div>'
    +   ipDetailRows(e.ip)
    +   '<div class="k">노린 경로</div><div class="v path">' + esc(e.method) + ' ' + esc(e.path) + '</div>'
    +   '<div class="k">상태코드</div><div class="v">' + e.status + '</div>'
    +   '<div class="k">유형</div><div class="v">' + esc(e.kind)
    +     (KIND_DESC[e.kind] ? '<div class="kinddesc">' + esc(KIND_DESC[e.kind]) + '</div>' : '') + '</div>'
    +   '<div class="k">도구 지문</div><div class="v ip">' + esc(e.ua || '-') + '</div>'
    +   '</div>'
    + '<div class="rec">'
    +   '<h4>🤖 대응 추천 <span class="rtag">규칙 기반 · 참고용</span></h4>'
    +   (rec.headline ? '<div class="rhead">' + esc(rec.headline) + '</div>' : '')
    +   '<ul>' + acts + '</ul>'
    + '</div>'
    + '<div class="actions">'
    +   '<div class="actrow"><span class="actlbl">차단</span>'
    +     (isblk
          ? '<button class="actbtn unblock" onclick="unblockIp(&#39;' + ipq + '&#39;)">✅ 차단 해제</button>'
          : '<button class="actbtn block" onclick="doBlock(&#39;' + ipq + '&#39;,&#39;ip&#39;,0)">🚫 영구 차단</button>'
          + '<button class="actbtn temp" onclick="doBlock(&#39;' + ipq + '&#39;,&#39;ip&#39;,600)">⏱️ 임시 10분</button>'
          + '<button class="actbtn subnet" onclick="doBlock(&#39;' + ipq + '&#39;,&#39;subnet&#39;,0)">🛡️ 대역 /24</button>')
    +   '</div>'
    +   '<div class="actrow"><span class="actlbl">기타</span>'
    +     '<button class="actbtn evic" onclick="doEvidence(&#39;' + ipq + '&#39;)">💾 증거 저장</button>'
    +     '<button class="actbtn trust" onclick="doTrust(&#39;' + ipq + '&#39;)">🟢 오탐(신뢰)</button>'
    +     '<button class="actbtn del" onclick="doDeleteLog()">🗑 기록 삭제</button>'
    +     '<button class="actbtn del" onclick="doDeleteLogIp()">🗑 이 IP 전체</button>'
    +   '</div>'
    +   '<div class="ahint">삭제해도 삭제함으로 옮겨져 복구할 수 있어요 · 조치는 누르면 한 번 더 확인</div>'
    + '</div>';
  document.getElementById('overlay').classList.add('on');
}
function closeDetail(){ HISTORY_OPEN = false; DELETED_OPEN = false; TRENDS_OPEN = false; REC_OPEN = false; GEO_OPEN = false; document.getElementById('overlay').classList.remove('on'); }

// 공격 내역 삭제(소프트) — 상세창의 '기록 삭제' 버튼. DETAIL(지금 띄운 한 건)을 쓴다.
function doDeleteLog(){
  var e = DETAIL; if(!e){ return; }
  askConfirm({title:'기록 삭제', confirmLabel:'삭제', danger:false, twoStep:false,
    lines:[esc(e.ip) + ' 의 이 기록 1건을 목록에서 지웁니다.', '삭제함으로 옮겨져 언제든 복구할 수 있어요.']})
    .then(function(ok){
      if(!ok){ return; }
      postJSON('/api/log/delete', {scope:'one', ip:e.ip, ts:e.ts_iso || '', path:e.path, status:e.status})
        .then(function(res){ showUndo((res.ok ? '✅ ' : '⚠ ') + (res.message || ''),
          res.ok ? function(){ postJSON('/api/log/restore', {scope:'one', ip:e.ip, ts:e.ts_iso || '', path:e.path, status:e.status}).then(function(){ tick(); }); } : null);
          afterAction(); });
    });
}
// 타임라인 전체 삭제(소프트) — 전부 삭제함으로. 되돌리기(전체 복구) 제공.
function doDeleteAll(){
  var since = (DASH && DASH.db_since) ? String(DASH.db_since).slice(0, 10) : '';
  askConfirm({title:'전체 삭제', confirmLabel:'전체 삭제', danger:true, typeWord:'전체 삭제',
    lines:['화면에 보이는 줄만이 아니라, ' + (since ? since + '부터 ' : '') + '쌓인 공격 기록 전부를 지웁니다.',
           '누적 숫자·추이·끈질긴 공격자·차단 추천도 모두 0부터 다시 셉니다.',
           '삭제함으로 옮겨져 전체 복구할 수 있어요(영구 삭제 아님). 몇 줄만 지우려면 줄을 골라 지우세요.']})
    .then(function(ok){
      if(!ok){ return; }
      postJSON('/api/log/delete', {scope:'all', confirm:'전체 삭제'}).then(function(res){
        showUndo((res.ok ? '✅ ' : '⚠ ') + (res.message || ''),
          res.ok ? function(){ postJSON('/api/log/restore', {scope:'all'}).then(function(){ tick(); }); } : null);
        afterAction();
      });
    });
}
function doDeleteLogIp(){
  var e = DETAIL; if(!e){ return; }
  askConfirm({title:'이 IP 기록 전체 삭제', confirmLabel:'전체 삭제', danger:true, twoStep:false,
    lines:[esc(e.ip) + ' 의 공격 기록을 모두 목록에서 지웁니다.', '삭제함에서 되돌릴 수 있어요.']})
    .then(function(ok){
      if(!ok){ return; }
      postJSON('/api/log/delete', {scope:'ip', ip:e.ip}).then(function(res){
        showUndo((res.ok ? '✅ ' : '⚠ ') + (res.message || ''),
          res.ok ? function(){ postJSON('/api/log/restore', {scope:'ip', ip:e.ip}).then(function(){ tick(); }); } : null);
        afterAction();
      });
    });
}

// ── 삭제함 화면: 지운 공격 내역을 보고 복구/영구삭제 ──
function openDeleted(){
  DELETED_OPEN = true; HISTORY_OPEN = false;
  showModal('🗑 삭제함', '<div class="hempty">불러오는 중…</div>', true);
  fetch('/api/deleted', {cache:'no-store'})
    .then(function(r){ return r.json(); })
    .then(function(d){ DELROWS = d.rows || []; renderDeleted(); })
    .catch(function(){ document.getElementById('m-body').innerHTML = '<div class="hempty">불러오지 못했어요.</div>'; });
}
function renderDeleted(){
  var rows = DELROWS;
  var head = '🗑 삭제함 <span class="cnt" style="font-weight:400;color:var(--faint)">' + rows.length + '건</span>';
  if(rows.length){
    head += ' <button class="lbtn" onclick="delRestoreAll()">전체 복구</button>'
         +  ' <button class="lbtn" onclick="delPurgeAll()">삭제함 비우기(영구)</button>';
  }
  document.getElementById('m-title').innerHTML = head;
  var out;
  if(!rows.length){
    out = '<div class="hempty">삭제한 기록이 없어요. (타임라인에서 줄 클릭 → 🗑 기록 삭제)</div>';
  } else {
    out = '<div class="disc">삭제한 기록은 여기 보관돼요. <b>복구</b>하면 다시 타임라인에 나타나고, <b>영구 삭제</b>하면 되돌릴 수 없어요.</div>'
      + '<div class="hscroll"><table class="ltab"><thead><tr><th>삭제 시각</th><th>공격 시각</th><th>IP</th><th>노린 경로</th><th>유형</th><th></th></tr></thead><tbody>'
      + rows.map(function(r, i){
          return '<tr><td class="mono">' + esc(fmtTs(r.deleted_at)) + '</td><td class="mono">' + esc(fmtTs(r.ts)) + '</td>'
            + '<td class="mono">' + esc(r.ip) + '</td><td class="det">' + esc(r.path) + '</td>'
            + '<td>' + esc(r.kind) + '</td>'
            + '<td style="white-space:nowrap"><button class="lbtn" onclick="delRestore(' + i + ')">복구</button> '
            + '<button class="lbtn" onclick="delPurgeOne(' + i + ')">영구삭제</button></td></tr>';
        }).join('') + '</tbody></table></div>';
  }
  document.getElementById('m-body').innerHTML = out;
}
function delRestore(i){
  var r = DELROWS[i]; if(!r){ return; }
  postJSON('/api/log/restore', {scope:'one', ip:r.ip, ts:r.ts, path:r.path, status:r.status})
    .then(function(res){ showUndo((res.ok ? '✅ ' : '⚠ ') + (res.message || ''), null); afterAction(); });
}
function delRestoreAll(){
  askConfirm({title:'전체 복구', confirmLabel:'복구', danger:false, twoStep:false,
    lines:['삭제함의 모든 기록을 타임라인으로 되돌립니다.']}).then(function(ok){
    if(!ok){ return; }
    postJSON('/api/log/restore', {scope:'all'}).then(function(res){ showUndo((res.ok?'✅ ':'⚠ ')+(res.message||''), null); afterAction(); });
  });
}
function delPurgeOne(i){
  var r = DELROWS[i]; if(!r){ return; }
  askConfirm({title:'영구 삭제', confirmLabel:'영구 삭제', danger:true, twoStep:true,
    lines:[esc(r.ip) + ' 의 이 기록을 완전히 지웁니다.', '복구할 수 없습니다.']}).then(function(ok){
    if(!ok){ return; }
    postJSON('/api/log/purge', {scope:'one', ip:r.ip, ts:r.ts, path:r.path, status:r.status})
      .then(function(res){ showUndo((res.ok?'✅ ':'⚠ ')+(res.message||''), null); afterAction(); });
  });
}
function delPurgeAll(){
  askConfirm({title:'삭제함 비우기', confirmLabel:'영구 삭제', danger:true, typeWord:'전체 삭제',
    lines:['삭제함의 모든 기록을 완전히 지웁니다.', '복구할 수 없습니다 — 공격 증거가 영구히 사라집니다.']}).then(function(ok){
    if(!ok){ return; }
    postJSON('/api/log/purge', {scope:'all', confirm:'전체 삭제'}).then(function(res){ showUndo((res.ok?'✅ ':'⚠ ')+(res.message||''), null); afterAction(); });
  });
}
document.addEventListener('keydown', function(e){ if(e.key === 'Escape') closeDetail(); });

function tick(){
  if(PAUSED){ return; }                               // 일시정지 중엔 갱신 안 함
  fetch('/api/alerts', {cache:'no-store'})
    .then(function(r){ return r.json(); })
    .then(function(d){ render(d); setStatus(true, d.generated); })
    .catch(function(){ setStatus(false); });
}
tick();
setInterval(tick, 3000);
</script>
</body>
</html>"""


def run_dashboard(a):
    """[v2] 실시간 상황판 — 백그라운드로 로그를 재검사하고, 작은 웹서버로 화면·자료를 제공.

    외부 라이브러리 0. 파이썬 표준 http.server 만 쓴다.
    바인드 주소 기본값은 127.0.0.1(이 PC에서만 열람) — 사내망 공유는 --host 0.0.0.0.
    """
    state = {"payload": build_dashboard_payload([], []),   # 공유 저장소
             "blocked": load_blocked(a.db),                # 현재 차단 중인 IP(재시작해도 복원)
             "trusted": load_trusted(a.db)}                # 신뢰(오탐 처리) IP — 탐지에서 제외
    lock = threading.Lock()                                # 스레드 간 안전장치
    state["ipinfo"] = {}                                   # 공격 IP 출처 조회 결과(ip → 정보)
    if a.db and os.path.exists(a.db):
        try:
            _c = open_db(a.db)
            state["ipinfo"] = load_ipinfo(_c)              # 예전에 조회한 결과 재사용
            _c.close()
        except Exception:  # noqa: BLE001
            pass

    if a.db:
        print(f"침투 흔적 DB: {a.db} (영구 저장)")
    if state["blocked"]:
        print(f"차단 중인 IP 복원: {len(state['blocked'])}개")
    if state["trusted"]:
        print(f"신뢰 IP 복원: {len(state['trusted'])}개")
    if _IP_LOOKUP:
        print(f"🌐 공격 IP 출처 조회 켜짐(RDAP·역방향 이름) — 저장된 결과 {len(state['ipinfo'])}개")

    def scanner():
        """백그라운드: scan_interval 초마다 로그를 다시 읽어 최신 경보로 갱신.

        DB 가 켜져 있으면 수상한 요청을 DB 에 쌓고(흔적 보존), 타임라인은 DB 에서 읽는다
        → 상황판을 꺼도·로그가 지워져도 과거 침투가 남는다.
        """
        # SQLite 연결은 '이 스레드 안'에서 연다 — 연 스레드만 쓸 수 있는 규칙 때문.
        conn = open_db(a.db) if a.db else None
        while True:
            try:
                events, _ = load_events(a.logfile, a.format)
                # 현재 로그 파일이 언제부터인지(첫 시각) — 경고·위험 카드의 '기준' 표시용
                _ts = [e["ts"] for e in events if e.get("ts")]
                log_since = _iso(min(_ts, key=lambda t: t.timestamp())) if _ts else ""
                with lock:
                    trusted = set(state["trusted"])          # 신뢰 IP 스냅샷
                if trusted:
                    events = [e for e in events if e["ip"] not in trusted]  # 오탐 IP 제외
                if conn is not None:
                    store_events(conn, events)               # 흔적을 DB 에 영구 저장(사내 포함 — IP 클릭으로 볼 수 있게)
                # 사내·사설 IP 는 기본으로 집계에서 뺀다(공유기 헤어핀으로 직원·테스트가 뭉쳐 보임). 저장은 위에서 이미 함.
                hidden_internal = {}
                if not _SHOW_INTERNAL:
                    ints = [e for e in events if _is_internal(e["ip"]) and _is_suspicious(e)
                            and not any(e["path"].startswith(s) for s in _SKIP)]
                    if ints:
                        hidden_internal = {"reqs": len(ints), "ips": len({e["ip"] for e in ints})}
                    events = [e for e in events if not _is_internal(e["ip"])]   # 화면 집계는 외부만
                results = analyze(events, a.window, a.probe_threshold,
                                  a.auth_threshold, a.rate_threshold, a.score_threshold)
                dist = detect_distributed(events, a.window, a.dist_threshold)
                if conn is not None:
                    timeline = recent_intrusions(conn, 60)   # 타임라인은 DB 에서(과거까지)
                    timeline = [t for t in timeline if t["ip"] not in trusted
                                and (_SHOW_INTERNAL or not _is_internal(t["ip"]))]
                else:
                    timeline = build_timeline(events, 60)     # DB 없으면 현재 로그에서(이미 외부만)
                payload = build_dashboard_payload(results, dist, timeline)
                payload["hidden_internal"] = hidden_internal
                payload["trend"] = hourly_trend(events)     # 최근 24시간 시간대별(외부)
                payload["trend7"] = daily_trend(events)      # 최근 7일 일별
                payload["kind_counts"] = kind_counts(events) # 유형별 분포
                # '뚫렸나?' — 실제 사고일 수 있는 것만(출처 정보가 오면 다음 차례에 다시 판단)
                with lock:
                    ipcache = dict(state["ipinfo"])
                payload["geo"] = country_attacks(events, ipcache)   # 나라별 공격(공격 지도용)
                incs = detect_incidents(events, ipcache, a.auth_threshold)
                if conn is not None:
                    fresh_incs = store_incidents(conn, incs)
                    payload["incidents"] = load_incidents(conn, open_only=True, limit=50)
                    payload["today"] = today_summary(events=events)   # 외부 기준(사내 제외)으로 신호등과 집계 일치
                    # 누적 숫자·Top·유형·추이·오늘·지도 = DB 기준으로 덮어쓴다(로그가 바뀌어도 안 사라짐).
                    # 경고·위험·의심 IP 는 '지금 위협 상태'라 현재 로그 분석 그대로 두고 기준 시각만 알린다.
                    payload.update(db_overview(
                        conn, trusted=trusted, ipinfo=ipcache,
                        levels={r["ip"]: r["level"] for r in results}, show_internal=_SHOW_INTERNAL))
                    payload["log_since"] = log_since
                    payload["persistent"] = persistent_attackers(conn, trusted=trusted)  # 느린 공격(여러 날 반복)
                    with lock:
                        blkset = set(state["blocked"])
                    payload["block_candidates"] = block_candidates(conn, ipcache, trusted=trusted, blocked=blkset)
                else:
                    with lock:
                        mem = state.setdefault("mem_incidents", {})
                        fresh_incs = [i for i in incs if i["key"] not in mem]
                        for i in fresh_incs:
                            mem[i["key"]] = dict(i, ack=False, ack_at="", found_at=datetime.now().isoformat(timespec="seconds"))
                        payload["incidents"] = [v for v in mem.values() if not v["ack"]][-50:][::-1]
                    payload["today"] = today_summary(events=events)
                payload["logins"] = recent_logins(events)
                with lock:
                    state["fresh_incidents"] = state.get("fresh_incidents", []) + fresh_incs   # 알림용(2단계)
            except Exception as e:  # noqa: BLE001 — 한 번 실패해도 상황판은 멈추지 않는다
                print(f"⚠ 재검사 실패(무시하고 계속): {e}")
                payload = None
            if payload is not None:
                with lock:
                    state["payload"] = payload
                    state["last_scan"] = time.time()        # 생존 신호 판단용 — 로그 읽기가 '성공'한 마지막 시각
            time.sleep(a.scan_interval)

    def enricher():
        """[출처 분석] 화면에 보이는 공격 IP 의 나라·기관·종류를 천천히 조회해 저장.

        설정 "ip_lookup": true 일 때만 돈다. 한 차례 최대 5개·1.5초 간격·시간당 300개 —
        등록기관 서버에 부담을 주지 않고, 상황판 갱신(scanner)과는 따로 돌아 화면이 느려지지 않는다.
        """
        conn = open_db(a.db) if a.db else None
        bootstrap, boot_at = {}, 0.0
        hour_start, hour_count = time.time(), 0
        while True:
            try:
                now_ts = time.time()
                if now_ts - hour_start > 3600:
                    hour_start, hour_count = now_ts, 0
                if now_ts - boot_at > 86400:                   # 어느 대역을 어느 등록기관이 맡는지(하루 1번)
                    try:
                        bootstrap = {"services": _http_json(_RDAP_BOOTSTRAP["v4"])["services"]
                                     + _http_json(_RDAP_BOOTSTRAP["v6"])["services"]}
                        boot_at = now_ts
                    except Exception as e:  # noqa: BLE001
                        print(f"⚠ RDAP 안내표 받기 실패 — 1시간 뒤 다시(그동안 rdap.org 중계 사용): {e}")
                        bootstrap, boot_at = {}, now_ts - 86400 + 3600
                with lock:
                    payload = state["payload"]
                    cache = dict(state["ipinfo"])
                for ip in pick_lookup_targets(payload, cache, now_ts, limit=5):
                    if hour_count >= 300:
                        break
                    info = lookup_ip(ip, bootstrap)
                    hour_count += 1
                    with lock:
                        state["ipinfo"][ip] = info
                    if conn is not None:
                        save_ipinfo(conn, info)
                    time.sleep(1.5)
            except Exception as e:  # noqa: BLE001 — 조회가 실패해도 상황판은 멈추지 않는다
                print(f"⚠ IP 출처 조회 실패(무시하고 계속): {e}")
            time.sleep(5)

    def notifier():
        """[알림·감시] 새 사고 즉시 알림 · 사이트/로그 감시 · 매일 요약.

        채널이 없어도 감시 결과(감시 이상)는 화면 신호등에 보인다.
        켠 시각 10분 전 이후의 사고만 알림 — 처음 켤 때 옛 로그의 사고가 한꺼번에 울리지 않게.
        """
        conn = open_db(a.db) if a.db else None
        started = time.time()
        mon = HealthMonitor(_HEALTH.get("urls") or [], _HEALTH.get("fail_after", 2))
        interval = max(60, int(_HEALTH.get("interval", 300)))
        stall_min = _HEALTH.get("log_stall_minutes", 0)
        last_check, last_stall, last_daily_try = 0.0, "", 0.0
        last_period_try = {}                     # 주간·월간 보고 마지막 시도 시각(실패 시 30분 뒤 재시도)
        # 외부 생존 신호 — 재검사가 '검사 간격 3배(최소 2분)' 넘게 성공 못 하면 멈춘 것으로 보고 신호를 끊는다
        hb = Heartbeat(_HEARTBEAT.get("url"), _HEARTBEAT.get("every_minutes", 5),
                       stale_after=max(120, 3 * a.scan_interval))
        # 메일 바로가기 주소 — 폰 등 바깥에서 열 주소가 정해지면 notify.dashboard_url 로. 없으면 서버 PC 안 주소.
        dash_base = _NOTIFY.get("dashboard_url") or f"http://127.0.0.1:{a.dashboard}/"
        dash_local = not _NOTIFY.get("dashboard_url")
        # 자가 백업 — 설정 "backup":{"dir","keep","every_hours","enabled"}. 기본: DB 폴더의 backups/ 에 하루 1번, 14개 보관.
        _bk = (_BACKUP if isinstance(_BACKUP, dict) else {})
        bk_on = bool(conn) and _bk.get("enabled", True)
        bk_dir = _bk.get("dir") or (os.path.join(os.path.dirname(os.path.abspath(a.db)), "backups") if a.db else "")
        bk_every = max(1, int(_bk.get("every_hours", 24))) * 3600
        bk_keep = int(_bk.get("keep", 14))
        last_backup_ts = 0.0
        # [자동 차단] 오탐이 거의 없는 고신뢰 사고(미끼 접근·비밀경로 열림)만 스스로 즉시 차단(기본 꺼짐)
        ab_s = auto_block_settings()
        if ab_s["enabled"]:
            _ttl = f"{ab_s['ttl_minutes']}분 뒤 자동 해제" if ab_s["ttl_minutes"] else "수동 해제까지 유지"
            print(f"🚫 자동 차단 켜짐: {', '.join(ab_s['on_types']) or '(유형 없음)'} → "
                  f"{'사내 IP 제외 · ' if ab_s['skip_private'] else ''}즉시 차단({_ttl})")
        # [R0] 업무 DB 매일 자동 백업 — 설정이 잘못됐으면 켜지 않고 이유를 신호등에 띄운다
        dbb_s, dbb_errs = dbb_settings()
        dbb_on = bool(dbb_s.get("enabled")) and not dbb_errs
        dbb_running = threading.Event()
        dbb_cfg_problem = ("DB 자동 백업 설정 오류: " + " / ".join(dbb_errs)) if dbb_s.get("enabled") and dbb_errs else ""
        # [M1] Defender 경보 — 켜져 있으면 every_seconds 마다 새 기록만 읽어 알린다
        def_s, def_errs = def_settings()
        def_on = bool(def_s.get("enabled")) and not def_errs
        def_prob = ("Defender 경보 설정 오류: " + " / ".join(def_errs)) if def_s.get("enabled") and def_errs else ""
        last_def = 0.0
        # [R1~R3] 랜섬웨어 감시 — 켜져 있으면 every_seconds 마다 폴더를 비교
        rw_s, rw_errs = rw_settings()
        rw_on = bool(rw_s.get("enabled")) and not rw_errs
        rw_prob = ("랜섬웨어 감시 설정 오류: " + " / ".join(rw_errs)) if rw_s.get("enabled") and rw_errs else ""
        rw = RansomWatch(rw_s) if rw_on else None
        last_rw = 0.0
        # [M2] 첨부 검문소 — 다운로드 등에 새로 떨어진 변장 파일을 '열기 전에'
        at_s, at_errs = attach_settings()
        at_on = bool(at_s.get("enabled")) and not at_errs
        at_prob = ("첨부 검문 설정 오류: " + " / ".join(at_errs)) if at_s.get("enabled") and at_errs else ""
        aw = AttachWatch(at_s) if at_on else None
        last_at = 0.0
        # [M3] 프로세스 감시 — 문서·메일이 쉘을 띄우면(보안 로그 4688, 켜기는 승인 필요)
        pr_s, pr_errs = proc_settings()
        pr_on = bool(pr_s.get("enabled")) and not pr_errs
        pr_prob = ("프로세스 감시 설정 오류: " + " / ".join(pr_errs)) if pr_s.get("enabled") and pr_errs else ""
        last_pr = 0.0

        def _dbb_job():
            try:
                res = db_backup_once(dbb_s)
                print(("💾 DB 백업 " + {"ok": "완료", "warn": "완료(확인 필요)", "fail": "실패"}[res["status"]])
                      + (f": {res['file']}" if res["file"] else f": {res['problem']}"))
                if res["status"] != "ok" and notify_channels():
                    send_notification(fmt_dbb_msg(res))
            except Exception as e:  # noqa: BLE001 — 백업이 실패해도 상황판은 멈추지 않는다
                print(f"⚠ DB 백업 중 예외(무시하고 계속): {type(e).__name__}: {e}")
            finally:
                dbb_running.clear()

        def _epoch(ts):
            try:
                return datetime.fromisoformat(str(ts)).timestamp()
            except (ValueError, TypeError):
                return time.time()

        while True:
            try:
                now_ts = time.time()
                channels = notify_channels()
                with lock:
                    fresh, state["fresh_incidents"] = state.get("fresh_incidents", []), []
                    ipcache = dict(state["ipinfo"])
                recent = [i for i in fresh if _epoch(i["ts"]) >= started - 600]
                if channels and recent:
                    for inc in recent[:5]:
                        lk = dashboard_link(dash_base, inc.get("id") or inc["key"])
                        send_notification(fmt_incident_msg(inc, ipcache, lk, dash_local), link=lk)
                    if len(recent) > 5:
                        send_notification(f"[{_BRAND}] 🔴 사고 의심 {len(recent) - 5}건 더 — 상황판에서 확인해 주세요")
                if ab_s["enabled"] and fresh:          # 고신뢰 사고는 사람을 기다리지 않고 바로 막는다
                    with lock:
                        blocked_now = set(state["blocked"])
                    for pk in auto_block_pick(fresh, ab_s, _is_trusted, blocked_now):
                        r = block_ip(a.db, pk["ip"], pk["reason"], pk["scope"])
                        if r.get("ok"):
                            key = r.get("key") or pk["ip"]
                            with lock:
                                state["blocked"].add(key)
                            if ab_s["ttl_minutes"]:    # 임시 차단 — N분 뒤 스스로 해제(오발동 자동 복구)
                                def _auto_unblock(k=key):
                                    unblock_ip(a.db, k)
                                    with lock:
                                        state["blocked"].discard(k)
                                threading.Timer(ab_s["ttl_minutes"] * 60, _auto_unblock).start()
                                when = f"{ab_s['ttl_minutes']}분 뒤 자동 해제"
                            else:
                                when = "수동 해제까지 유지"
                            print(f"🚫 자동 차단: {key} ({pk['reason']})")
                            if channels:
                                send_notification(f"[{_BRAND}] 🚫 자동 차단: {key} — {pk['reason']} "
                                                  f"({when} · 상황판에서 즉시 해제 가능)")
                        elif channels and r.get("status") == "failed":
                            send_notification(f"[{_BRAND}] ⚠ 자동 차단 실패: {pk['ip']} — {r.get('message', '')}")
                if mon.urls and now_ts - last_check >= interval:
                    last_check = now_ts
                    for url, what, detail in mon.run():
                        if channels:
                            send_notification(f"[{_BRAND}] " + ("🟠 사이트 응답 없음" if what == "down" else "🟢 사이트 복구")
                                              + f": {url} ({detail})")
                stall = log_stall_problem(a.logfile, stall_min)
                if stall != last_stall:
                    if channels and (stall or last_stall):
                        send_notification(f"[{_BRAND}] " + (f"🟠 {stall}" if stall else "🟢 로그 기록이 다시 들어옵니다"))
                    last_stall = stall
                with lock:
                    last_scan = state.get("last_scan")
                hb_change = hb.tick(now_ts, last_scan)
                if hb_change:
                    print({"ok": f"💓 생존 신호 정상 전송({hb.host()})",
                           "stale": "⚠ 로그 읽기가 멈춰 생존 신호를 끊었습니다(외부 감시 서비스가 알릴 것)",
                           "fail": "⚠ 생존 신호 전송 실패 — 인터넷·주소 확인(다음 차례에 다시)"}[hb_change])
                dbb_prob = dbb_cfg_problem
                if dbb_on:
                    dbb_st = load_dbb_status(dbb_s["dir"])
                    if not dbb_running.is_set() and dbb_due(datetime.now(), dbb_s, dbb_st):
                        dbb_running.set()
                        threading.Thread(target=_dbb_job, daemon=True).start()   # 오래 걸려도 알림을 막지 않게 따로
                    dbb_prob = dbb_problem(dbb_s, dbb_st, datetime.now())
                if def_on and now_ts - last_def >= def_s["every_seconds"]:
                    last_def = now_ts
                    try:
                        d_alerts, _d_digest, d_st = def_check_once(def_s)
                        for ln in d_alerts:
                            print("🛡 PC 보안 경보: " + ln)
                        def_prob = def_problem(d_st)
                    except Exception as e:  # noqa: BLE001 — Defender 읽기가 실패해도 상황판은 멈추지 않는다
                        def_prob = f"Defender 경보 읽기 중 예외: {type(e).__name__}"
                if rw_on and now_ts - last_rw >= rw_s["every_seconds"]:
                    last_rw = now_ts
                    try:
                        r_items, rw_prob = rw.tick()
                        for _lv, _k, ln in r_items:
                            print("🧱 랜섬웨어 감시: " + ln)
                    except Exception as e:  # noqa: BLE001 — 폴더 읽기가 실패해도 상황판은 멈추지 않는다
                        rw_prob = f"랜섬웨어 감시 중 예외: {type(e).__name__}"
                if at_on and now_ts - last_at >= at_s["every_seconds"]:
                    last_at = now_ts
                    try:
                        a_items, at_prob = aw.tick()
                        for _lv, _k, ln in a_items:
                            print("📎 첨부 검문: " + ln)
                    except Exception as e:  # noqa: BLE001
                        at_prob = f"첨부 검문 중 예외: {type(e).__name__}"
                if pr_on and now_ts - last_pr >= pr_s["every_seconds"]:
                    last_pr = now_ts
                    try:
                        p_alerts, p_st = proc_check_once(pr_s)
                        for ln in p_alerts:
                            print("🧬 프로세스 감시: " + ln)
                        pr_prob = proc_problem(p_st)
                    except Exception as e:  # noqa: BLE001
                        pr_prob = f"프로세스 감시 중 예외: {type(e).__name__}"
                health = {"problems": mon.problems() + ([stall] if stall else [])
                          + ([hb.problem()] if hb.problem() else []) + ([dbb_prob] if dbb_prob else [])
                          + ([def_prob] if def_prob else []) + ([rw_prob] if rw_prob else [])
                          + ([at_prob] if at_prob else []) + ([pr_prob] if pr_prob else []),
                          "watching": bool(mon.urls or stall_min or hb.on or dbb_on or def_on or rw_on or at_on or pr_on),
                          "at": datetime.now().strftime("%H:%M:%S")}
                with lock:
                    state["health"] = health
                daily_at = _NOTIFY.get("daily_at", "08:30") if channels else ""
                with lock:
                    trusted_now = set(state["trusted"])
                if conn is not None and daily_at and now_ts - last_daily_try >= 1800:
                    now = datetime.now()
                    if daily_due(now, daily_at, get_meta(conn, "last_daily")):
                        last_daily_try = now_ts          # 전부 실패하면 30분 뒤 다시(재시도 폭주 방지)
                        day = (now - timedelta(days=1)).strftime("%Y-%m-%d")
                        lk = dashboard_link(dash_base)
                        rep = daily_report(conn, day, ipcache, health, trusted=trusted_now, show_internal=_SHOW_INTERNAL)
                        res = send_notification(fmt_daily_msg(rep, lk, dash_local), link=lk)
                        if any(v == "ok" for v in res.values()):
                            set_meta(conn, "last_daily", now.strftime("%Y-%m-%d"))
                # 주간(월요일)·월간(1일) 보고 — 설정 notify.weekly / notify.monthly 가 false 면 끔(기본 켬)
                if conn is not None and daily_at:
                    now = datetime.now()
                    for pk, period in (("weekly", prev_week), ("monthly", prev_month)):
                        if _NOTIFY.get(pk, True) is False or now_ts - last_period_try.get(pk, 0.0) < 1800:
                            continue
                        p_start, p_end, p_key = period(now)
                        if not period_due(now, daily_at, get_meta(conn, f"last_{pk}"), p_key):
                            continue
                        last_period_try[pk] = now_ts
                        lk = dashboard_link(dash_base)
                        rep = period_report(conn, p_start, p_end, ipcache, trusted=trusted_now,
                                            show_internal=_SHOW_INTERNAL)
                        res = send_notification(fmt_period_msg(rep, pk, lk, dash_local), link=lk)
                        if any(v == "ok" for v in res.values()):
                            set_meta(conn, f"last_{pk}", p_key)
                # 자가 백업 — 재시작해도 두 번 안 하게 meta 의 시각을 기준으로
                if bk_on and bk_dir:
                    if last_backup_ts == 0.0:
                        last_backup_ts = _epoch(get_meta(conn, "last_backup")) if get_meta(conn, "last_backup") else 0.0
                    if now_ts - last_backup_ts >= bk_every:
                        try:
                            dest = backup_once(conn, bk_dir, a.config, bk_keep)
                            last_backup_ts = now_ts
                            set_meta(conn, "last_backup", datetime.now().isoformat(timespec="seconds"))
                            print(f"💾 백업 완료: {dest}")
                        except Exception as be:  # noqa: BLE001
                            print(f"⚠ 백업 실패(무시하고 계속): {be}")
            except Exception as e:  # noqa: BLE001 — 알림·감시가 실패해도 상황판은 멈추지 않는다
                print(f"⚠ 알림·감시 실패(무시하고 계속): {e}")
            time.sleep(15)

    # 켤 때마다 새로 만드는 비밀 표 — 진짜 화면에만 심어서, 조치 요청이 그 화면에서 왔는지 확인(CSRF 방지)
    token = secrets.token_urlsafe(24)
    page = (_DASHBOARD_HTML.replace("__LS_TOKEN__", token)
            .replace("__LS_LOGO__", _logo_html())
            .replace("__LS_BRAND__", esc_html(_BRAND)).encode("utf-8"))
    deny = '{"ok":false,"message":"요청 출처를 확인할 수 없어 거절했습니다(상황판 화면에서만 조치할 수 있어요)."}'.encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, body, ctype):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")   # 브라우저가 옛 화면 캐시 못하게
            self.send_header("X-Frame-Options", "DENY")      # 남의 페이지 안에 끼워 클릭 유도 방지
            self.send_header("Content-Security-Policy", "frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):   # noqa: N802 (http.server 가 정한 이름)
            if not _host_ok(self.headers.get("Host")):   # DNS 리바인딩으로 읽어 가기 방지
                self._send(403, deny, "application/json; charset=utf-8")
                return
            if self.path.startswith("/api/alerts"):
                with lock:
                    resp = dict(state["payload"])                 # 얕은 복사 후
                    resp["blocked"] = sorted(state["blocked"])    # 현재 차단 목록을 끼워 보냄
                    resp["trusted"] = sorted(state["trusted"])    # 신뢰(오탐) 목록도
                    resp["ip_lookup"] = _IP_LOOKUP                # 출처 조회 켜짐 여부
                    resp["health"] = state.get("health", {})       # 사이트·로그 감시 상태
                    resp["notify"] = notify_channels()             # 켜진 알림 채널 이름(값은 안 보냄)
                    resp["ipinfo"] = {ip: ipinfo_view(state["ipinfo"][ip])
                                      for ip in payload_ips(resp) if ip in state["ipinfo"]}
                body = json.dumps(resp, ensure_ascii=False).encode("utf-8")
                self._send(200, body, "application/json; charset=utf-8")
            elif self.path.startswith("/api/blocks"):
                with lock:
                    body = json.dumps({"blocked": sorted(state["blocked"])},
                                      ensure_ascii=False).encode("utf-8")
                self._send(200, body, "application/json; charset=utf-8")
            elif self.path.startswith("/api/history"):
                # 조치 기록 화면 — 요청마다 자기 DB 연결을 열고 닫는다(SQLite 스레드 규칙)
                body = json.dumps(load_history(a.db), ensure_ascii=False).encode("utf-8")
                self._send(200, body, "application/json; charset=utf-8")
            elif self.path.startswith("/api/incidents"):
                if a.db:
                    try:
                        _c = open_db(a.db)
                        rows = load_incidents(_c, open_only=False, limit=300)
                        _c.close()
                    except Exception:  # noqa: BLE001
                        rows = []
                else:
                    with lock:
                        rows = sorted(state.get("mem_incidents", {}).values(), key=lambda x: x["ts"], reverse=True)
                body = json.dumps({"rows": rows}, ensure_ascii=False).encode("utf-8")
                self._send(200, body, "application/json; charset=utf-8")
            elif self.path.startswith("/api/deleted"):
                body = json.dumps(load_deleted(a.db), ensure_ascii=False).encode("utf-8")
                self._send(200, body, "application/json; charset=utf-8")
            elif self.path.startswith("/api/ip"):
                q = urllib.parse.urlparse(self.path).query
                ip = (urllib.parse.parse_qs(q).get("ip") or [""])[0]
                rows = []
                if a.db and os.path.exists(a.db) and ip:
                    try:
                        _c = open_db(a.db)
                        rows = intrusions_by_ip(_c, ip)
                        _c.close()
                    except Exception:  # noqa: BLE001
                        rows = []
                body = json.dumps({"ip": ip, "rows": rows}, ensure_ascii=False).encode("utf-8")
                self._send(200, body, "application/json; charset=utf-8")
            elif self.path == "/" or self.path.startswith("/?"):
                self._send(200, page, "text/html; charset=utf-8")
            else:
                self._send(404, b"not found", "text/plain; charset=utf-8")

        def do_POST(self):   # noqa: N802 — 조치 버튼(차단/해제/증거/신뢰)이 부르는 창구
            if self.path not in ("/api/block", "/api/unblock", "/api/evidence",
                                 "/api/trust", "/api/untrust",
                                 "/api/log/delete", "/api/log/restore", "/api/log/purge",
                                 "/api/log/delete_many", "/api/log/restore_many",
                                 "/api/incident/ack", "/api/notify/test"):
                self._send(404, b"not found", "text/plain; charset=utf-8")
                return
            allowed, why = _post_allowed(self.headers, token)
            if not allowed:
                print(f"⚠ 조치 요청 거절({why}) — 출처 확인 실패")
                self._send(403, deny, "application/json; charset=utf-8")
                return
            try:
                n = int(self.headers.get("Content-Length") or 0)
                data = json.loads(self.rfile.read(n) or b"{}")
            except Exception:  # noqa: BLE001 — 깨진 요청은 400 으로
                self._send(400, '{"ok":false,"message":"잘못된 요청입니다."}'.encode("utf-8"),
                           "application/json; charset=utf-8")
                return
            ip = (data.get("ip") or "").strip()
            if self.path == "/api/block":
                scope = "subnet" if data.get("scope") == "subnet" else "ip"
                res = block_ip(a.db, ip, data.get("reason") or "상황판에서 차단", scope)
                if res.get("ok"):
                    key = res.get("key") or ip
                    with lock:
                        state["blocked"].add(key)
                    ttl = data.get("ttl")           # 임시 차단: N초 뒤 자동 해제
                    if ttl:
                        def _auto_unblock(k=key):
                            unblock_ip(a.db, k)
                            with lock:
                                state["blocked"].discard(k)
                        threading.Timer(float(ttl), _auto_unblock).start()
                        res["message"] += f"  ⏱️ {int(float(ttl))//60}분 뒤 자동 해제됩니다."
            elif self.path == "/api/unblock":
                res = unblock_ip(a.db, ip)
                if res.get("ok"):
                    with lock:
                        state["blocked"].discard(res.get("key") or ip)
            elif self.path == "/api/trust":
                res = trust_ip(a.db, ip)
                if res.get("ok"):
                    with lock:
                        state["trusted"].add(ip)
            elif self.path == "/api/untrust":
                res = untrust_ip(a.db, ip)
                if res.get("ok"):
                    with lock:
                        state["trusted"].discard(ip)
            elif self.path == "/api/log/delete":
                res = delete_logs(a.db, data)
            elif self.path == "/api/log/restore":
                res = restore_logs(a.db, data)
            elif self.path == "/api/log/purge":
                res = purge_logs(a.db, data)
            elif self.path == "/api/notify/test":
                if not notify_channels():
                    res = {"ok": False, "message": "알림 채널이 설정되지 않았습니다(logsentry.json 의 notify)."}
                else:
                    r = send_notification(f"[{_BRAND}] 🔔 알림 시험 — 이 메시지가 보이면 알림 설정이 정상입니다.")
                    res = {"ok": all(v == "ok" for v in r.values()),
                           "message": " / ".join(f"{k}: {'성공' if v == 'ok' else v}" for k, v in r.items())}
            elif self.path == "/api/incident/ack":
                key = str(data.get("key") or "")
                if a.db:
                    res = ack_incident(a.db, key, bool(data.get("ack", True)))
                else:
                    with lock:
                        mem = state.setdefault("mem_incidents", {})
                        if key in mem:
                            mem[key]["ack"] = bool(data.get("ack", True))
                            res = {"ok": True, "message": "표시했습니다."}
                        else:
                            res = {"ok": False, "message": "해당 사고 기록이 없습니다."}
            elif self.path == "/api/log/delete_many":
                res = delete_many(a.db, data.get("items"), 1)
            elif self.path == "/api/log/restore_many":
                res = delete_many(a.db, data.get("items"), 0)
            else:                                   # /api/evidence
                res = export_evidence(a.db, ip)
            self._send(200, json.dumps(res, ensure_ascii=False).encode("utf-8"),
                       "application/json; charset=utf-8")

        def log_message(self, *args):   # 상황판 자신의 접근 로그는 콘솔에 찍지 않는다
            pass

    threading.Thread(target=scanner, daemon=True).start()   # 재검사 스레드 시작
    if _IP_LOOKUP:
        threading.Thread(target=enricher, daemon=True).start()   # 출처 조회 스레드(설정으로 켤 때만)
    threading.Thread(target=notifier, daemon=True).start()       # 알림·감시 스레드
    if notify_channels():
        print(f"🔔 알림 켜짐: {'·'.join(notify_channels())} (매일 요약 {_NOTIFY.get('daily_at', '08:30')})")
    if _HEARTBEAT.get("url"):
        if heartbeat_url_ok(_HEARTBEAT["url"]):
            print(f"💓 생존 신호 켜짐: {urllib.parse.urlsplit(_HEARTBEAT['url']).hostname} "
                  f"({_HEARTBEAT.get('every_minutes', 5)}분마다)")
        else:
            print("⚠ 생존 신호 주소가 https 가 아니라서 끕니다(인터넷으로 나가는 신호는 암호화 필수)")
    if _DB_BACKUP.get("enabled"):
        _s, _e = dbb_settings()
        print(f"💾 DB 자동 백업 켜짐: 매일 {_s['at']} · {_s['database']} → {_s['dir']}"
              + (f" + 서버 밖 {_s['offsite_dir']}" if _s["offsite_dir"] else " (서버 밖 사본 없음)")
              if not _e else "⚠ DB 자동 백업 설정 오류로 끕니다: " + " / ".join(_e))
    if _DEFENDER.get("enabled"):
        _s, _e = def_settings()
        print(f"🛡 Defender 경보 켜짐: {_s['every_seconds']}초마다" if not _e
              else "⚠ Defender 경보 설정 오류로 끕니다: " + " / ".join(_e))
    if _RANSOM.get("enabled"):
        _s, _e = rw_settings()
        print(f"🧱 랜섬웨어 감시 켜짐: 업무 폴더 {len(_s['watch_dirs'])}곳 · 백업 폴더 {len(_s['backup_dirs'])}곳 · {_s['every_seconds']}초마다"
              + (" · 미끼 파일" if _s["canary"] else "") if not _e
              else "⚠ 랜섬웨어 감시 설정 오류로 끕니다: " + " / ".join(_e))
    if _ATTACH.get("enabled"):
        _s, _e = attach_settings()
        print(f"📎 첨부 검문 켜짐: 폴더 {len(_s['watch_dirs'])}곳 · {_s['every_seconds']}초마다" if not _e
              else "⚠ 첨부 검문 설정 오류로 끕니다: " + " / ".join(_e))
    if _PROC.get("enabled"):
        _s, _e = proc_settings()
        print(f"🧬 프로세스 감시 켜짐: {_s['every_seconds']}초마다(보안 로그 4688 필요)" if not _e
              else "⚠ 프로세스 감시 설정 오류로 끕니다: " + " / ".join(_e))
    if _HEALTH.get("urls") or _HEALTH.get("log_stall_minutes"):
        print(f"🩺 감시: 사이트 {len(_HEALTH.get('urls') or [])}곳, 로그 멈춤 {_HEALTH.get('log_stall_minutes', 0)}분")
    srv = ThreadingHTTPServer((a.host, a.dashboard), Handler)
    print(f"실시간 상황판 시작 — http://{a.host}:{a.dashboard}"
          f"  ({a.scan_interval}초마다 재검사, Ctrl+C 로 중지)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n상황판 중지.")
        srv.shutdown()


def main():
    p = argparse.ArgumentParser(description="LogSentry — 접근 로그 침입 탐지")
    p.add_argument("logfile", nargs="?", help="접근 로그 파일(nginx/apache/JSON)")
    p.add_argument("--format", default="auto",
                   choices=["auto", "nginx", "apache", "json"],
                   help="로그 형식(기본 auto=자동 감지)")
    p.add_argument("--window", type=int, default=None)
    p.add_argument("--probe-threshold", type=int, default=None)
    p.add_argument("--auth-threshold", type=int, default=None)
    p.add_argument("--rate-threshold", type=int, default=None)
    p.add_argument("--score-threshold", type=int, default=None)
    p.add_argument("--dist-threshold", type=int, default=None,
                   help="분산 경보 문턱 — 한 시간창(--window) 안 서로 다른 IP 수(기본 5)")
    p.add_argument("--alert-log", default=None, help="경보를 이어 적을 파일(간이 기록함)")
    p.add_argument("--webhook", default=None,
                   help="경보를 보낼 웹훅 주소(슬랙/디스코드/범용 HTTP). 설정 파일로도 지정 가능")
    p.add_argument("--config", default="logsentry.json",
                   help="설정 파일(JSON) — 있으면 목록·문턱·신뢰IP·웹훅 을 덮어씀")
    p.add_argument("--watch", type=int, metavar="SECONDS",
                   help="N초마다 자동 재검사(새 경보만)")
    p.add_argument("--dashboard", type=int, metavar="PORT",
                   help="실시간 상황판(웹 화면)을 이 포트로 띄운다. 예: --dashboard 8787")
    p.add_argument("--host", default="127.0.0.1",
                   help="상황판 바인드 주소(기본 127.0.0.1=이 PC에서만. 사내망 공유는 0.0.0.0)")
    p.add_argument("--scan-interval", type=int, default=5,
                   help="상황판이 로그를 다시 읽는 주기(초, 기본 5)")
    p.add_argument("--db", default="logsentry.db",
                   help="침투 흔적을 영구 저장할 SQLite DB 파일(기본 logsentry.db). 빈 값이면 끔")
    p.add_argument("--notify-test", action="store_true",
                   help="설정 파일의 알림 채널로 시험 메시지를 보내고 결과만 보여준 뒤 끝낸다")
    p.add_argument("--db-backup", action="store_true",
                   help="설정 db_backup 대로 업무 DB 를 지금 한 번 백업·검사하고 결과를 보여준 뒤 끝낸다")
    p.add_argument("--verify-vault", action="store_true",
                   help="[R0] 보관된 DB 백업들이 그대로인지(지문 대조·잠금 확인) 점검하고 결과를 보여준 뒤 끝낸다")
    p.add_argument("--defender-check", action="store_true",
                   help="[M1] Defender 새 기록을 한 번 읽어 알림까지 보내고 끝낸다(첫 실행은 책갈피만 꽂음)")
    p.add_argument("--defender-recent", type=int, nargs="?", const=24, metavar="HOURS",
                   help="[M1] 최근 N시간(기본 24) Defender 경보 기록을 보여주기만 한다(알림·책갈피 안 건드림)")
    p.add_argument("--pc-guard", action="store_true",
                   help="[M1] 직원 PC 지킴이 — 상황판 없이 Defender 경보만 계속 읽어 알린다(Ctrl+C 로 중지)")
    p.add_argument("--ransom-check", action="store_true",
                   help="[R1~R3] 랜섬웨어 감시 폴더를 한 번 점검(미끼 두기 · 검사 · 파일 수)하고 끝낸다 — 설치 확인용")
    p.add_argument("--attach-check", metavar="경로", nargs="?", const="",
                   help="[M2] 파일 하나 또는 폴더를 '열지 않고' 검사해 변장 여부를 보여준다(경로 없으면 설정 attach.watch_dirs)")
    p.add_argument("--proc-recent", type=int, nargs="?", const=24, metavar="HOURS",
                   help="[M3] 최근 N시간(기본 24) 보안 로그 4688 에서 문서·메일→쉘 조합을 보여준다(알림·책갈피 안 건드림)")
    p.add_argument("--show-db", type=int, nargs="?", const=30, metavar="N",
                   help="쌓인 침투 흔적 DB 에서 최근 N건(기본 30)을 표로 보여주고 끝낸다")
    a = p.parse_args()

    if a.notify_test:             # 알림 설정 확인만 하고 끝
        load_config(a.config)
        if not notify_channels():
            print("알림 채널이 설정되지 않았습니다 — logsentry.json 에 notify 를 넣으세요.")
            sys.exit(1)
        r = send_notification(f"[{_BRAND}] 🔔 알림 시험 — 이 메시지가 보이면 알림 설정이 정상입니다.")
        for k, v in r.items():
            print(f"  {k}: {'성공' if v == 'ok' else v}")
        sys.exit(0 if all(v == "ok" for v in r.values()) else 1)
    if a.db_backup:               # [R0] 업무 DB 수동 백업 1회(시험·비상용) — enabled 와 무관
        load_config(a.config)
        res = db_backup_once()
        print(fmt_dbb_msg(res))
        if res["removed"]:
            print(f"  (오래된 자동 백업 {res['removed']}개 정리)")
        sys.exit(1 if res["status"] == "fail" else 0)
    if a.verify_vault:            # [R0] 보관된 백업이 그대로인지 점검(지문 대조·잠금 확인)
        load_config(a.config)
        s, errs = dbb_settings()
        if errs:
            print("설정 오류: " + " / ".join(errs))
            sys.exit(1)
        results = [verify_vault(s["dir"], s["database"])]
        if s["offsite_dir"]:
            results.append(verify_vault(s["offsite_dir"], s["database"]))
        print(fmt_vault_msg(results))
        sys.exit(1 if any(r["problems"] for r in results) else 0)
    if a.defender_recent is not None:   # [M1] 보기만
        evs, err = def_query(since_hours=a.defender_recent)
        if err:
            print("Defender 기록을 못 읽었습니다: " + err)
            sys.exit(1)
        print(f"최근 {a.defender_recent}시간 Defender 경보 기록 {len(evs)}건")
        for ev in evs:
            lv, ln = def_describe(ev)
            print(f"  [{ {'alert': '경보', 'watch': '감사', 'info': '상태'}.get(lv, lv) }] {ev['at'][:10]} {ln}")
        return
    if a.attach_check is not None:      # [M2] 파일/폴더 한 번 검사(열지 않음)
        load_config(a.config)
        s, _e = attach_settings()
        targets = [a.attach_check] if a.attach_check else s["watch_dirs"]
        if not targets:
            print("검사할 경로를 주거나 설정 attach.watch_dirs 를 채우세요.")
            sys.exit(1)
        files, bad = [], False
        for t in targets:
            if os.path.isdir(t):
                snap, _tr, _er = rw_scan(t, 50000)
                files += [os.path.join(t, r) for r in snap]
            elif os.path.isfile(t):
                files.append(t)
            else:
                print(f"⚠ 없음: {t}"); bad = True
        for fp in files:
            items = m2_inspect(fp, max_bytes=s["max_bytes"], zip_members=s["zip_members"])
            if items:
                bad = True
                print(f"\n⚠ {os.path.basename(fp)}")
                for lv, _k, d in items:
                    print(("   🔴 " if lv == "alert" else "   🟠 ") + d)
            else:
                print(f"✓ {os.path.basename(fp)} — 문서로 보임")
        sys.exit(1 if bad else 0)
    if a.proc_recent is not None:       # [M3] 보기만
        evs, err = proc_query(since_hours=a.proc_recent)
        if err:
            print("보안 로그(4688)를 못 읽었습니다: " + err
                  + "\n(관리자 권한 + '프로세스 만들기 감사'가 켜져 있어야 합니다)")
            sys.exit(1)
        hits = [ln for ev in evs for lv, ln in [proc_describe(ev)] if lv == "alert"]
        print(f"최근 {a.proc_recent}시간 4688 {len(evs)}건 중 수상한 문서·메일→쉘 조합 {len(hits)}건")
        for ln in hits:
            print("  🔴 " + ln)
        return
    if a.ransom_check:            # [R1~R3] 한 번 점검 — 미끼 두기 · 미끼 검사 · 폴더 읽기
        load_config(a.config)
        s, errs = rw_settings(dict(_RANSOM, enabled=True))
        if errs:
            print("⚠ ransom 설정 오류: " + " / ".join(errs))
            sys.exit(1)
        st = load_rw_state(s["state_dir"])
        canaries, bad = st.get("canaries") or {}, False
        for d in s["watch_dirs"] + s["backup_dirs"]:
            snap, trunc, err = rw_scan(d, s["max_files"])
            issues, cerr = [], ""
            if s["canary"] and os.path.isdir(d):
                issues, canaries[d], cerr = rw_canary_check(d, canaries.get(d))
            bad = bad or bool(err or cerr or issues)
            print(f"{'⚠' if err or cerr or issues else '✓'} {d} — 파일 {len(snap)}개" + (" (일부만)" if trunc else "")
                  + (f" · {err}" if err else "") + (f" · {cerr}" if cerr else "")
                  + ("".join(f"\n    🔴 {x}" for x in issues)))
        st["canaries"] = canaries
        save_rw_state(s["state_dir"], st)
        sys.exit(1 if bad else 0)
    if a.defender_check or a.pc_guard:  # [M1] 한 번 / 계속
        load_config(a.config)
        if a.pc_guard:                     # [자기 무결성] 지킴이가 자기 코드 지문을 기준과 대조(바꿔치기 탐지)
            _me = os.path.abspath(__file__)
            _base = os.path.join(os.path.dirname(_me), "infoguard-self.sha256")
            _ist, _idig = self_integrity_check(_me, _base)
            if _ist == "first":
                print(f"🔐 지킴이 무결성 기준 기록({_idig}…)")
            elif _ist == "changed":
                msg = (f"[{_BRAND}] 🟠 지킴이 코드가 바뀌었습니다({_idig}…) — 방금 갱신한 게 맞으면 무시, "
                       "아니라면 누가 지킴이를 바꿔치기했을 수 있으니 확인하세요.")
                print(msg)
                if notify_channels():
                    send_notification(msg)
            elif _ist == "error":
                print("⚠ 지킴이 무결성 점검: " + _idig)
        s, errs = def_settings()
        if errs:
            print("⚠ defender 설정 오류: " + " / ".join(errs))
            sys.exit(1)
        if not notify_channels():
            print("(알림 채널이 없어 화면에만 보여줍니다 — logsentry.json 의 notify)")
        rw_s, rw_errs = rw_settings()       # [R1~R3] PC 지킴이는 랜섬웨어 감시도 같이(켜져 있으면)
        rw = RansomWatch(rw_s) if a.pc_guard and rw_s.get("enabled") and not rw_errs else None
        if rw_s.get("enabled") and rw_errs:
            print("⚠ ransom 설정 오류로 랜섬웨어 감시는 끕니다: " + " / ".join(rw_errs))
        at_s2, at_errs2 = attach_settings()   # [M2] 첨부 검문도 같이
        aw = AttachWatch(at_s2) if a.pc_guard and at_s2.get("enabled") and not at_errs2 else None
        pr_s2, pr_errs2 = proc_settings()     # [M3] 프로세스 감시도 같이
        pr_on2 = a.pc_guard and pr_s2.get("enabled") and not pr_errs2
        last_rw = last_at = last_pr = 0.0
        # 루프는 켜진 기능 중 '가장 짧은 주기'로 돈다(안 그러면 Defender 주기 60초에 다른 감시가 묶임)
        loop_sleep = min([s["every_seconds"]]
                         + ([at_s2["every_seconds"]] if aw else [])
                         + ([rw_s["every_seconds"]] if rw else [])
                         + ([pr_s2["every_seconds"]] if pr_on2 else []))
        last_pr_problem = last_def_problem = ""   # 같은 '문제'는 바뀔 때만 알려 로그 도배를 막는다
        # [자체 감시 — 죽은 사람 스위치] 공격자가 지킴이를 먼저 끄거나 PC 가 꺼지면 스스로 못 알린다.
        #   외부 생존신호 서비스(healthchecks.io 등)에 몇 분마다 신호를 보내고, 끊기면 '그쪽에서' 알린다.
        #   서버 heartbeat 와 같은 장치를 PC 마다 하나씩. 루프가 도는 한 살아있음(last_scan 자리에 now 를 넣어 항상 '신선').
        pc_hb = Heartbeat(_HEARTBEAT.get("url"), _HEARTBEAT.get("every_minutes", 5)) if a.pc_guard else None
        if a.pc_guard:
            if pc_hb.on:
                print(f"💓 생존 신호 켜짐: {pc_hb.host()} ({_HEARTBEAT.get('every_minutes', 5)}분마다) — "
                      "지킴이가 꺼지면 외부 서비스가 알립니다")
            else:
                print("ℹ 생존 신호 꺼짐(설정 heartbeat.url 없음) — 지킴이가 꺼져도 자동 통보가 없습니다. "
                      "권장: PC 마다 생존신호 주소를 넣으세요")
        while True:
            if rw and time.time() - last_rw >= rw_s["every_seconds"]:
                last_rw = time.time()
                r_items, r_prob = rw.tick()
                for lv, _k, ln in r_items:
                    print(("🔴 " if lv == "alert" else "🟠 ") + ln)
                if r_prob:
                    print("⚠ " + r_prob)
            if aw and time.time() - last_at >= at_s2["every_seconds"]:
                last_at = time.time()
                a_items, a_prob = aw.tick()
                for lv, _k, ln in a_items:
                    print(("🔴 " if lv == "alert" else "🟠 ") + ln)
                if a_prob:
                    print("⚠ " + a_prob)
            if pr_on2 and time.time() - last_pr >= pr_s2["every_seconds"]:
                last_pr = time.time()
                p_alerts, p_st = proc_check_once(pr_s2)
                for ln in p_alerts:
                    print("🔴 " + ln)
                pp = proc_problem(p_st)
                if pp != last_pr_problem:        # 같은 오류(예: 권한 없음) 반복 출력 안 함
                    if pp:
                        print("⚠ " + pp)
                    last_pr_problem = pp
            alerts, digest, st = def_check_once(s)
            dp = def_problem(st) if st.get("error") else ""
            if dp != last_def_problem:
                if dp:
                    print("⚠ " + dp)
                last_def_problem = dp
            for ln in alerts:
                print("🔴 " + ln)
            for ln in digest:
                print("🟠 " + ln)
            if a.defender_check:
                print(f"책갈피 {st.get('bookmark')} · 바로 알림 {len(alerts)}건 · 감사 모아둠 {len(st.get('pending_watch') or [])}건")
                sys.exit(1 if st.get("error") else 0)
            if pc_hb:                              # 루프가 한 바퀴 돌 때마다 '살아있음' 신호(끊기면 외부가 알림)
                hb_change = pc_hb.tick(time.time(), time.time())
                if hb_change:
                    print({"ok": f"💓 생존 신호 전송 정상({pc_hb.host()})",
                           "fail": "⚠ 생존 신호 전송 실패 — 인터넷·주소 확인(다음 차례에 다시)",
                           "stale": ""}[hb_change])
            try:
                time.sleep(loop_sleep)
            except KeyboardInterrupt:
                print("\nPC 지킴이 중지.")
                return
    if a.show_db is not None:     # DB 조회만 하고 끝(상황판 안 켜도 됨)
        print_db(a.db, a.show_db)
        return
    if not a.logfile:
        p.error("접근 로그 파일을 지정하세요. (또는 --show-db 로 쌓인 DB 조회)")

    # 설정 파일을 읽어 목록·신뢰IP 를 덮어쓰고, 문턱은 명령줄 > 설정파일 > 기본값 순으로 정한다
    th = load_config(a.config)
    if a.window is None:
        a.window = th["window"]
    if a.probe_threshold is None:
        a.probe_threshold = th["probe"]
    if a.auth_threshold is None:
        a.auth_threshold = th["auth"]
    if a.rate_threshold is None:
        a.rate_threshold = th["rate"]
    if a.score_threshold is None:
        a.score_threshold = th["score"]
    if a.dist_threshold is None:
        a.dist_threshold = th["dist_ip"]
    if not a.webhook:           # 명령줄 > 설정파일 순으로 웹훅 주소를 정한다
        a.webhook = th["webhook"]

    if a.dashboard:             # 실시간 상황판 모드(웹 화면)
        run_dashboard(a)
        return

    if a.watch:                 # 자동 감시 모드
        run_watch(a)
        return

    events, bad = load_events(a.logfile, a.format)   # 한 번만 검사
    results = analyze(events, a.window, a.probe_threshold,
                      a.auth_threshold, a.rate_threshold, a.score_threshold)
    alerts = [r for r in results if r["level"] == "alert"]
    watches = [r for r in results if r["level"] == "watch"]

    print(f"LogSentry — 로그 {len(events)}줄 분석"
          + (f" (형식 불일치 {bad}줄 건너뜀)" if bad else "") + "\n")
    print("🔴 경보" if alerts else "🔴 경보 없음")
    for r in alerts:
        print("  " + fmt_screen(r))
    print()
    print("🟡 관찰" if watches else "🟡 관찰 없음")
    for r in watches:
        print("  " + fmt_screen(r))

    # [v2] 서버 전체 관점 — 여러 IP 로 쪼갠 분산 공격
    dist = detect_distributed(events, a.window, a.dist_threshold)
    print()
    print("🌐 분산 의심" if dist else "🌐 분산 의심 없음")
    for d in dist:
        print(f"  {d['kind']} — 서로 다른 IP {d['ips']}개 (한 {d['window']}초 창)")

    if a.alert_log and results:
        write_alert_log(a.alert_log, results)
        print(f"\n📝 경보 {len(alerts)}건·관찰 {len(watches)}건을 {a.alert_log} 에 기록")

    if a.webhook and alerts:
        send_webhook(a.webhook, alerts)
        print(f"📡 경보 {len(alerts)}건을 웹훅으로 전송")


def fmt_screen(r):
    """화면용(한글) — 사람이 읽기 좋게."""
    span = f" ({r['first']:%m-%d %H:%M}~{r['last']:%H:%M})" if r["first"] and r["last"] else ""
    return (f"IP {r['ip']} — 점수 {r['score']} · 서로 다른 경로 {r['distinct_paths']}개{span}"
            f"\n       {' · '.join(r['reasons'])}")


def fmt_file(r):
    """파일 기록용(ASCII key=value) — 어떤 도구·인코딩에서도 안 깨지고 기계가 파싱 가능."""
    span = ""
    if r["first"] and r["last"]:
        span = f" first={r['first']:%Y-%m-%dT%H:%M} last={r['last']:%H:%M}"
    return (f"ip={r['ip']} score={r['score']} distinct_paths={r['distinct_paths']} "
            f"notfound={r['nf']} authfail={r['auth']} probe_paths={r['probes']} "
            f"tool_ua={int(r['tool'])} rate={r['rate']}{span}")


if __name__ == "__main__":
    main()
