"""LogSentry 탐지 검증 테스트 — 표준 라이브러리 unittest 만 사용(의존성 0).

"이런 공격 로그를 넣으면 이 IP 가 경보로 떠야 한다"를 코드로 고정해 둔다.
규칙을 고치다 탐지가 깨지면 이 테스트가 실패로 알려 준다.

실행:  python -m unittest -v
"""
import json
import os
import sqlite3
import stat
import tempfile
import time
import unittest
from datetime import date as date_, datetime, timedelta, timezone
from unittest import mock

import logsentry
from logsentry import (LoginTracker, _block_refusal, _host_ok, _post_allowed, _is_private, _subnet24,
                       _target_rule, _valid_ipv4, alert_key, analyze,
                       analyze_logins, block_ip, build_dashboard_payload,
                       build_timeline, detect_distributed, export_evidence,
                       delete_logs, delete_many, edge_blocked, persistent_attackers, block_candidates, load_config, load_deleted, load_history, load_trusted, purge_logs, restore_logs, open_db, parse_line,
                       recent_intrusions, intrusions_by_ip, hourly_trend, daily_trend, kind_counts, country_attacks, today_summary, recommend, is_tool, send_webhook, store_events,
                       trust_ip, unblock_ip, untrust_ip)

# 기본 문턱(main 의 기본값과 같게)
DEFAULTS = dict(window=60, probe_threshold=5, auth_threshold=5,
                rate_threshold=20, score_threshold=6)


def nginx(ip, hhmmss, method, path, status, ua):
    """nginx combined 형식 한 줄을 만든다."""
    return (f'{ip} - - [10/Nov/2026:{hhmmss} +0900] "{method} {path} HTTP/1.1" '
            f'{status} 512 "-" "{ua}"')


def run(lines):
    """로그 줄들을 분석해 {ip: 결과} 로 돌려준다."""
    events = [e for e in (parse_line(l) for l in lines) if e]
    return {r["ip"]: r for r in analyze(events, **DEFAULTS)}


BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0"
PROBES = ["/.env", "/.git/config", "/wp-login.php", "/admin", "/phpmyadmin", "/actuator/env"]


class TestDetection(unittest.TestCase):

    def test_1_scanner_is_alerted(self):
        """없는 주소를 훑는 스캐너는 경보."""
        lines = [nginx("45.146.0.99", f"09:01:0{i}", "GET", p, 404, "python-requests/2.31")
                 for i, p in enumerate(PROBES)]
        r = run(lines)
        self.assertIn("45.146.0.99", r)
        self.assertEqual(r["45.146.0.99"]["level"], "alert")
        self.assertEqual(r["45.146.0.99"]["nf"], 6)

    def test_2_bruteforce_is_alerted(self):
        """로그인 무차별(401/403 반복)은 경보."""
        lines = [nginx("185.220.101.5", f"09:03:1{i}", "POST", "/api/login", 401, "curl/8.4.0")
                 for i in range(6)]
        r = run(lines)
        self.assertEqual(r["185.220.101.5"]["level"], "alert")
        self.assertEqual(r["185.220.101.5"]["auth"], 6)

    def test_3_slow_attack_is_alerted(self):
        """40분에 걸쳐 조금씩 쑤시는 느린 공격도 IP 합산 점수로 경보."""
        lines = [nginx("141.98.80.1", "09:05:00", "GET", "/.env", 404, "Go-http-client/1.1"),
                 nginx("141.98.80.1", "09:25:00", "GET", "/admin", 404, "Go-http-client/1.1"),
                 nginx("141.98.80.1", "09:45:00", "GET", "/server-status", 404, "Go-http-client/1.1")]
        r = run(lines)
        self.assertEqual(r["141.98.80.1"]["level"], "alert")
        # 경보만 보면 다른 점수로 문턱을 넘어 고장을 놓친다 → 셈 자체도 확인
        self.assertEqual(r["141.98.80.1"]["nf"], 3)
        self.assertEqual(r["141.98.80.1"]["probes"], 3)
        self.assertTrue(r["141.98.80.1"]["tool"])

    def test_4_normal_user_is_not_alerted(self):
        """정상 브라우저 사용자는 경보가 없어야 한다(오탐 방지)."""
        lines = [nginx("203.0.113.10", "09:00:01", "GET", "/", 200, BROWSER),
                 nginx("203.0.113.10", "09:00:04", "GET", "/products", 200, BROWSER),
                 nginx("203.0.113.10", "09:00:09", "POST", "/api/login", 200, BROWSER),
                 nginx("203.0.113.10", "09:01:00", "GET", "/cart", 200, BROWSER)]
        r = run(lines)
        self.assertNotIn("203.0.113.10", r)

    def test_5_json_format_detects_same(self):
        """같은 스캐너를 JSON 양식으로 넣어도 똑같이 경보(어댑터)."""
        lines = [json.dumps({"remote_addr": "45.146.0.99",
                             "time": f"2026-11-10T09:01:0{i}+09:00",
                             "method": "GET", "uri": p, "status": 404,
                             "user_agent": "python-requests/2.31"})
                 for i, p in enumerate(PROBES)]
        r = run(lines)
        self.assertEqual(r["45.146.0.99"]["level"], "alert")
        self.assertEqual(r["45.146.0.99"]["nf"], 6)

    def test_6_noise_is_ignored(self):
        """favicon·robots.txt 같은 정상 소음은 세지 않는다."""
        lines = [nginx("203.0.113.10", f"09:00:0{i}", "GET", p, 404, BROWSER)
                 for i, p in enumerate(["/favicon.ico", "/robots.txt"] * 4)]
        r = run(lines)
        self.assertNotIn("203.0.113.10", r)

    def test_7_stealthy_combined_is_alerted(self):
        """저강도라도 서로 다른 신호가 겹치면(없는주소+인증실패) 종합점수로 경보.

        개별 신호는 각 문턱(5) 미만이고 UA 도 브라우저로 위장 → 예전엔 조용히 통과했다.
        INFOLINK 데모에서 발견한 약점(복합 의심).
        """
        lines = [nginx("185.220.101.50", f"09:10:0{i}", "GET", p, 404, BROWSER)
                 for i, p in enumerate(["/legacy", "/old", "/v1x", "/arch"])]
        lines += [nginx("185.220.101.50", f"09:10:1{i}", "POST", "/auth/login", 401, BROWSER)
                  for i in range(4)]
        r = run(lines)
        self.assertIn("185.220.101.50", r)
        self.assertEqual(r["185.220.101.50"]["level"], "alert")

    def test_8_single_signal_failed_logins_not_alerted(self):
        """정상 직원이 비번 몇 번 틀린 것(단일 종류 신호)은 복합 의심으로 오탐하지 않는다."""
        lines = [nginx("203.0.113.88", f"09:20:0{i}", "POST", "/auth/login", 401, BROWSER)
                 for i in range(3)]
        r = run(lines)
        self.assertNotIn("203.0.113.88", r)

    def test_9_account_lockout_423_counts_as_auth(self):
        """계정잠금(423)도 인증 실패로 세어, 무차별 로그인을 놓치지 않는다."""
        lines = [nginx("198.51.100.7", f"09:30:0{i}", "POST", "/auth/login", 401, "curl/8.4.0")
                 for i in range(4)]
        lines += [nginx("198.51.100.7", f"09:30:1{i}", "POST", "/auth/login", 423, "curl/8.4.0")
                  for i in range(2)]
        r = run(lines)
        self.assertEqual(r["198.51.100.7"]["level"], "alert")
        self.assertEqual(r["198.51.100.7"]["auth"], 6)   # 401×4 + 423×2

    def test_10_probe_path_detected_regardless_of_status(self):
        """비표준 상태코드(307 등)여도 탐침 경로는 경로 패턴으로 잡힌다.

        ShotTrace 검증: 없는 주소가 404 가 아니라 307(리다이렉트)로 나가도
        /.env·/admin 같은 탐침 경로는 상태코드와 무관하게 탐지된다('경로 패턴은 살아남음').
        """
        lines = [nginx("45.1.1.1", f"09:00:0{i}", "GET", p, 307, "python-requests/2.31")
                 for i, p in enumerate(PROBES)]
        r = run(lines)
        self.assertIn("45.1.1.1", r)
        self.assertEqual(r["45.1.1.1"]["nf"], 0)             # 404 가 아니라 '없는 주소'는 0
        self.assertGreaterEqual(r["45.1.1.1"]["probes"], 5)  # 그래도 탐침 경로로 잡힘


class TestConfigAndAlerts(unittest.TestCase):
    """설정 파일·웹훅·감시 이름표 — 손으로만 확인하던 것을 테스트로 고정."""

    def setUp(self):
        # load_config 가 바꾸는 전역을 백업(테스트 간 오염 방지)
        self._backup = (logsentry._TOOL_UA, logsentry._PROBE_PATHS, logsentry._SKIP,
                        logsentry._TRUSTED_IPS, logsentry._AUTH_STATUSES)

    def tearDown(self):
        (logsentry._TOOL_UA, logsentry._PROBE_PATHS, logsentry._SKIP,
         logsentry._TRUSTED_IPS, logsentry._AUTH_STATUSES) = self._backup

    def test_alert_key_groups_by_ip_and_level(self):
        """감시 이름표는 IP+등급 — 같은 공격자는 한 이름표, 승격 시 다른 이름표."""
        self.assertEqual(alert_key({"ip": "1.2.3.4", "level": "alert"}),
                         alert_key({"ip": "1.2.3.4", "level": "alert"}))
        self.assertNotEqual(alert_key({"ip": "1.2.3.4", "level": "watch"}),
                            alert_key({"ip": "1.2.3.4", "level": "alert"}))

    def test_load_config_overrides(self):
        """설정 파일이 신뢰IP·인증코드·문턱을 덮어쓴다."""
        cfg = {"trusted_ips": ["9.9.9.9"], "auth_statuses": [401, 403, 423, 422],
               "thresholds": {"score": 99}}
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cfg, f)
        try:
            th = load_config(path)
            self.assertEqual(th["score"], 99)
            self.assertIn("9.9.9.9", logsentry._TRUSTED_IPS)
            self.assertIn(422, logsentry._AUTH_STATUSES)
        finally:
            os.remove(path)

    def test_load_config_missing_uses_defaults(self):
        """설정 파일이 없으면 조용히 기본값."""
        th = load_config("no_such_config_xyz.json")
        self.assertEqual(th["window"], 60)
        self.assertEqual(th["webhook"], "")

    def test_trusted_ip_excluded_from_alerts(self):
        """신뢰 IP 는 공격해도 경보에서 빠진다(오탐 방지)."""
        lines = [nginx("9.9.9.9", f"09:40:0{i}", "GET", p, 404, "sqlmap/1.7")
                 for i, p in enumerate(PROBES)]
        # 설정으로 9.9.9.9 를 신뢰 IP 로
        logsentry._TRUSTED_IPS = ("9.9.9.9",)
        r = run(lines)
        self.assertNotIn("9.9.9.9", r)

    def test_send_webhook_noop_without_url_or_alert(self):
        """주소가 없거나 경보가 없으면 전송을 시도조차 안 한다."""
        with mock.patch("logsentry.urllib.request.urlopen") as m:
            send_webhook("", [{"level": "alert", "ip": "1.1.1.1",
                               "score": 9, "reasons": ["x"]}])
            send_webhook("http://x.test/h", [{"level": "watch", "ip": "1.1.1.1",
                                              "score": 3, "reasons": ["x"]}])
            self.assertFalse(m.called)

    def test_send_webhook_posts_alert(self):
        """경보가 있고 주소가 있으면 실제로 POST 를 시도한다."""
        r = {"level": "alert", "ip": "1.1.1.1", "score": 9,
             "reasons": ["없는 주소 10회"]}
        with mock.patch("logsentry.urllib.request.urlopen") as m:
            send_webhook("http://x.test/hook", [r])
            self.assertTrue(m.called)


class TestDistributed(unittest.TestCase):
    """[v2] 여러 IP 로 쪼갠 분산 공격 — 서버 전체 관점 탐지."""

    def test_distributed_attack_detected(self):
        """10개 IP가 짧은 창에 몰려 각자 조용히 공격해도 집단으로 잡는다."""
        lines = []
        for n in range(10):
            lines.append(nginx(f"10.1.1.{n}", f"09:00:0{n}", "GET",
                               f"/page-{n}", 404, BROWSER))
            lines.append(nginx(f"10.1.1.{n}", f"09:00:0{n}", "POST",
                               "/auth/login", 401, BROWSER))
        events = [e for e in (parse_line(l) for l in lines) if e]
        kinds = {d["kind"] for d in detect_distributed(events, 60, 5)}
        self.assertIn("분산 무차별(인증실패)", kinds)
        self.assertIn("분산 스캔(없는 주소)", kinds)
        # 개별 IP 관점에선 아무도 경보가 아니어야(각 점수 3) — 그래서 분산 눈이 필요
        r = run(lines)
        self.assertEqual([x for x in r.values() if x["level"] == "alert"], [])

    def test_distributed_spread_in_time_not_alerted(self):
        """같은 IP 수라도 시간에 흩어져 있으면(창에 안 뭉치면) 분산 아님."""
        lines = [nginx(f"10.2.2.{n}", f"09:{n:02d}:00", "POST",
                       "/auth/login", 401, BROWSER) for n in range(10)]
        events = [e for e in (parse_line(l) for l in lines) if e]
        self.assertEqual(detect_distributed(events, 60, 5), [])

    def test_distributed_few_ips_not_alerted(self):
        """IP 수가 문턱 미만이면 분산 아님."""
        lines = [nginx(f"3.3.3.{n}", f"09:00:0{n}", "POST",
                       "/auth/login", 401, BROWSER) for n in range(3)]
        events = [e for e in (parse_line(l) for l in lines) if e]
        self.assertEqual(detect_distributed(events, 60, 5), [])


class TestAccountDimension(unittest.TestCase):
    """[v2 미들웨어] 계정 차원 — 접근 로그엔 없는 '어느 계정' 공격."""

    BASE = datetime(2026, 11, 13, 10, 0, 0, tzinfo=timezone.utc)

    def _ev(self, ip, account, success, sec):
        return {"ts": self.BASE + timedelta(seconds=sec), "ip": ip,
                "account": account, "success": success}

    def test_password_spray_detected(self):
        """한 IP 가 짧은 시간에 여러 계정에 실패 → 비밀번호 스프레이."""
        ev = [self._ev("6.6.6.6", f"user{n}", False, n * 3) for n in range(10)]
        kinds = {h["kind"] for h in analyze_logins(ev, 60, 5, 5, 5)}
        self.assertIn("비밀번호 스프레이", kinds)

    def test_account_focus_detected(self):
        """한 계정에 여러 IP 가 실패 → 계정 집중 공격."""
        ev = [self._ev(f"7.7.7.{n}", "admin", False, n * 3) for n in range(10)]
        kinds = {h["kind"] for h in analyze_logins(ev, 60, 5, 5, 5)}
        self.assertIn("계정 집중 공격", kinds)

    def test_normal_login_not_flagged(self):
        """한 사람이 본인 계정 비번 몇 번 실수한 것은 공격 아님."""
        ev = [self._ev("8.8.8.8", "me", False, n * 2) for n in range(3)]
        self.assertEqual(analyze_logins(ev, 60, 5, 5, 5), [])

    def test_successful_logins_ignored(self):
        """성공한 로그인은 세지 않는다(실패만 신호)."""
        ev = [self._ev("6.6.6.6", f"user{n}", True, n * 3) for n in range(10)]
        self.assertEqual(analyze_logins(ev, 60, 5, 5, 5), [])

    def test_simple_bruteforce_detected(self):
        """아이디 그대로 비밀번호만 바꿔 반복(한 IP+계정 반복)도 잡는다.

        스프레이(서로 다른 계정)·집중(서로 다른 IP) 어디에도 안 걸리던 빈틈 —
        가장 전형적인 로그인 무차별. (ShotTrace 운영 검증서 발견)
        """
        ev = [self._ev("9.9.9.9", "admin", False, n * 2) for n in range(6)]
        kinds = {h["kind"] for h in analyze_logins(ev, 60, 5, 5, 5)}
        self.assertIn("단순 무차별", kinds)
        # 스프레이(계정 1개)·집중(IP 1개)에는 해당 안 됨
        self.assertNotIn("비밀번호 스프레이", kinds)
        self.assertNotIn("계정 집중 공격", kinds)

    def test_bruteforce_below_threshold_not_flagged(self):
        """반복이 문턱 미만이면(비번 몇 번 실수) 공격 아님 — 오탐 방지."""
        ev = [self._ev("9.9.9.9", "admin", False, n * 2) for n in range(4)]
        self.assertEqual(analyze_logins(ev, 60, 5, 5, 5), [])

    def test_login_tracker_record_and_check(self):
        """드롭인 감시기: record 로 모아 check 로 스프레이를 잡는다."""
        t = LoginTracker(window=60, spray_threshold=5, account_threshold=5)
        for n in range(10):
            t.record("6.6.6.6", f"user{n}", False,
                     ts=self.BASE + timedelta(seconds=n * 2))
        kinds = {h["kind"] for h in t.check()}
        self.assertIn("비밀번호 스프레이", kinds)

    def test_login_tracker_prunes_old(self):
        """keep_seconds 보다 오래된 시도는 버려 메모리가 무한히 늘지 않는다."""
        t = LoginTracker(keep_seconds=100)
        t.record("1.1.1.1", "a", False, ts=self.BASE)
        t.record("1.1.1.1", "b", False, ts=self.BASE + timedelta(seconds=200))
        self.assertEqual(len(t._events), 1)   # 첫 건은 100초 넘어 버려짐

    def test_login_tracker_works_despite_http_200(self):
        """상태코드 무관: 로그인 실패가 HTTP 200 이어도 잡는다(ShotTrace 치명 약점 ①의 해법).

        ShotTrace(Next.js 서버액션)는 로그인 실패도 HTTP 200 이라 접근 로그 기반
        인증 탐지(P2)가 무력했다. LoginTracker 는 상태코드가 아니라 앱이 판정한
        success 를 직접 받으므로, 200 이든 307 이든 스프레이를 정확히 잡는다.
        """
        t = LoginTracker(window=60, spray_threshold=5, account_threshold=5)
        for n in range(10):
            # HTTP 응답은 200 이지만 앱이 판정한 success=False 로 기록
            t.record("9.9.9.9", f"user{n}", success=False,
                     ts=self.BASE + timedelta(seconds=n * 2))
        kinds = {h["kind"] for h in t.check()}
        self.assertIn("비밀번호 스프레이", kinds)


class TestDashboardAndDB(unittest.TestCase):
    """[v2 상황판] 대응 추천·침투 흔적 DB·타임라인 — 대표님 요청 기능."""

    def _events(self):
        """공격자 1명이 탐침 경로 6개(404)를 쑤시고, 중간에 정상 소음(favicon) 한 건."""
        lines = [nginx("203.0.113.77", f"09:00:0{i}", "GET", p, 404, "python-requests/2.31")
                 for i, p in enumerate(PROBES)]
        lines.append(nginx("203.0.113.77", "09:00:30", "GET", "/favicon.ico", 404,
                           "python-requests/2.31"))   # 정상 소음 — 세면 안 됨
        return [e for e in (parse_line(l) for l in lines) if e]

    def test_payload_counts_each_request_once(self):
        """공격 요청(건)=공격자가 보낸 요청 수 — 한 요청을 한 번만 세고 소음(favicon)은 뺀다."""
        results = analyze(self._events(), **DEFAULTS)
        p = build_dashboard_payload(results, [], [])
        self.assertEqual(p["attempt_count"], 6)   # 요청 6건(favicon 제외, 탐침을 더해 12로 부풀면 안 됨)
        self.assertEqual(p["ip_count"], 1)

    def test_attempt_count_on_redirect_server(self):
        """리다이렉트(307) 서버 — 404가 0이라도 공격 요청 수가 실제값으로 잡힌다(ShotTrace 교훈)."""
        lines = [nginx("203.0.113.77", f"09:00:0{i}", "GET", p, 307, "sqlmap/1.7")
                 for i, p in enumerate(PROBES)]
        events = [e for e in (parse_line(l) for l in lines) if e]
        p = build_dashboard_payload(analyze(events, **DEFAULTS), [], [])
        self.assertEqual(p["attempt_count"], len(PROBES))   # 307이어도 6건으로 잡힘(옛 지표는 0)

    def test_timeline_newest_first_and_skips_noise(self):
        """타임라인은 최근 공격이 맨 위, 정상 소음(favicon)은 제외."""
        tl = build_timeline(self._events(), 60)
        self.assertEqual(len(tl), 6)                            # favicon 제외 6건
        times = [row["time"] for row in tl]
        self.assertEqual(times, sorted(times, reverse=True))   # 내림차순(최근 먼저)
        self.assertTrue(all("favicon" not in row["path"] for row in tl))

    def test_recommend_has_actions_and_block_command(self):
        """추천은 조치 목록과, 그 IP 를 박은 Windows 차단 명령을 준다."""
        rec = recommend("203.0.113.77", "/.env", 404, "python-requests/2.31", "탐침경로")
        self.assertEqual(rec["severity"], "위험")
        self.assertTrue(rec["actions"])                        # 조치가 비어있지 않음
        self.assertIn("203.0.113.77", rec["block_cmd"])        # 차단 명령에 그 IP
        self.assertIn("action=block", rec["block_cmd"])

    def test_auth_fail_is_warning_level_recommend(self):
        """인증거부도 '위험', 없는 주소(정찰)는 '경고'로 심각도를 나눈다."""
        self.assertEqual(recommend("1.1.1.1", "/x", 401, "curl", "인증거부")["severity"], "위험")
        self.assertEqual(recommend("1.1.1.1", "/x", 404, "curl", "없는 주소")["severity"], "경고")

    def test_db_stores_and_dedupes(self):
        """같은 공격을 두 번 저장해도 DB 는 중복을 무시한다(UNIQUE). 흔적은 영구 보존."""
        ev = self._events()
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        conn = open_db(path)
        try:
            first = store_events(conn, ev)
            second = store_events(conn, ev)            # 똑같은 걸 다시 저장
            self.assertEqual(first, 6)                 # 수상한 6건 저장(favicon 제외)
            self.assertEqual(second, 0)                # 중복은 0건(안 쌓임)
            tl = recent_intrusions(conn, 60)
            self.assertEqual(len(tl), 6)
            self.assertEqual(tl[0]["ip"], "203.0.113.77")   # 최근 건이 맨 위
        finally:
            conn.close()
            os.remove(path)


class TestBlocking(unittest.TestCase):
    """[v3] IP 차단 — 안전장치 검증. 실제 방화벽(netsh)은 건드리지 않는 선에서."""

    def test_netsh_output_utf8_or_cp949(self):
        """[v3.22] 운영 서버는 netsh 가 UTF-8 로 내보내 조치 기록 상세가 '�숋�쐞�맜' 로 깨졌다 — 둘 다 바르게."""
        dec = logsentry._decode_cmd_output
        self.assertEqual(dec("확인됨.\r\n".encode("utf-8")), "확인됨.")
        self.assertEqual(dec("확인됨.\r\n".encode("cp949")), "확인됨.")
        self.assertEqual(dec(b"Ok.\r\n\n"), "Ok.")
        self.assertEqual(dec(b""), "")
        self.assertEqual(dec(None), "")

    def test_valid_ipv4_strict(self):
        """정상 IPv4만 통과 — 주입 문자열·범위초과·형식오류는 거부(명령어 주입 차단)."""
        self.assertTrue(_valid_ipv4("203.0.113.77"))
        for bad in ("999.1.1.1", "1.2.3", "a.b.c.d", "1.1.1.1; calc", "", "127.0.0.1 && del"):
            self.assertFalse(_valid_ipv4(bad), bad)

    def test_refuse_self_and_linklocal(self):
        """자기자신(127.x)·링크로컬(169.254.x)·형식오류는 차단을 거부한다."""
        self.assertIsNone(_block_refusal("203.0.113.77"))     # 공인 IP는 차단 가능
        self.assertIsNotNone(_block_refusal("127.0.0.1"))     # 나 자신 → 거부
        self.assertIsNotNone(_block_refusal("169.254.1.1"))   # 링크로컬 → 거부
        self.assertIsNotNone(_block_refusal("bad"))           # 형식오류 → 거부

    def test_is_private(self):
        """사설망 판별(사내 직원 경고용)."""
        for ip in ("10.0.0.5", "172.16.3.4", "192.168.1.9"):
            self.assertTrue(_is_private(ip), ip)
        self.assertFalse(_is_private("203.0.113.77"))

    def test_block_refused_does_not_run_firewall(self):
        """거부 대상(127.x·주입 문자열)은 netsh 를 부르지 않고 'refused'로 돌려준다."""
        r1 = block_ip("", "127.0.0.1")
        self.assertFalse(r1["ok"])
        self.assertEqual(r1["status"], "refused")
        r2 = block_ip("", "1.1.1.1; calc")        # 명령어 주입 시도
        self.assertEqual(r2["status"], "refused")

    def test_block_attempt_is_audited(self):
        """차단 시도는 결과와 무관하게 감사기록(block_audit)에 남는다 — 이력 추적."""
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            block_ip(path, "127.0.0.1")           # 거부되지만 기록은 남아야 함
            conn = open_db(path)
            rows = conn.execute("SELECT ip, action, result FROM block_audit").fetchall()
            conn.close()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0][1], "block")
            self.assertEqual(rows[0][2], "refused")
        finally:
            os.remove(path)


class TestActions(unittest.TestCase):
    """[v3.1] 임시/대역 차단·증거 저장·되돌리기 — 조치 확장. 실제 방화벽은 안 건드리는 선에서."""

    def _probe_events(self):
        lines = [nginx("203.0.113.77", f"09:00:0{i}", "GET", p, 404, "python-requests/2.31")
                 for i, p in enumerate(PROBES)]
        return [e for e in (parse_line(l) for l in lines) if e]

    def test_subnet_target_and_rule(self):
        """/24 대역 대상·규칙이름·표시키 계산."""
        self.assertEqual(_subnet24("203.0.113.77"), "203.0.113.0/24")
        net, rule, key = _target_rule("203.0.113.77", "subnet")
        self.assertEqual(net, "203.0.113.0/24")
        self.assertEqual(key, "203.0.113.0/24")
        self.assertIn("203-0-113-0_24", rule)

    def test_subnet_block_still_refuses_self(self):
        """대역 차단이라도 자기자신(127.x)은 거부 — 안전장치는 scope 무관."""
        self.assertEqual(block_ip("", "127.0.0.1", scope="subnet")["status"], "refused")

    def test_unblock_key_forms(self):
        """해제는 단일 IP 키와 '/24' 대역 키를 모두 받아 예외 없이 처리한다."""
        self.assertEqual(unblock_ip("", "bad")["status"], "refused")   # 형식오류 거부
        r = unblock_ip("", "203.0.113.0/24")                           # 대역 키도 dict 반환
        self.assertEqual(r.get("key"), "203.0.113.0/24")

    def test_evidence_export(self):
        """증거 저장 — 그 IP 기록을 파일로, 건수·내용 확인. 기록 없는 IP 는 거부."""
        ev = self._probe_events()
        fd, dbp = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        conn = open_db(dbp)
        store_events(conn, ev)
        conn.close()
        res = export_evidence(dbp, "203.0.113.77")
        try:
            self.assertTrue(res["ok"])
            self.assertEqual(res["count"], len(PROBES))
            self.assertTrue(os.path.exists(res["path"]))
            with open(res["path"], encoding="utf-8") as fh:
                self.assertIn("203.0.113.77", fh.read())
            self.assertFalse(export_evidence(dbp, "198.51.100.9")["ok"])   # 기록 없음
        finally:
            if res.get("path") and os.path.exists(res["path"]):
                os.remove(res["path"])
            os.remove(dbp)


class TestTrustAndPanels(unittest.TestCase):
    """[v3.2] 신뢰 IP(오탐 처리) · Top 패널 — 피어 도구에서 적용한 개선."""

    def test_trust_roundtrip(self):
        """신뢰 추가→목록에 있음→해제→사라짐. 형식오류는 거부."""
        fd, dbp = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            self.assertFalse(trust_ip(dbp, "bad")["ok"])             # 형식오류 거부
            self.assertTrue(trust_ip(dbp, "203.0.113.77")["ok"])
            self.assertIn("203.0.113.77", load_trusted(dbp))
            self.assertTrue(untrust_ip(dbp, "203.0.113.77")["ok"])
            self.assertNotIn("203.0.113.77", load_trusted(dbp))
        finally:
            os.remove(dbp)

    def test_top_panels_in_payload(self):
        """payload 에 Top 공격IP·Top 경로가 횟수 내림차순으로 담긴다."""
        lines = [nginx("203.0.113.77", f"09:00:0{i}", "GET", p, 404, "sqlmap")
                 for i, p in enumerate(PROBES)]
        events = [e for e in (parse_line(l) for l in lines) if e]
        results = analyze(events, **DEFAULTS)
        p = build_dashboard_payload(results, [], build_timeline(events, 60))
        self.assertTrue(p["top_ips"])
        self.assertEqual(p["top_ips"][0]["ip"], "203.0.113.77")
        self.assertTrue(p["top_paths"])
        counts = [x["count"] for x in p["top_paths"]]
        self.assertEqual(counts, sorted(counts, reverse=True))       # 내림차순


class TestHistoryScreen(unittest.TestCase):
    """[v3.3] 숫자 칸 클릭 목록 · 조치 기록 화면 — 대표님 요청."""

    def test_history_lists_trusted_and_audit_newest_first(self):
        """조치 기록: 신뢰 IP와 조치 이력(최근 먼저)이 담기고, 거부된 시도도 남는다."""
        fd, dbp = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            block_ip(dbp, "127.0.0.1")              # 거부(refused) — 이력엔 남아야 함
            trust_ip(dbp, "198.51.100.9")           # 신뢰(ok)
            h = load_history(dbp)
            self.assertTrue(h["db"])
            self.assertEqual([t["ip"] for t in h["trusted"]], ["198.51.100.9"])
            self.assertEqual(h["blocked"], [])      # 실제 차단 성공은 없음
            actions = [(a["action"], a["result"]) for a in h["audit"]]
            self.assertIn(("block", "refused"), actions)
            self.assertIn(("trust", "ok"), actions)
            ts = [a["ts"] for a in h["audit"]]
            self.assertEqual(ts, sorted(ts, reverse=True))   # 최근 먼저
        finally:
            os.remove(dbp)

    def test_history_without_db_is_empty_not_error(self):
        """DB 가 꺼져 있으면 빈 기록(db=False)을 돌려줄 뿐 오류가 나지 않는다."""
        h = load_history("")
        self.assertFalse(h["db"])
        self.assertEqual((h["blocked"], h["trusted"], h["audit"]), ([], [], []))

    def test_alert_rows_carry_request_count(self):
        """위험/경고 목록 화면용 — IP별 행에 요청 수(reqs)가 실린다."""
        lines = [nginx("203.0.113.77", f"09:00:0{i}", "GET", p, 404, "sqlmap")
                 for i, p in enumerate(PROBES)]
        events = [e for e in (parse_line(l) for l in lines) if e]
        p = build_dashboard_payload(analyze(events, **DEFAULTS), [], [])
        self.assertEqual(p["alerts"][0]["reqs"], len(PROBES))


def caddy(ip, ts, method, uri, status, ua, remote=None):
    """Caddy 접근 로그(JSON) 한 줄을 실제 모양 그대로 만든다."""
    return json.dumps({
        "level": "info", "ts": ts, "logger": "http.log.access.log0", "msg": "handled request",
        "request": {"remote_ip": remote or ip, "remote_port": "51234", "client_ip": ip,
                    "proto": "HTTP/1.1", "method": method, "host": "infopath.iptime.org:3000",
                    "uri": uri, "headers": {"User-Agent": [ua], "Authorization": ["REDACTED"]}},
        "bytes_read": 0, "duration": 0.0012, "size": 512, "status": status,
    })


class TestCaddyLog(unittest.TestCase):
    """[v3.4] Caddy 접근 로그 읽기 — 인포패스 MES 앞단(Caddy) 로그를 바로 탐지에 쓰기 위해."""

    def test_parses_nested_fields(self):
        """겹친 구조에서 IP·방식·경로(쿼리 제거)·상태·도구 지문·시각을 꺼낸다."""
        e = parse_line(caddy("211.45.1.2", 1764036000.5, "GET", "/api/files/1?token=REDACTED", 404, "sqlmap/1.7"))
        self.assertEqual(e["ip"], "211.45.1.2")
        self.assertEqual(e["method"], "GET")
        self.assertEqual(e["path"], "/api/files/1")
        self.assertEqual(e["status"], 404)
        self.assertEqual(e["ua"], "sqlmap/1.7")
        self.assertIsNotNone(e["ts"])
        self.assertEqual(round(e["ts"].timestamp(), 1), 1764036000.5)

    def test_prefers_client_ip_over_remote_ip(self):
        """client_ip(진짜 IP)를 remote_ip 보다 먼저 쓴다."""
        e = parse_line(caddy("211.45.1.2", 1764036000, "GET", "/", 200, "Mozilla/5.0", remote="192.168.10.1"))
        self.assertEqual(e["ip"], "211.45.1.2")

    def test_caddy_lines_are_detected_as_attack(self):
        """Caddy 로그만으로도 탐침 스캐너를 경보로 잡는다(기존 탐지 규칙 그대로)."""
        lines = [caddy("211.45.1.2", 1764036000 + i, "GET", p, 404, "sqlmap/1.7") for i, p in enumerate(PROBES)]
        events = [e for e in (parse_line(l) for l in lines) if e]
        self.assertEqual(len(events), len(PROBES))
        r = {x["ip"]: x for x in analyze(events, **DEFAULTS)}
        self.assertEqual(r["211.45.1.2"]["level"], "alert")

    def test_non_access_json_is_ignored(self):
        """request 가 없거나 깨진 JSON 줄은 조용히 건너뛴다."""
        self.assertIsNone(parse_line('{"level":"info","ts":1764036000,"msg":"server running"}'))
        self.assertIsNone(parse_line('{"request": {"uri": "/"}, "status": 200}'))   # IP 없음
        self.assertIsNone(parse_line('[1, 2, 3]'))


class TestRealTrafficLessons(unittest.TestCase):
    """[v3.5] 인포패스 첫 관찰(11/25)에서 배운 것 — React2Shell 놓침, 8081 401 오분류, 대역 신뢰."""

    def setUp(self):
        self._b = (logsentry._TRUSTED_IPS, logsentry._AUTH_PATHS, logsentry._SUSPICIOUS_HEADERS)

    def tearDown(self):
        logsentry._TRUSTED_IPS, logsentry._AUTH_PATHS, logsentry._SUSPICIOUS_HEADERS = self._b

    def _react2shell(self, ip="27.100.38.10", n=4):
        out = []
        for i in range(n):
            o = json.loads(caddy(ip, 1764065760 + i, "POST", "/", 499, "Mozilla/5.0"))
            o["request"]["headers"]["Next-Action"] = ["x"]
            o["request"]["headers"]["Content-Type"] = ["multipart/form-data; boundary=----x"]
            out.append(json.dumps(o))
        return [parse_line(l) for l in out]

    def test_react2shell_single_request_is_alert(self):
        """Next-Action 헤더 요청은 한 번만 와도 '위험' 경보 — 오늘 실제로 놓친 공격."""
        ev = self._react2shell(n=1)
        r = {x["ip"]: x for x in analyze(ev, **DEFAULTS)}
        self.assertEqual(r["27.100.38.10"]["level"], "alert")
        self.assertTrue(any("의심 헤더" in s for s in r["27.100.38.10"]["reasons"]))
        tl = build_timeline(ev, 60)
        self.assertEqual(tl[0]["kind"], "의심 헤더")
        self.assertEqual(tl[0]["severity"], "위험")

    def test_suspicious_headers_can_be_turned_off(self):
        """서버 액션을 실제로 쓰는 앱이면 설정으로 끌 수 있다(오탐 방지)."""
        logsentry._SUSPICIOUS_HEADERS = ()
        r = {x["ip"]: x for x in analyze(self._react2shell(n=1), **DEFAULTS)}
        self.assertNotIn("27.100.38.10", r)

    def test_nonstandard_method_flagged(self):
        """EXDW 같은 비표준 메서드(nmap 서비스 탐지)는 의심으로 잡는다."""
        e = parse_line(nginx("35.210.235.16", "11:45:00", "EXDW", "/", 401, "Mozilla/5.0"))
        self.assertEqual(build_timeline([e], 60)[0]["kind"], "비표준 메서드")
        r = {x["ip"]: x for x in analyze([e], **DEFAULTS)}
        self.assertIn("35.210.235.16", r)

    def test_auth_paths_separates_login_failure_from_scanning(self):
        """로그인 경로를 지정하면: 로그인 401=인증거부, 다른 경로 401=권한 밖 경로(정찰)."""
        logsentry._AUTH_PATHS = ("/api/v1/auth/login",)
        login = parse_line(caddy("1.2.3.4", 1764036000, "POST", "/api/v1/auth/login", 401, "Mozilla/5.0"))
        # (/mcp 는 v3.22 부터 'AI 통로 탐색'으로 따로 분류 → 여기선 평범한 보호 경로로 본다)
        scan = parse_line(caddy("5.6.7.8", 1764036000, "GET", "/api/v1/users", 401, "Mozilla/5.0"))
        kinds = {r["ip"]: r["kind"] for r in build_timeline([login, scan], 60)}
        self.assertEqual(kinds["1.2.3.4"], "인증거부")
        self.assertEqual(kinds["5.6.7.8"], "권한 밖 경로")

    def test_distributed_401_scan_is_scan_not_bruteforce(self):
        """7개 IP가 /mcp 등에 401 → 로그인 경로 지정 시 '분산 스캔'으로(무차별 아님) — Infrawatch 사례."""
        logsentry._AUTH_PATHS = ("/api/v1/auth/login",)
        ev = [parse_line(caddy(f"203.0.113.{i}", 1764034780 + i * 0.2, "GET", "/mcp", 401, "Mozilla/5.0"))
              for i in range(1, 8)]
        kinds = [d["kind"] for d in detect_distributed(ev, 60, 5)]
        self.assertTrue(any("스캔" in k for k in kinds), kinds)
        self.assertFalse(any("무차별" in k for k in kinds), kinds)

    def test_trusted_cidr(self):
        """신뢰 IP에 대역(CIDR)을 쓸 수 있다 — 대역 안은 제외, 밖은 그대로 탐지."""
        logsentry._TRUSTED_IPS = ("192.168.10.0/24", "::1")
        inside = [parse_line(nginx("192.168.10.5", f"09:00:0{i}", "GET", p, 404, "sqlmap")) for i, p in enumerate(PROBES)]
        outside = [parse_line(nginx("192.168.11.5", f"09:00:0{i}", "GET", p, 404, "sqlmap")) for i, p in enumerate(PROBES)]
        r = {x["ip"]: x for x in analyze(inside + outside, **DEFAULTS)}
        self.assertNotIn("192.168.10.5", r)
        self.assertIn("192.168.11.5", r)


class TestRealTrafficLessons2(unittest.TestCase):
    """[v3.6] 개선판 적용 결과에서 나온 보완 — Nmap 고정 탐침, 덧붙이기 설정, 표시 분리."""

    def setUp(self):
        self._b = (logsentry._PROBE_PATHS, logsentry._TOOL_UA, logsentry._SKIP, logsentry._AUTH_PATHS)

    def tearDown(self):
        logsentry._PROBE_PATHS, logsentry._TOOL_UA, logsentry._SKIP, logsentry._AUTH_PATHS = self._b

    def test_nmap_fixed_probe_is_probe(self):
        """Nmap 서비스 탐지 고정 문자열(/nice ports,/Trinity.txt.bak)은 기본으로 탐침 — 71.6.243.52 사례."""
        e = parse_line(caddy("71.6.243.52", 1764049190, "GET", "/nice%20ports%2C/Trinity.txt.bak", 401, ""))
        self.assertEqual(build_timeline([e], 60)[0]["kind"], "탐침경로")

    def test_extra_keys_append_not_replace(self):
        """*_extra 설정은 기본 목록을 지우지 않고 덧붙인다."""
        cfg = {"probe_paths_extra": ["/secret-admin"], "skip_extra": ["/_next/static/"]}
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cfg, f)
        try:
            load_config(path)
            self.assertIn("/secret-admin", logsentry._PROBE_PATHS)
            self.assertIn("/.env", logsentry._PROBE_PATHS)          # 기본 목록 유지
            self.assertIn("/_next/static/", logsentry._SKIP)
            self.assertIn("/favicon.ico", logsentry._SKIP)
        finally:
            os.remove(path)

    def test_reason_splits_404_and_offlimits(self):
        """경보 이유에 '없는 주소'와 '권한 밖 경로'를 나눠 표시한다(섞인 숫자로 헷갈리지 않게)."""
        logsentry._AUTH_PATHS = ("/api/v1/auth/login",)
        lines = ([caddy("9.8.7.6", 1764036000 + i, "GET", f"/nope{i}", 404, "Mozilla/5.0") for i in range(3)]
                 + [caddy("9.8.7.6", 1764036010 + i, "GET", f"/api/x{i}", 401, "Mozilla/5.0") for i in range(5)])
        r = {x["ip"]: x for x in analyze([parse_line(l) for l in lines], **DEFAULTS)}
        self.assertIn("없는 주소 3회 · 권한 밖 경로 5회", r["9.8.7.6"]["reasons"])


class TestDashboardSecurity(unittest.TestCase):
    """[v3.7] 상황판 조치 요청 위조(CSRF)·DNS 리바인딩 방지 — 서버 세션 검토에서 발견."""

    T = "s3cr3t-token"

    def test_host_must_be_ip_or_localhost(self):
        """Host 가 IP 숫자나 localhost 일 때만 — 도메인 이름(리바인딩 수법)은 거절."""
        for ok in ("127.0.0.1:8790", "localhost:8790", "[::1]:8790", "192.168.10.2:8790", "127.0.0.1"):
            self.assertTrue(_host_ok(ok), ok)
        for bad in ("evil.example:8790", "attacker.test", "", None, "127.0.0.1.nip.io:8790"):
            self.assertFalse(_host_ok(bad), bad)

    def test_post_needs_matching_token(self):
        """비밀 표(토큰)가 없거나 틀리면 거절, 맞으면 허용."""
        h = {"Host": "127.0.0.1:8790", "Origin": "http://127.0.0.1:8790"}
        self.assertEqual(_post_allowed(h, self.T), (False, "token"))
        self.assertEqual(_post_allowed({**h, "X-LogSentry-Token": "wrong"}, self.T), (False, "token"))
        self.assertEqual(_post_allowed({**h, "X-LogSentry-Token": self.T}, self.T), (True, ""))

    def test_post_from_other_site_rejected(self):
        """다른 사이트(Origin 불일치)·null Origin·도메인 Host 는 토큰이 맞아도 거절."""
        base = {"Host": "127.0.0.1:8790", "X-LogSentry-Token": self.T}
        self.assertEqual(_post_allowed({**base, "Origin": "https://evil.example"}, self.T)[1], "Origin")
        self.assertEqual(_post_allowed({**base, "Origin": "null"}, self.T)[1], "Origin")
        self.assertEqual(_post_allowed({**base, "Host": "evil.example:8790"}, self.T)[1], "Host")

    def test_top_panel_counts_all_requests(self):
        """Top 패널 숫자는 그 IP의 전체 요청 수 — 의심 헤더만 보낸 공격자도 0 이 아니게."""
        lines = []
        for i in range(4):
            o = json.loads(caddy("27.100.38.10", 1764065760 + i, "POST", "/", 499, "Mozilla/5.0"))
            o["request"]["headers"]["Next-Action"] = ["x"]
            lines.append(json.dumps(o))
        ev = [parse_line(l) for l in lines]
        p = build_dashboard_payload(analyze(ev, **DEFAULTS), [], build_timeline(ev, 60))
        self.assertEqual(p["top_ips"][0]["ip"], "27.100.38.10")
        self.assertEqual(p["top_ips"][0]["count"], 4)


class TestBrand(unittest.TestCase):
    """[v3.8] 화면 이름(brand) 설정 — 인포패스는 InfoGuard, 공개 저장소는 기본 LogSentry."""

    def setUp(self):
        self._b = logsentry._BRAND

    def tearDown(self):
        logsentry._BRAND = self._b

    def test_default_brand_is_logsentry(self):
        self.assertEqual(logsentry._BRAND, "LogSentry")

    def test_config_sets_brand(self):
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"brand": "InfoGuard"}, f)
        try:
            load_config(path)
            self.assertEqual(logsentry._BRAND, "InfoGuard")
        finally:
            os.remove(path)

    def test_dashboard_has_brand_placeholder(self):
        """화면 템플릿에 자리표시자가 있어 켤 때 이름이 끼워진다."""
        self.assertIn("__LS_BRAND__", logsentry._DASHBOARD_HTML)
        self.assertNotIn("LogSentry 실시간", logsentry._DASHBOARD_HTML)  # 제목이 고정 이름이 아님


class TestBrandLogo(unittest.TestCase):
    """[v3.9] 로고 설정(brand_logo) — 파일/ data URI, 없으면 기본 방패, 공개 저장소엔 로고 미포함."""

    def setUp(self): self._b = logsentry._BRAND_LOGO
    def tearDown(self): logsentry._BRAND_LOGO = self._b

    def test_default_is_shield(self):
        logsentry._BRAND_LOGO = ""
        self.assertIn("brand-emoji", logsentry._logo_html())

    def test_data_uri_passthrough(self):
        logsentry._BRAND_LOGO = "data:image/png;base64,AAAA"
        h = logsentry._logo_html()
        self.assertIn("brand-logo-img", h)
        self.assertIn("data:image/png;base64,AAAA", h)

    def test_file_path_embedded(self):
        fd, path = tempfile.mkstemp(suffix=".png")
        os.write(fd, bytes([0x89, 0x50, 0x4E, 0x47]) + b"logo-bytes")
        os.close(fd)
        try:
            logsentry._BRAND_LOGO = path
            self.assertIn("data:image/png;base64,", logsentry._logo_html())
        finally:
            os.remove(path)

    def test_bad_path_falls_back(self):
        logsentry._BRAND_LOGO = os.path.join("no_such_dir_xyz", "missing.png")
        self.assertIn("brand-emoji", logsentry._logo_html())

    def test_public_html_has_no_company_logo(self):
        """공개 템플릿엔 회사 로고(data URI)가 없다 — 기본 자리표시자만."""
        self.assertIn("__LS_LOGO__", logsentry._DASHBOARD_HTML)
        self.assertNotIn("data:image", logsentry._DASHBOARD_HTML)


class TestLogDeleteRestore(unittest.TestCase):
    """[v3.10] 공격 내역 삭제(소프트)·복구·영구삭제 — 대표님 요청."""

    def _db(self):
        fd, p = tempfile.mkstemp(suffix=".db"); os.close(fd)
        lines = [nginx("203.0.113.50", f"09:00:0{i}", "GET", pt, 404, "sqlmap")
                 for i, pt in enumerate(PROBES[:3])]
        lines += [nginx("198.51.100.7", f"09:01:0{i}", "GET", f"/x{i}", 404, "curl") for i in range(2)]
        ev = [e for e in (parse_line(l) for l in lines) if e]
        conn = open_db(p); store_events(conn, ev); conn.close()
        return p

    def test_delete_one_hides_from_timeline_and_goes_to_trash(self):
        p = self._db()
        try:
            conn = open_db(p); tl = recent_intrusions(conn); conn.close()
            self.assertEqual(len(tl), 5)
            row = tl[0]
            r = delete_logs(p, {"scope": "one", "ip": row["ip"], "ts": row["ts_iso"],
                                "path": row["path"], "status": row["status"]})
            self.assertEqual(r["count"], 1)
            conn = open_db(p)
            self.assertEqual(len(recent_intrusions(conn)), 4)   # 타임라인에서 사라짐
            conn.close()
            self.assertEqual(len(load_deleted(p)["rows"]), 1)   # 삭제함에 있음
        finally:
            os.remove(p)

    def test_delete_by_ip_and_restore(self):
        p = self._db()
        try:
            r = delete_logs(p, {"scope": "ip", "ip": "198.51.100.7"})
            self.assertEqual(r["count"], 2)
            conn = open_db(p)
            ips = {t["ip"] for t in recent_intrusions(conn)}; conn.close()
            self.assertNotIn("198.51.100.7", ips)
            restore_logs(p, {"scope": "ip", "ip": "198.51.100.7"})
            conn = open_db(p)
            ips = {t["ip"] for t in recent_intrusions(conn)}; conn.close()
            self.assertIn("198.51.100.7", ips)                  # 복구됨
            self.assertEqual(len(load_deleted(p)["rows"]), 0)
        finally:
            os.remove(p)

    def test_deleted_survives_rescan(self):
        """삭제한 건은 같은 로그를 다시 저장해도 되살아나지 않는다(소프트 삭제 유지)."""
        p = self._db()
        try:
            delete_logs(p, {"scope": "ip", "ip": "198.51.100.7"})
            lines = [nginx("198.51.100.7", f"09:01:0{i}", "GET", f"/x{i}", 404, "curl") for i in range(2)]
            ev = [e for e in (parse_line(l) for l in lines) if e]
            conn = open_db(p); store_events(conn, ev)           # 재스캔(중복 저장 시도)
            ips = {t["ip"] for t in recent_intrusions(conn)}; conn.close()
            self.assertNotIn("198.51.100.7", ips)
        finally:
            os.remove(p)

    def test_purge_is_permanent(self):
        p = self._db()
        try:
            delete_logs(p, {"scope": "ip", "ip": "198.51.100.7"})
            self.assertEqual(len(load_deleted(p)["rows"]), 2)
            r = purge_logs(p, {"scope": "all", "confirm": "전체 삭제"})
            self.assertEqual(r["count"], 2)
            self.assertEqual(len(load_deleted(p)["rows"]), 0)   # 삭제함 비워짐
            conn = open_db(p)
            total = conn.execute("SELECT COUNT(*) FROM intrusion").fetchone()[0]; conn.close()
            self.assertEqual(total, 3)                          # 영구 삭제라 행 자체가 사라짐
        finally:
            os.remove(p)

    def test_delete_many_selected(self):
        p = self._db()
        try:
            conn = open_db(p); tl = recent_intrusions(conn); conn.close()
            picks = [{"ts": r["ts_iso"], "ip": r["ip"], "path": r["path"], "status": r["status"]} for r in tl[:3]]
            r = delete_many(p, picks, 1)
            self.assertEqual(r["count"], 3)
            conn = open_db(p); self.assertEqual(len(recent_intrusions(conn)), 2); conn.close()
            self.assertEqual(len(load_deleted(p)["rows"]), 3)
            delete_many(p, picks, 0)   # 복구
            conn = open_db(p); self.assertEqual(len(recent_intrusions(conn)), 5); conn.close()
        finally:
            os.remove(p)

    def test_delete_all(self):
        p = self._db()
        try:
            r = delete_logs(p, {"scope": "all", "confirm": "전체 삭제"})
            self.assertEqual(r["count"], 5)
            conn = open_db(p); self.assertEqual(len(recent_intrusions(conn)), 0); conn.close()
            self.assertEqual(len(load_deleted(p)["rows"]), 5)
            restore_logs(p, {"scope": "all"})
            conn = open_db(p); self.assertEqual(len(recent_intrusions(conn)), 5); conn.close()
        finally:
            os.remove(p)

    def test_bulk_needs_typed_confirm(self):
        """12-13 실사고 재발 방지 — 확인 문구 없이 온 '전체 삭제'·'삭제함 비우기'는 거절, 아무것도 안 지움."""
        p = self._db()
        try:
            for bad in ({"scope": "all"}, {"scope": "all", "confirm": "삭제"}, {"scope": "all", "confirm": ""}):
                r = delete_logs(p, bad)
                self.assertFalse(r["ok"]); self.assertEqual(r["count"], 0)
            conn = open_db(p); self.assertEqual(len(recent_intrusions(conn)), 5); conn.close()   # 그대로
            delete_logs(p, {"scope": "ip", "ip": "198.51.100.7"})
            r = purge_logs(p, {"scope": "all"})
            self.assertFalse(r["ok"])
            self.assertEqual(len(load_deleted(p)["rows"]), 2)        # 삭제함도 그대로
            # 한 IP·한 건 삭제처럼 범위가 좁은 조치는 문구 없이 그대로 된다
            self.assertTrue(delete_logs(p, {"scope": "ip", "ip": "203.0.113.50"})["ok"])
        finally:
            os.remove(p)

    def test_restore_all(self):
        p = self._db()
        try:
            delete_logs(p, {"scope": "ip", "ip": "203.0.113.50"})
            delete_logs(p, {"scope": "ip", "ip": "198.51.100.7"})
            self.assertEqual(len(load_deleted(p)["rows"]), 5)
            restore_logs(p, {"scope": "all"})
            self.assertEqual(len(load_deleted(p)["rows"]), 0)
            conn = open_db(p); self.assertEqual(len(recent_intrusions(conn)), 5); conn.close()
        finally:
            os.remove(p)


class TestEdgeBlocked(unittest.TestCase):
    """[v3.11] 앞단(Caddy)이 403 으로 거절한 의심 헤더 공격은 '앞단 차단'으로 구분."""

    def test_flag(self):
        self.assertTrue(edge_blocked("의심 헤더", 403))
        self.assertFalse(edge_blocked("의심 헤더", 499))      # 앱까지 간 것(이전 상태)
        self.assertFalse(edge_blocked("권한 밖 경로", 403))    # 앱의 403 은 앞단 차단 아님

    def test_recommend_says_already_blocked(self):
        r = recommend("203.0.113.10", "/", 403, "Mozilla/5.0", "의심 헤더")
        self.assertIn("이미 거절", r["headline"])
        self.assertEqual(r["severity"], "위험")              # 공격 의도는 그대로 위험으로 표시
        r2 = recommend("203.0.113.10", "/", 499, "Mozilla/5.0", "의심 헤더")
        self.assertNotIn("이미 거절", r2["headline"])

    def test_timeline_entry_carries_flag(self):
        from logsentry import _timeline_entry
        self.assertTrue(_timeline_entry("t", "", "1.2.3.4", "/", "POST", 403, "x", "의심 헤더")["edge_blocked"])
        self.assertFalse(_timeline_entry("t", "", "1.2.3.4", "/", "POST", 499, "x", "의심 헤더")["edge_blocked"])


class TestIpIntel(unittest.TestCase):
    """[v3.12] 공격 IP 출처(나라·기관·종류) — 네트워크 없이 등록기관 응답 모양으로 시험."""

    APNIC = {"country": "IN", "name": "EXAMPLE-IN", "startAddress": "27.100.38.0",
             "endAddress": "27.100.38.255",
             "remarks": [{"description": ["Example Web Hosting Pvt Ltd"]}],
             "entities": [{"roles": ["registrant"],
                           "vcardArray": ["vcard", [["version", {}, "text", "4.0"],
                                                    ["fn", {}, "text", "Example Web Hosting Pvt Ltd"]]]}]}
    ARIN = {"name": "MSFT", "handle": "NET-20-33-0-0-1",
            "cidr0_cidrs": [{"v4prefix": "20.33.0.0", "length": 16}],
            "entities": [{"roles": ["registrant"],
                          "vcardArray": ["vcard", [["fn", {}, "text", "Microsoft Corporation"],
                                                   ["adr", {"label": "One Microsoft Way\nRedmond\nWA\n98052\nUnited States"},
                                                    "text", ["", "", "", "", "", "", ""]]]]}]}

    def setUp(self):
        import logsentry
        self.ls = logsentry
        self._trusted = logsentry._TRUSTED_IPS

    def tearDown(self):
        self.ls._TRUSTED_IPS = self._trusted

    def test_parse_apnic_shape(self):
        r = self.ls.parse_rdap(self.APNIC)
        self.assertEqual(r["country"], "IN")
        self.assertEqual(r["org"], "Example Web Hosting Pvt Ltd")
        self.assertEqual(r["net"], "EXAMPLE-IN")
        self.assertIn("27.100.38.0", r["cidr"])

    def test_parse_arin_shape_country_from_label(self):
        r = self.ls.parse_rdap(self.ARIN)
        self.assertEqual(r["country"], "US")             # ARIN 은 주소 마지막 줄의 영어 나라 이름
        self.assertEqual(r["cidr"], "20.33.0.0/16")
        self.assertEqual(r["org"], "Microsoft Corporation")

    def test_parse_real_ripe_shape_picks_org_not_person(self):
        obj = {"name": "INFRAWATCH", "country": "GB",
               "remarks": [{"description": ["-----------", "Real time internet intelligence data", "infrawat.ch"]}],
               "entities": [
                   {"roles": ["registrant"], "handle": "HYDRA-MNT",
                    "vcardArray": ["vcard", [["fn", {}, "text", "HYDRA-MNT"], ["kind", {}, "text", "individual"]]]},
                   {"roles": ["administrative", "technical"], "handle": "LD1-RIPE",
                    "vcardArray": ["vcard", [["fn", {}, "text", "Person Name"], ["kind", {}, "text", "individual"]]]},
                   {"roles": ["registrant"], "handle": "ORG-IL1-RIPE",
                    "vcardArray": ["vcard", [["fn", {}, "text", "Infrawatch Limited"], ["kind", {}, "text", "org"]]]},
                   {"roles": ["abuse"], "handle": "ACRO1-RIPE",
                    "vcardArray": ["vcard", [["fn", {}, "text", "Abuse contact role object"], ["kind", {}, "text", "group"]]]}]}
        r = self.ls.parse_rdap(obj)
        self.assertEqual(r["org"], "Infrawatch Limited")            # 회사(org) 우선
        self.assertEqual(r["descr"], "Real time internet intelligence data · infrawat.ch")   # 줄표 줄 버림
        self.assertNotIn("Person Name", r["org"])                   # 개인 이름은 기관으로 안 씀
        info = self.ls.lookup_ip("81.19.219.231", fetch=lambda u: obj, resolver=lambda ip: "")
        self.assertNotIn("Person Name", json.dumps(info, ensure_ascii=False))   # 저장·화면에도 없음
        self.assertNotIn("HYDRA-MNT", r["org"])                     # 관리자 코드도 아님
        self.assertEqual(self.ls.classify_ip(r["org"], r["net"], r["descr"] + " " + r["extra"]), "scanner")

    def test_parse_real_apnic_shape_skips_abuse_contact(self):
        obj = {"name": "YouStable", "country": "IN",
               "remarks": [{"description": ["YouStable"], "title": "description"}],
               "entities": [
                   {"roles": ["abuse"], "handle": "IRT-HSL-AP",
                    "vcardArray": ["vcard", [["fn", {}, "text", "IRT-HSL-AP"], ["kind", {}, "text", "group"]]]},
                   {"roles": ["technical", "administrative"], "handle": "QTPL2-AP",
                    "vcardArray": ["vcard", [["fn", {}, "text", "Qloudin Technologies Pvt Ltd administrator"],
                                             ["kind", {}, "text", "group"]]]}]}
        r = self.ls.parse_rdap(obj)
        self.assertEqual(r["org"], "YouStable")                     # 신고 창구(IRT) 이름이 아님
        self.assertEqual(self.ls.classify_ip(r["org"], r["net"], r["descr"] + " " + r["extra"]), "cloud")

    def test_afrinic_individual_role_used_only_for_kind(self):
        obj = {"country": "CA", "entities": [
            {"roles": ["administrative", "technical"], "handle": "CIS1-AFRINIC",
             "vcardArray": ["vcard", [["fn", {}, "text", "Cloud Innovation Support"], ["kind", {}, "text", "individual"]]]}]}
        info = self.ls.lookup_ip("45.194.92.57", fetch=lambda u: obj, resolver=lambda ip: "")
        self.assertEqual(info["org"], "")                          # 표시·저장 안 함
        self.assertEqual(info["kind"], "cloud")                    # 분류에는 참고

    def test_parse_garbage_is_safe(self):
        self.assertEqual(self.ls.parse_rdap("not json")["country"], "")
        self.assertEqual(self.ls.parse_rdap({"entities": [{"vcardArray": "broken"}]})["org"], "")

    def test_classify(self):
        c = self.ls.classify_ip
        self.assertEqual(c(rdns="scanner-12.ch1.censys-scanner.com"), "scanner")
        self.assertEqual(c(org="Example Web Hosting Pvt Ltd"), "cloud")
        self.assertEqual(c(org="Microsoft Corporation", net="MSFT"), "cloud")
        self.assertEqual(c(org="KT Corporation"), "isp")
        self.assertEqual(c(rdns="211-36-1-2.dynamic.example.net"), "isp")
        self.assertEqual(c(org="Some Trading Company"), "unknown")
        # 검색엔진이 클라우드보다 먼저(Censys 는 클라우드 대역에서도 돎)
        self.assertEqual(c(org="Google LLC", rdns="x.censys-scanner.com"), "scanner")

    def test_never_lookup_private_or_trusted(self):
        f = self.ls._ip_lookupable
        self.assertFalse(f("192.168.10.1"))
        self.assertFalse(f("127.0.0.1"))
        self.assertFalse(f("::1"))
        self.assertFalse(f("not-an-ip"))
        self.assertFalse(f("203.0.113.5"))              # 문서용 예약 대역도 공인이 아님
        self.assertTrue(f("27.100.38.10"))
        self.ls._TRUSTED_IPS = ("27.100.38.0/24",)
        self.assertFalse(f("27.100.38.10"))              # 신뢰 대역은 밖에 묻지 않음

    def test_lookup_private_makes_no_request(self):
        calls = []
        info = self.ls.lookup_ip("192.168.10.1", fetch=lambda u: calls.append(u), resolver=lambda ip: "x")
        self.assertFalse(info["ok"])
        self.assertEqual(calls, [])

    def test_lookup_uses_bootstrap_and_normalized_url(self):
        calls = []
        boot = {"services": [[["27.0.0.0/8"], ["http://ignored/", "https://rdap.apnic.net/"]]]}

        def fetch(url):
            calls.append(url)
            return self.APNIC
        info = self.ls.lookup_ip("27.100.38.10", boot, fetch=fetch, resolver=lambda ip: "")
        self.assertEqual(calls, ["https://rdap.apnic.net/ip/27.100.38.10"])   # https 주소만 사용
        self.assertTrue(info["ok"])
        self.assertEqual((info["country"], info["country_ko"], info["kind"]), ("IN", "인도", "cloud"))

    def test_lookup_fetch_failure_falls_back_to_rdns(self):
        def boom(url):
            raise OSError("timeout")
        info = self.ls.lookup_ip("27.100.38.10", fetch=boom, resolver=lambda ip: "scan.shodan.io")
        self.assertTrue(info["ok"])                      # rDNS 만으로도 종류는 앎
        self.assertEqual(info["kind"], "scanner")
        info2 = self.ls.lookup_ip("27.100.38.10", fetch=boom, resolver=lambda ip: "")
        self.assertFalse(info2["ok"])
        self.assertIn("timeout", info2["error"])

    def test_rdap_base_fallback(self):
        self.assertEqual(self.ls.rdap_base("8.8.8.8", {"services": []}), self.ls._RDAP_FALLBACK)
        self.assertEqual(self.ls.rdap_base("8.8.8.8", None), self.ls._RDAP_FALLBACK)

    def test_pick_targets_respects_cache_and_privacy(self):
        import time as _t
        now = _t.time()
        fresh = datetime.fromtimestamp(now - 60).isoformat(timespec="seconds")
        old_fail = datetime.fromtimestamp(now - 7200).isoformat(timespec="seconds")
        payload = {"timeline": [{"ip": "192.168.10.1"}, {"ip": "27.100.38.10"}, {"ip": "8.8.8.8"},
                                {"ip": "1.1.1.1"}],
                   "alerts": [{"ip": "9.9.9.9"}], "top_ips": [{"ip": "8.8.8.8"}]}
        cache = {"27.100.38.10": {"ok": True, "looked_at": fresh},     # 최근 성공 → 다시 안 물음
                 "1.1.1.1": {"ok": False, "looked_at": old_fail}}      # 2시간 전 실패 → 다시 물음
        got = self.ls.pick_lookup_targets(payload, cache, now, limit=5)
        self.assertEqual(got, ["8.8.8.8", "1.1.1.1", "9.9.9.9"])     # 사설 제외·중복 제거·화면 순서
        self.assertEqual(len(self.ls.pick_lookup_targets(payload, {}, now, limit=2)), 2)

    def test_db_roundtrip_and_view(self):
        fd, p = tempfile.mkstemp(suffix=".db"); os.close(fd)
        try:
            conn = open_db(p)
            info = self.ls.lookup_ip("27.100.38.10", fetch=lambda u: self.APNIC, resolver=lambda ip: "")
            self.ls.save_ipinfo(conn, info)
            loaded = self.ls.load_ipinfo(conn)
            conn.close()
            self.assertEqual(loaded["27.100.38.10"]["org"], "Example Web Hosting Pvt Ltd")
            v = self.ls.ipinfo_view(loaded["27.100.38.10"])
            self.assertEqual((v["kind_label"], v["kind_short"]), ("클라우드·호스팅", "호스팅"))
            self.assertNotIn("error", v)                 # 내부 오류 문구는 화면에 안 보냄
        finally:
            os.remove(p)

    def test_config_switch(self):
        fd, p = tempfile.mkstemp(suffix=".json"); os.close(fd)
        before = self.ls._IP_LOOKUP
        try:
            with open(p, "w", encoding="utf-8") as f:
                json.dump({"ip_lookup": True}, f)
            load_config(p)
            self.assertTrue(self.ls._IP_LOOKUP)
        finally:
            self.ls._IP_LOOKUP = before
            os.remove(p)


class TestIncidents(unittest.TestCase):
    """[v3.13] '뚫렸나?' — 막힌 시도가 아니라 실제 사고일 수 있는 것만 골라낸다."""

    PUB = "27.100.38.10"      # 공인 IP(조회·판정 대상). 문서용 예약 대역은 공인이 아니라서 쓰지 않음

    def setUp(self):
        import logsentry
        self.ls = logsentry
        self._auth, self._secret = logsentry._AUTH_PATHS, logsentry._SECRET_PATHS
        logsentry._AUTH_PATHS = ("/api/auth/login",)

    def tearDown(self):
        self.ls._AUTH_PATHS, self.ls._SECRET_PATHS = self._auth, self._secret

    def ev(self, lines):
        return [e for e in (parse_line(l) for l in lines) if e]

    def test_secret_path_list(self):
        f = self.ls.is_secret_path
        for p in ("/.env", "/admin/.env", "/.env.bak", "/.git/config", "/app/.git", "/actuator/heapdump",
                  "/phpinfo.php?x=1", "/backup.sql"):
            self.assertTrue(f(p), p)
        for p in ("/actuator/health", "/admin", "/api/config", "/.github/x", "/ko/login", "/"):
            self.assertFalse(f(p), p)          # 정상 200 이 나올 수 있는 주소는 사고로 안 봄

    def test_exposure_only_when_success(self):
        ev = self.ev([nginx(self.PUB, "10:00:00", "GET", "/.env", 404, "curl/8"),
                      nginx(self.PUB, "10:00:01", "GET", "/.git/config", 200, "curl/8"),
                      nginx(self.PUB, "10:00:02", "GET", "/actuator/health", 200, "curl/8"),
                      nginx("192.168.10.5", "10:00:03", "GET", "/.env", 200, "Mozilla/5.0")])
        incs = self.ls.detect_incidents(ev)
        self.assertEqual([(i["type"], i["path"]) for i in incs],
                         [("exposure", "/.git/config"), ("exposure", "/.env")])   # 사내에서 열려도 노출은 노출

    def test_attack_header_success_vs_blocked(self):
        def line(st):
            o = json.loads(caddy(self.PUB, 1764000000.0, "POST", "/", st, "Mozilla/5.0"))
            o["request"]["headers"]["Next-Action"] = ["x"]
            return json.dumps(o)
        self.assertEqual(self.ls.detect_incidents(self.ev([line(403)])), [])      # 앞단에서 막힘 = 사고 아님
        incs = self.ls.detect_incidents(self.ev([line(200)]))
        self.assertEqual(incs[0]["type"], "attack_ok")

    def test_login_success_plain_is_quiet(self):
        ev = self.ev([nginx("211.36.1.2", "09:00:00", "POST", "/api/auth/login", 200, "Mozilla/5.0")])
        self.assertEqual(self.ls.detect_incidents(ev), [])                         # 평범한 국내 로그인

    def test_login_after_many_failures(self):
        lines = [nginx(self.PUB, f"09:00:0{k}", "POST", "/api/auth/login", 401, "Mozilla/5.0") for k in range(6)]
        lines.append(nginx(self.PUB, "09:00:09", "POST", "/api/auth/login", 200, "Mozilla/5.0"))
        incs = self.ls.detect_incidents(self.ev(lines), fail_threshold=5)
        self.assertEqual(incs[0]["type"], "login")
        self.assertIn("실패 6회", incs[0]["reasons"][0])

    def test_session_expiry_401s_are_not_attack_signal(self):
        # 세션 만료된 직원: API 401 을 여러 번 받은 뒤 다시 로그인 → 사고 아님
        lines = [nginx("211.36.1.2", f"09:00:0{k}", "GET", "/api/orders", 401, "Mozilla/5.0") for k in range(8)]
        lines.append(nginx("211.36.1.2", "09:00:09", "POST", "/api/auth/login", 200, "Mozilla/5.0"))
        self.assertEqual(self.ls.detect_incidents(self.ev(lines)), [])

    def test_login_from_ip_that_probed(self):
        lines = [nginx(self.PUB, "09:00:00", "GET", "/.env", 404, "Mozilla/5.0"),
                 nginx(self.PUB, "09:00:05", "POST", "/api/auth/login", 200, "Mozilla/5.0")]
        incs = self.ls.detect_incidents(self.ev(lines))
        self.assertTrue(any("탐침" in r for r in incs[0]["reasons"]))

    def test_login_hosting_or_foreign_needs_ipinfo(self):
        ev = self.ev([nginx(self.PUB, "09:00:00", "POST", "/api/auth/login", 200, "Mozilla/5.0")])
        self.assertEqual(self.ls.detect_incidents(ev, {}), [])                     # 출처 모르면 아직 판단 안 함
        incs = self.ls.detect_incidents(ev, {self.PUB: {"kind": "cloud", "country": "IN"}})
        rs = " ".join(incs[0]["reasons"])
        self.assertIn("호스팅", rs)
        self.assertIn("해외(인도)", rs)
        self.assertEqual(self.ls.detect_incidents(ev, {self.PUB: {"kind": "isp", "country": "KR"}}), [])

    def test_internal_login_never_flagged(self):
        lines = [nginx("192.168.10.1", f"09:00:0{k}", "POST", "/api/auth/login", 401, "Mozilla/5.0") for k in range(7)]
        lines.append(nginx("192.168.10.1", "09:00:09", "POST", "/api/auth/login", 200, "Mozilla/5.0"))
        self.assertEqual(self.ls.detect_incidents(self.ev(lines)), [])

    def test_get_on_login_path_is_not_login(self):
        ev = self.ev([nginx(self.PUB, "09:00:00", "GET", "/api/auth/login", 200, "Mozilla/5.0")])
        self.assertEqual(self.ls.detect_incidents(ev, {self.PUB: {"kind": "cloud"}}), [])

    def test_store_ack_reopen(self):
        fd, p = tempfile.mkstemp(suffix=".db"); os.close(fd)
        try:
            ev = self.ev([nginx(self.PUB, "10:00:01", "GET", "/.git/config", 200, "curl/8")])
            incs = self.ls.detect_incidents(ev)
            conn = open_db(p)
            self.assertEqual(len(self.ls.store_incidents(conn, incs)), 1)
            self.assertEqual(self.ls.store_incidents(conn, incs), [])               # 같은 사고는 다시 '새것' 아님
            self.assertEqual(len(self.ls.load_incidents(conn)), 1)
            conn.close()
            self.assertTrue(self.ls.ack_incident(p, incs[0]["key"], True)["ok"])
            conn = open_db(p)
            self.assertEqual(self.ls.load_incidents(conn), [])                       # 확인함 → 열린 목록에서 빠짐
            self.assertEqual(len(self.ls.load_incidents(conn, open_only=False)), 1)  # 지우진 않음
            conn.close()
            self.ls.ack_incident(p, incs[0]["key"], False)
            conn = open_db(p)
            self.assertEqual(len(self.ls.load_incidents(conn)), 1)                  # 다시 열기
            conn.close()
            self.assertFalse(self.ls.ack_incident(p, "없는키", True)["ok"])
        finally:
            os.remove(p)

    def test_today_summary(self):
        fd, p = tempfile.mkstemp(suffix=".db"); os.close(fd)
        try:
            conn = open_db(p)
            day = "2026-11-10"
            for k, st in enumerate((404, 401, 403, 307, 499)):
                conn.execute("INSERT INTO intrusion(ts, ip, path, status, kind) VALUES(?,?,?,?,?)",
                             (f"{day}T09:00:0{k}+09:00", self.PUB, f"/x{k}", st, "없는 주소"))
            conn.execute("INSERT INTO intrusion(ts, ip, path, status, kind) VALUES(?,?,?,?,?)",
                         ("2026-11-09T23:59:59+09:00", self.PUB, "/y", 404, "없는 주소"))   # 어제
            conn.commit()
            self.assertEqual(self.ls.today_summary(conn=conn, today=day),
                             {"date": day, "attempts": 5, "blocked": 3})   # 307·499 는 '막힘' 아님
            conn.close()
        finally:
            os.remove(p)

    def test_login_ips_get_lookup_priority(self):
        ev = self.ev([nginx(self.PUB, "09:00:00", "POST", "/api/auth/login", 200, "Mozilla/5.0")])
        payload = {"logins": self.ls.recent_logins(ev), "timeline": [{"ip": "8.8.8.8"}]}
        self.assertEqual(self.ls.payload_ips(payload)[0], self.PUB)

    def test_secret_paths_config(self):
        fd, p = tempfile.mkstemp(suffix=".json"); os.close(fd)
        try:
            with open(p, "w", encoding="utf-8") as f:
                json.dump({"secret_paths_extra": ["/internal-dump"]}, f)
            load_config(p)
            self.assertTrue(self.ls.is_secret_path("/internal-dump/a"))
            self.assertTrue(self.ls.is_secret_path("/.env"))                         # 기본 목록은 유지
        finally:
            os.remove(p)


class TestNotifyAndHealth(unittest.TestCase):
    """[v3.14] 알림·매일 요약·사이트/로그 감시 — 실제 발송 없이(가짜 발송기·로컬 시험 서버)."""

    TG = {"bot_token": "123456789:AAEabcdefghijklmnopqrstuvwxyz012345", "chat_id": "42"}

    def setUp(self):
        import logsentry
        self.ls = logsentry
        self._n, self._h, self._auth = logsentry._NOTIFY, logsentry._HEALTH, logsentry._AUTH_PATHS

    def tearDown(self):
        self.ls._NOTIFY, self.ls._HEALTH, self.ls._AUTH_PATHS = self._n, self._h, self._auth

    def test_channels(self):
        f = self.ls.notify_channels
        self.assertEqual(f({}), [])
        self.assertEqual(f({"telegram": {"bot_token": "x"}}), [])            # chat_id 없으면 안 켜짐
        self.assertEqual(f({"telegram": self.TG, "email": {"smtp_host": "h", "to": ["a@b"]}, "webhook": "u"}),
                         ["텔레그램", "이메일", "웹훅"])

    def test_one_channel_failing_does_not_stop_others(self):
        sent = []

        def bad_tg(tg, text):
            raise RuntimeError("denied for token " + tg["bot_token"])
        senders = {"telegram": bad_tg,
                   "email": lambda em, subj, text, link=None: sent.append(("mail", subj)),
                   "webhook": lambda url, text: sent.append(("hook", text))}
        cfg = {"telegram": self.TG, "email": {"smtp_host": "h", "to": ["a@b"], "password": "pw123"},
               "webhook": "https://hook"}
        r = self.ls.send_notification("[InfoGuard] 제목줄\n본문", cfg=cfg, senders=senders)
        self.assertEqual(r["이메일"], "ok")
        self.assertEqual(r["웹훅"], "ok")
        self.assertTrue(r["텔레그램"].startswith("실패"))
        self.assertNotIn(self.TG["bot_token"], r["텔레그램"])                # 비밀값은 오류 문구에도 안 나옴
        self.assertEqual(sent[0], ("mail", "[InfoGuard] 제목줄"))           # 첫 줄이 메일 제목

    def test_email_login_failure_shows_real_cause(self):
        """로그인 실패 뒤 연결 정리(quit)가 또 실패해도 '진짜 원인'이 보여야 한다(11/27 서버에서 가려졌던 버그)."""
        import smtplib

        class FakeSMTP:
            def __init__(self, *a, **k): pass
            def starttls(self, **k): pass
            def login(self, u, p):
                raise smtplib.SMTPAuthenticationError(535, b"5.7.8 Username and Password not accepted")
            def send_message(self, m): raise AssertionError("로그인 실패면 보내면 안 됨")
            def quit(self): raise smtplib.SMTPServerDisconnected("please run connect() first")
        em = {"smtp_host": "smtp.gmail.com", "smtp_port": 587, "username": "a@gmail.com",
              "password": "abcdabcdabcdabcd", "to": ["b@gmail.com"]}
        with mock.patch("smtplib.SMTP", FakeSMTP):
            r = self.ls.send_notification("[InfoGuard] 시험", cfg={"email": em})
        self.assertIn("메일 로그인 실패", r["이메일"])
        self.assertNotIn("connect()", r["이메일"])
        self.assertNotIn("abcdabcdabcdabcd", r["이메일"])

    def test_dashboard_link_in_messages(self):
        key = "login|2026-11-27T09:00:00+09:00|27.100.38.10|/api/auth/login|200"
        lk = self.ls.dashboard_link("http://127.0.0.1:8790", key)
        self.assertTrue(lk.startswith("http://127.0.0.1:8790/?inc="))
        self.assertNotIn("|", lk)                                           # 키는 주소용으로 인코딩
        self.assertEqual(self.ls.dashboard_link(""), "")
        inc = {"type": "login", "title": "t", "ts": "2026-11-27T09:00:00", "ip": "27.100.38.10",
               "method": "POST", "path": "/api/auth/login", "status": 200, "reasons": [], "advice": "a"}
        self.assertIn("바로가기(서버 PC 안에서만 열림): " + lk, self.ls.fmt_incident_msg(inc, {}, lk, True))
        self.assertIn("바로가기: https://guard.example/", self.ls.fmt_daily_msg(
            {"date": "2026-11-26", "attempts": 1, "blocked": 1, "new_incidents": 0, "open_incidents": 0,
             "top": [], "kinds": [], "health": {}}, "https://guard.example/", False))

    def test_email_html_button_is_safe(self):
        h = self.ls._email_html('공격 <script>x</script>' + chr(10) + '둘째 줄', 'https://g.example/?inc=a"b')
        self.assertNotIn("<script>", h)                                     # 본문은 이스케이프
        self.assertIn("&lt;script&gt;", h)
        self.assertIn("<br>", h)
        self.assertIn('href="https://g.example/?inc=a&quot;b"', h)          # 따옴표로 속성 못 깸
        self.assertNotIn("<a ", self.ls._email_html("x", "javascript:alert(1)"))   # http(s) 만 버튼
        got = []
        self.ls.send_notification("[InfoGuard] t", cfg={"email": {"smtp_host": "h", "to": ["a@b"]}},
                                  senders={"email": lambda em, subj, text, link=None: got.append(link)},
                                  link="https://g.example/")
        self.assertEqual(got, ["https://g.example/"])                       # 메일엔 버튼 주소가 전달됨

    def test_short_incident_id_and_clean_html(self):
        self.ls._AUTH_PATHS = ("/api/auth/login",)
        ev = [e for e in (parse_line(l) for l in [
            nginx("27.100.38.10", "10:00:01", "GET", "/.git/config", 200, "curl/8")]) if e]
        inc = self.ls.detect_incidents(ev)[0]
        self.assertRegex(inc["id"], r"^[0-9a-f]{12}$")                     # 짧은 번호
        self.assertEqual(inc["id"], self.ls.detect_incidents(ev)[0]["id"])  # 같은 사고면 늘 같은 번호
        lk = self.ls.dashboard_link("http://127.0.0.1:8790", inc["id"])
        self.assertEqual(lk, "http://127.0.0.1:8790/?inc=" + inc["id"])
        text = self.ls.fmt_incident_msg(inc, {}, lk, True)
        self.assertIn("바로가기(서버 PC 안에서만 열림)", text)               # 글 메일엔 주소 그대로
        html = self.ls._email_html(text, lk)
        self.assertNotIn("바로가기(", html)                                 # 버튼 메일에선 긴 주소 줄 숨김
        self.assertIn('href="' + lk + '"', html)

    def test_bad_telegram_token_rejected_before_network(self):
        with self.assertRaises(ValueError):
            self.ls._send_telegram({"bot_token": "1/../../evil", "chat_id": "1"}, "x")

    def test_incident_message(self):
        self.ls._AUTH_PATHS = ("/api/auth/login",)
        ev = [e for e in (parse_line(l) for l in [
            nginx("27.100.38.10", "09:00:00", "GET", "/.env", 404, "Mozilla/5.0"),
            nginx("27.100.38.10", "09:00:05", "POST", "/api/auth/login", 200, "Mozilla/5.0")]) if e]
        inc = self.ls.detect_incidents(ev)[0]
        msg = self.ls.fmt_incident_msg(inc, {"27.100.38.10": {"ok": True, "kind": "cloud", "country": "IN"}})
        self.assertIn("🔴 확인 필요 — 수상한 로그인", msg)
        self.assertIn("27.100.38.10 (인도 · 호스팅)", msg)
        self.assertIn("할 일:", msg)

    def test_daily_message(self):
        base = {"date": "2026-11-26", "attempts": 142, "blocked": 120, "new_incidents": 0, "open_incidents": 0,
                "top": [("27.100.38.10", 12, "인도 · 호스팅")], "kinds": [("권한 밖 경로", 39)], "health": {}}
        m = self.ls.fmt_daily_msg(base)
        self.assertIn("11/26 보안 요약", m)
        self.assertIn("🟢 조치 필요 없음", m)
        self.assertIn("공격 시도 142건 · 그중 차단·거절 120건", m)
        self.assertIn("27.100.38.10(인도 · 호스팅) 12건", m)
        self.assertTrue(m.splitlines()[-1].endswith("서버를 확인하세요)"))   # '살아 있다' 신호
        m2 = self.ls.fmt_daily_msg(dict(base, open_incidents=2, health={"problems": ["사이트 응답 없음: x"]}))
        self.assertIn("🔴 확인 필요 2건", m2)
        self.assertIn("⚠ 감시 이상: 사이트 응답 없음: x", m2)

    def test_daily_report_from_db(self):
        fd, p = tempfile.mkstemp(suffix=".db"); os.close(fd)
        try:
            conn = open_db(p)
            for k, (ip, st, kind) in enumerate([("1.1.1.1", 404, "없는 주소"), ("1.1.1.1", 401, "권한 밖 경로"),
                                                ("8.8.8.8", 307, "도구 접근")]):
                conn.execute("INSERT INTO intrusion(ts, ip, path, status, kind) VALUES(?,?,?,?,?)",
                             (f"2026-11-26T09:00:0{k}+09:00", ip, "/x", st, kind))
            conn.execute("INSERT INTO incident(key, ts, ip, type, data, ack) VALUES('k','2026-11-26T10:00:00','1.1.1.1','exposure','{}',0)")
            conn.commit()
            r = self.ls.daily_report(conn, "2026-11-26")
            conn.close()
            self.assertEqual((r["attempts"], r["blocked"], r["new_incidents"], r["open_incidents"]), (3, 2, 1, 1))
            self.assertEqual(r["top"][0][:2], ("1.1.1.1", 2))
        finally:
            os.remove(p)

    def test_health_monitor_alerts_only_on_change(self):
        answers = iter([False, False, False, True, True])
        mon = self.ls.HealthMonitor(["http://x"], fail_after=2, checker=lambda u: (next(answers), "d"))
        self.assertEqual(mon.run(), [])                                     # 1번 실패 — 아직 아님
        self.assertEqual(mon.run(), [("http://x", "down", "d")])           # 2번 연속 → 응답 없음
        self.assertEqual(mon.run(), [])                                     # 같은 알림 반복 안 함
        self.assertEqual(mon.problems(), ["사이트 응답 없음: http://x (d)"])
        self.assertEqual(mon.run(), [("http://x", "up", "d")])             # 복구
        self.assertEqual(mon.run(), [])
        self.assertEqual(mon.problems(), [])

    def test_log_stall(self):
        fd, p = tempfile.mkstemp(suffix=".log"); os.close(fd)
        try:
            now = time.time()
            os.utime(p, (now - 100 * 60, now - 100 * 60))
            self.assertIn("100분째", self.ls.log_stall_problem(p, 90, now))
            self.assertEqual(self.ls.log_stall_problem(p, 120, now), "")
            self.assertEqual(self.ls.log_stall_problem(p, 0, now), "")     # 끔
            self.assertIn("읽을 수 없음", self.ls.log_stall_problem(p + ".none", 90, now))
        finally:
            os.remove(p)

    def test_daily_due(self):
        f = self.ls.daily_due
        self.assertFalse(f(datetime(2026, 11, 27, 8, 29), "08:30", ""))
        self.assertTrue(f(datetime(2026, 11, 27, 8, 30), "08:30", "2026-11-26"))
        self.assertFalse(f(datetime(2026, 11, 27, 9, 0), "08:30", "2026-11-27"))   # 오늘 이미 보냄
        self.assertFalse(f(datetime(2026, 11, 27, 9, 0), "", ""))
        self.assertFalse(f(datetime(2026, 11, 27, 9, 0), "아침", ""))

    def test_meta_store(self):
        fd, p = tempfile.mkstemp(suffix=".db"); os.close(fd)
        try:
            conn = open_db(p)
            self.assertEqual(self.ls.get_meta(conn, "last_daily"), "")
            self.ls.set_meta(conn, "last_daily", "2026-11-27")
            self.assertEqual(self.ls.get_meta(conn, "last_daily"), "2026-11-27")
            conn.close()
        finally:
            os.remove(p)

    def test_check_url_against_local_server(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading
        seen = []

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                seen.append(self.headers.get("User-Agent"))
                code = {"/ok": 200, "/nf": 404, "/err": 500}.get(self.path, 200)
                self.send_response(code); self.send_header("Content-Length", "0"); self.end_headers()
        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            self.assertTrue(self.ls.check_url(base + "/ok")[0])
            self.assertTrue(self.ls.check_url(base + "/nf")[0])            # 404 라도 답하면 살아 있음
            self.assertEqual(self.ls.check_url(base + "/err"), (False, "서버 오류 500"))   # 5xx = 고장
        finally:
            srv.shutdown()
            srv.server_close()                                              # 소켓까지 닫아야 '꺼짐'
        ok, why = self.ls.check_url(base + "/ok", timeout=2)
        self.assertFalse(ok)                                                # 서버 꺼짐 = 응답 없음
        # 윈도는 닫힌 포트를 '거부'로 알리기까지 ~2초 재시도 → 제한 시간에 따라 둘 중 하나(둘 다 쉬운 말)
        self.assertIn(why, ("연결 거부(꺼져 있음)", "응답 시간 초과"))
        self.assertEqual(seen[0], "InfoGuard-health/1.0")
        self.assertFalse(is_tool(seen[0]))                                  # 감시 요청이 '도구 접근'으로 안 잡힘

    def test_config_keys(self):
        fd, p = tempfile.mkstemp(suffix=".json"); os.close(fd)
        try:
            with open(p, "w", encoding="utf-8") as f:
                json.dump({"notify": {"telegram": self.TG, "daily_at": "08:00"},
                           "health": {"urls": ["http://localhost:3000/"], "log_stall_minutes": 90}}, f)
            load_config(p)
            self.assertEqual(self.ls.notify_channels(), ["텔레그램"])
            self.assertEqual(self.ls._HEALTH["log_stall_minutes"], 90)
        finally:
            os.remove(p)


class TestIntrusionsByIp(unittest.TestCase):
    """[v3.15] 특정 IP 기록만 꺼내기 — 타임라인(최근 60건)에 없어도 DB에서."""

    def test_by_ip(self):
        fd, p = tempfile.mkstemp(suffix=".db"); os.close(fd)
        try:
            conn = open_db(p)
            # 192.168.10.1 로 100건(오래된 것 포함) + 다른 IP 5건
            for k in range(100):
                conn.execute("INSERT INTO intrusion(ts, ip, path, status, kind, severity, seen_at) VALUES(?,?,?,?,?,?,?)",
                             (f"2026-11-{10 + k % 20:02d}T09:00:{k % 60:02d}+09:00", "192.168.10.1",
                              f"/x{k}", 404, "없는 주소", "경고", "x"))
            for k in range(5):
                conn.execute("INSERT INTO intrusion(ts, ip, path, status, kind, severity, seen_at) VALUES(?,?,?,?,?,?,?)",
                             (f"2026-11-29T10:00:0{k}+09:00", "8.8.8.8", f"/y{k}", 404, "없는 주소", "경고", "x"))
            conn.commit()
            # 타임라인(최근 60)엔 8.8.8.8 이 최신이라 섞여 있지만, by_ip 는 그 IP 전체를 줌
            rows = intrusions_by_ip(conn, "192.168.10.1")
            self.assertEqual(len(rows), 100)                       # 60 넘는 전체
            self.assertTrue(all(r["ip"] == "192.168.10.1" for r in rows))
            self.assertIn("rec", rows[0])                          # 상세·조치용 rec 포함
            self.assertEqual(rows[0]["ts_iso"] >= rows[-1]["ts_iso"], True)   # 최근 먼저
            self.assertEqual(intrusions_by_ip(conn, "1.2.3.4"), [])
            conn.close()
        finally:
            os.remove(p)

class TestTrendAndInternal(unittest.TestCase):
    """[v3.16] 24시간 추이 그래프 · 사내 제외 설정."""

    def test_hourly_trend(self):
        now = datetime(2026, 11, 30, 10, 30, 0)
        def ev(hago, st=404, path="/x"):
            return {"ts": now - timedelta(hours=hago, minutes=5), "ip": "8.8.8.8",
                    "path": path, "status": st, "method": "GET", "ua": "curl"}
        t = hourly_trend([ev(0), ev(0), ev(1), ev(23), ev(30)], now=now)   # 30h 전은 24칸 밖 → 빠짐
        self.assertEqual(len(t), 24)
        self.assertEqual(sum(x["count"] for x in t), 4)
        self.assertEqual(t[-1]["count"], 2)                 # 마지막 칸 = 지금 시각대
        self.assertEqual(t[-1]["label"], "10")
        self.assertEqual(t[0]["count"], 1)                  # 23시간 전
        # _SKIP 경로는 추이에서도 빠짐
        t2 = hourly_trend([ev(0, path="/health")], now=now)
        self.assertEqual(sum(x["count"] for x in t2), 0)

    def test_daily_trend(self):
        now = datetime(2026, 11, 30, 12, 0, 0)
        def ev(dago, path="/x"):
            return {"ts": now - timedelta(days=dago, hours=2), "ip": "8.8.8.8",
                    "path": path, "status": 404, "method": "GET", "ua": "zgrab"}
        t = daily_trend([ev(0), ev(0), ev(3), ev(6), ev(8)], now=now)   # 8일 전은 7칸 밖
        self.assertEqual(len(t), 7)
        self.assertEqual(sum(x["count"] for x in t), 4)
        self.assertEqual(t[-1]["count"], 2)                 # 오늘
        self.assertEqual(t[-1]["label"], "11/30")

    def test_kind_counts(self):
        import logsentry as L
        before = L._AUTH_PATHS; L._AUTH_PATHS = ()
        try:
            def ev(path, st=404, ua="zgrab"):
                return {"ts": datetime.now(), "ip": "8.8.8.8", "path": path, "status": st, "method": "GET", "ua": ua}
            k = kind_counts([ev("/.env"), ev("/.git"), ev("/nothing"), ev("/also-nothing")])
            d = dict((x["kind"], x["count"]) for x in k)
            self.assertEqual(d.get("탐침경로"), 2)
            self.assertEqual(d.get("없는 주소"), 2)
            self.assertEqual(k[0]["count"] >= k[-1]["count"], True)   # 많은 순
        finally:
            L._AUTH_PATHS = before

    def test_show_internal_config(self):
        fd, p = tempfile.mkstemp(suffix=".json"); os.close(fd)
        before = logsentry._SHOW_INTERNAL
        try:
            with open(p, "w", encoding="utf-8") as f:
                json.dump({"show_internal": True}, f)
            load_config(p)
            self.assertTrue(logsentry._SHOW_INTERNAL)
        finally:
            logsentry._SHOW_INTERNAL = before
            os.remove(p)

    def test_internal_helper(self):
        self.assertTrue(logsentry._is_internal("192.168.10.1"))
        self.assertTrue(logsentry._is_internal("10.0.0.5"))
        self.assertTrue(logsentry._is_internal("127.0.0.1"))
        self.assertFalse(logsentry._is_internal("27.100.38.10"))


class TestBackup(unittest.TestCase):
    """[v3.18] 흔적 DB 자가 백업 — 일관성·보관개수·설정 포함."""

    def test_backup_keeps_and_restores(self):
        import logsentry as L, time, shutil as _sh
        d = tempfile.mkdtemp(); fd, dbp = tempfile.mkstemp(suffix=".db"); os.close(fd)
        fd, cfg = tempfile.mkstemp(suffix=".json"); os.close(fd)
        open(cfg, "w", encoding="utf-8").write('{"brand":"InfoGuard"}')
        bdir = os.path.join(d, "backups")
        try:
            conn = open_db(dbp)
            conn.execute("INSERT INTO intrusion(ts,ip,path,status,kind,severity,seen_at) VALUES('2026-12-01T10:00:00','1.2.3.4','/x',404,'없는 주소','경고','x')")
            conn.commit()
            for i in range(3):
                L.backup_once(conn, bdir, cfg, keep=2); time.sleep(1.05)
            dbs = [f for f in os.listdir(bdir) if f.endswith(".db")]
            self.assertEqual(len(dbs), 2)                       # keep=2 만 남음
            self.assertTrue(any(f.endswith(".json") for f in os.listdir(bdir)))  # 설정도 백업
            bc = sqlite3.connect(os.path.join(bdir, sorted(dbs)[-1]))
            self.assertEqual(bc.execute("SELECT COUNT(*) FROM intrusion").fetchone()[0], 1)  # 흔적 보존
            bc.close(); conn.close()
        finally:
            _sh.rmtree(d, ignore_errors=True)
            for f in (dbp, cfg):
                try: os.remove(f)
                except OSError: pass

    def test_backup_config(self):
        import logsentry as L
        fd, p = tempfile.mkstemp(suffix=".json"); os.close(fd)
        before = L._BACKUP
        try:
            with open(p, "w", encoding="utf-8") as f:
                json.dump({"backup": {"keep": 30, "every_hours": 12}}, f)
            load_config(p)
            self.assertEqual(L._BACKUP.get("keep"), 30)
        finally:
            L._BACKUP = before; os.remove(p)


class TestDbOverview(unittest.TestCase):
    """[v3.20] 로그 교체(roll)에도 누적 숫자가 안 사라지게 — 카드·Top·유형·추이·오늘을 DB 에서 센다."""

    def setUp(self):
        fd, self.p = tempfile.mkstemp(suffix=".db"); os.close(fd)
        self.conn = open_db(self.p)
        self.now = datetime(2026, 12, 16, 10, 30, 0)
        def ins(ip, dt, path="/x", st=404, kind="없는 주소"):
            self.conn.execute("INSERT INTO intrusion(ts,ip,path,status,kind,severity,seen_at) VALUES(?,?,?,?,?,?,?)",
                              (dt.isoformat(), ip, path, st, kind, "경고", "x"))
        n = self.now
        for k in range(5): ins("45.33.0.9", n - timedelta(days=20, minutes=k), "/.env", 404, "탐침경로")  # 옛 로그(교체 전)
        for k in range(3): ins("27.100.38.10", n - timedelta(hours=1, minutes=k), "/", 403, "의심 헤더")  # 오늘
        ins("8.8.4.4", n - timedelta(days=3))                       # 3일 전
        for k in range(4): ins("192.168.10.1", n - timedelta(minutes=k))   # 사내 → 빠짐
        ins("1.1.1.1", n - timedelta(minutes=1))                    # 신뢰 IP 로 뺄 것
        ins("9.9.9.9", n - timedelta(minutes=2))
        self.conn.execute("UPDATE intrusion SET deleted=1 WHERE ip='9.9.9.9'")   # 삭제함 → 빠짐
        self.conn.commit()

    def tearDown(self):
        self.conn.close(); os.remove(self.p)

    def test_counts_survive_log_roll(self):
        o = logsentry.db_overview(self.conn, trusted={"1.1.1.1"}, now=self.now)
        self.assertEqual(o["attempt_count"], 9)                     # 5(옛 로그)+3+1 — 사내·신뢰·삭제 빠짐
        self.assertTrue(o["db_since"].startswith("2026-11-26"))     # 첫 기록 날짜(20일 전)
        self.assertEqual(o["top_ips"][0], {"ip": "45.33.0.9", "count": 5, "level": "", "score": 0})
        self.assertEqual(o["top_paths"][0], {"path": "/.env", "count": 5})
        self.assertEqual(dict((x["kind"], x["count"]) for x in o["kind_counts"]),
                         {"탐침경로": 5, "의심 헤더": 3, "없는 주소": 1})

    def test_trends_and_today(self):
        o = logsentry.db_overview(self.conn, trusted={"1.1.1.1"}, now=self.now)
        self.assertEqual(len(o["trend7"]), 7)
        self.assertEqual(o["trend7"][-1], {"label": "12/16", "hour": "2026-12-16", "count": 3})
        self.assertEqual(sum(x["count"] for x in o["trend7"]), 4)    # 20일 전은 7일 밖
        self.assertEqual(len(o["trend"]), 24)
        self.assertEqual(o["trend"][-2]["count"], 3)                 # 09시대(1시간 전)
        self.assertEqual(o["today"], {"date": "2026-12-16", "attempts": 3, "blocked": 3})

    def test_level_and_internal_option(self):
        o = logsentry.db_overview(self.conn, levels={"27.100.38.10": "alert"}, show_internal=True, now=self.now)
        d = {x["ip"]: x for x in o["top_ips"]}
        self.assertEqual(d["27.100.38.10"]["level"], "alert")      # 현재 로그 분석의 위험 표시 유지
        self.assertEqual(d["192.168.10.1"]["count"], 4)            # show_internal 이면 사내도 셈
        self.assertEqual(o["attempt_count"], 14)                    # 9 + 사내4 + 신뢰 안 줬으니 1.1.1.1 1

    def test_geo_from_db(self):
        o = logsentry.db_overview(self.conn, ipinfo={"45.33.0.9": {"country": "us"}}, now=self.now)
        self.assertEqual([(g["cc"], g["count"]) for g in o["geo"]], [("US", 5)])

    def test_empty_db(self):
        fd, p = tempfile.mkstemp(suffix=".db"); os.close(fd)
        c = open_db(p)
        try:
            o = logsentry.db_overview(c, now=self.now)
            self.assertEqual((o["attempt_count"], o["db_since"], o["top_ips"]), (0, "", []))
            self.assertEqual(o["today"]["attempts"], 0)
        finally:
            c.close(); os.remove(p)


class TestPeriodReport(unittest.TestCase):
    """[v3.22] 주간·월간 보고 메일 — 기간 계산·집계(상황판과 같은 기준)·메시지·보낼 때 판단."""

    def setUp(self):
        fd, self.p = tempfile.mkstemp(suffix=".db"); os.close(fd)
        self.conn = c = open_db(self.p)

        def ins(ip, ts, path="/x", st=404, kind="없는 주소"):
            c.execute("INSERT INTO intrusion(ts,ip,path,status,kind,severity,seen_at) VALUES(?,?,?,?,?,?,?)",
                      (ts, ip, path, st, kind, "경고", "x"))
        # 지난주(12/07 월 ~ 12/13 일)
        for k in range(6): ins("45.148.10.9", f"2026-12-09T03:00:0{k}+09:00", "/api/mcp", 404, "AI 통로 탐색")
        for k in range(3): ins("27.100.38.10", f"2026-12-13T23:59:5{k}+09:00", "/", 403, "의심 헤더")
        ins("8.8.4.4", "2026-12-10T10:00:00+09:00", "/.env", 200, "탐침경로")          # 200 = 거절 아님
        for k in range(9): ins("192.168.10.1", f"2026-12-10T22:00:0{k}+09:00")     # 사내(E2E) → 빠짐
        ins("1.1.1.1", "2026-12-11T10:00:00+09:00")                                # 신뢰 → 빠짐
        # 그 전주(비교용) — 45.148.10.9 는 그때도 왔으니 '처음 나타난 IP' 아님
        for k in range(4): ins("45.148.10.9", f"2026-12-02T03:00:0{k}+09:00")
        # 이번 주(기간 밖)
        ins("5.5.5.5", "2026-12-14T00:00:00+09:00")
        c.execute("INSERT INTO incident(key,ts,ip,type,data,ack) VALUES('h','2026-12-12T01:00:00+09:00','5.6.7.8','honey','{}',0)")
        c.execute("INSERT INTO block_audit(ts,ip,action,result,detail) VALUES('2026-12-11T09:00:00','45.148.10.9','block','ok','')")
        c.execute("INSERT INTO block_audit(ts,ip,action,result,detail) VALUES('2026-12-11T09:01:00','8.8.4.4','block','refused','')")
        c.execute("INSERT INTO block_audit(ts,ip,action,result,detail) VALUES('2026-12-13T16:03:45','','log_delete','ok','4885건 전체 삭제')")
        c.execute("INSERT INTO block_audit(ts,ip,action,result,detail) VALUES('2026-12-16T11:11:29','','log_restore','ok','4885건 전체 복구')")
        c.commit()
        self.ipinfo = {"45.148.10.9": {"ok": True, "kind": "cloud", "country": "NL"},
                       "27.100.38.10": {"ok": True, "kind": "cloud", "country": "IN"}}

    def tearDown(self):
        self.conn.close(); os.remove(self.p)

    def test_period_boundaries(self):
        L = logsentry
        self.assertEqual(L.prev_week(datetime(2026, 12, 17, 9, 0))[:2], (date_(2026, 12, 7), date_(2026, 12, 14)))
        self.assertEqual(L.prev_week(datetime(2026, 12, 14, 8, 30))[2], "2026-12-07")    # 월요일 당일
        self.assertEqual(L.prev_month(datetime(2026, 12, 1, 9, 0)), (date_(2026, 11, 1), date_(2026, 12, 1), "2026-11"))
        self.assertEqual(L.prev_month(datetime(2027, 1, 3, 9, 0))[2], "2026-12")          # 해 넘김

    def test_due_once_per_period(self):
        L = logsentry
        now = datetime(2026, 12, 14, 8, 31)
        self.assertFalse(L.period_due(datetime(2026, 12, 14, 8, 0), "08:30", "", "2026-12-07"))   # 시각 전
        self.assertTrue(L.period_due(now, "08:30", "", "2026-12-07"))
        self.assertFalse(L.period_due(now, "08:30", "2026-12-07", "2026-12-07"))                  # 이미 보냄
        self.assertTrue(L.period_due(datetime(2026, 12, 16, 9, 0), "08:30", "2026-11-30", "2026-12-07"))  # 월요일에 꺼져 있었어도

    def test_report_numbers_match_dashboard_rules(self):
        r = logsentry.period_report(self.conn, date_(2026, 12, 7), date_(2026, 12, 14), self.ipinfo, trusted={"1.1.1.1"})
        self.assertEqual((r["attempts"], r["blocked"]), (10, 9))      # 사내 9·신뢰 1·기간 밖 빠짐, 200 은 거절 아님
        self.assertEqual(r["prev_attempts"], 4)
        self.assertEqual(r["busiest"], ("2026-12-09", 6))
        self.assertEqual(r["top"][0], ("45.148.10.9", 6, "네덜란드 · 호스팅"))
        self.assertEqual((r["ip_count"], r["new_ips"]), (3, 2))         # 45.148.10.9 는 전주에도 옴
        self.assertEqual(r["paths"][0], ("/api/mcp", 6))
        self.assertEqual(r["countries"], [("네덜란드", 67), ("인도", 33)])
        self.assertEqual(r["incidents"], [("미끼 접근", 1)])
        self.assertEqual(r["actions"]["block"], 1)                        # 거부된 차단은 안 셈
        self.assertEqual(r["partial_since"], "")

    def test_message(self):
        r = logsentry.period_report(self.conn, date_(2026, 12, 7), date_(2026, 12, 14), self.ipinfo, trusted={"1.1.1.1"})
        m = logsentry.fmt_period_msg(r, "weekly", "http://127.0.0.1:8790/", True)
        first = m.splitlines()
        self.assertIn("주간 보안 보고 · 12/07(월)~12/13(일)", first[0])
        self.assertIn("🔴 확인 필요한 사고 1건", first[1])
        self.assertIn("공격 시도 10건 (지난주 4건 → ▲150%) · 그중 차단·거절 9건(90%)", first[2])
        self.assertIn("가장 많았던 날: 12/09(수) 6건", m)
        self.assertIn("사고 의심: 미끼 접근 1건", m)
        self.assertIn("우리가 한 조치: 차단 1건 · 기록 삭제 1회(4,885건)", m)   # 증거를 지운 일도 드러남(복구는 기간 밖)
        self.assertIn("공격한 IP 3개 · 그중 처음 나타난 IP 2개", m)
        self.assertIn("사내·신뢰(오탐 처리) IP 는 뺀 숫자", m)
        mm = logsentry.period_report(self.conn, date_(2026, 11, 1), date_(2026, 12, 1))
        mt = logsentry.fmt_period_msg(mm, "monthly")
        self.assertIn("월간 보안 보고 · 2026년 11월", mt)
        self.assertIn("공격 시도 0건 (지난달 기록 없음)", mt)
        self.assertIn("우리가 한 조치: 없음", mt)

    def test_partial_period_note(self):
        r = logsentry.period_report(self.conn, date_(2026, 11, 30), date_(2026, 12, 7))
        self.assertEqual(r["partial_since"], "2026-12-02")
        m = logsentry.fmt_period_msg(r)
        self.assertIn("기록은 12/02(수)부터", m)
        self.assertNotIn("처음 나타난", m)                       # 첫 기간엔 전부 '처음'이라 뜻 없음 → 뺌

    def test_root_path_label_and_country_name(self):
        self.conn.execute("INSERT INTO intrusion(ts,ip,path,status,kind,severity,seen_at) VALUES"
                          "('2026-12-08T01:00:00+09:00','45.148.10.238','/',404,'없는 주소','경고','x')")
        info = {"45.148.10.238": {"ok": True, "kind": "cloud", "country": "AD"}}
        r = logsentry.period_report(self.conn, date_(2026, 12, 7), date_(2026, 12, 14), info)
        m = logsentry.fmt_period_msg(r)
        self.assertIn("/(첫 화면) 4", m)                          # 27.100.38.10 의 / 3건 + 1
        self.assertIn("안도라", m)                                # 'AD' 영어 코드 그대로 안 나옴

    def test_cached_ipinfo_gets_korean_name(self):
        """예전에 'AD' 를 이름으로 저장한 출처 기록도, 불러올 때 지금 표로 한글 이름을 다시 붙인다."""
        self.conn.execute("INSERT INTO ip_info(ip,data,looked_at) VALUES(?,?,?)",
                          ("45.148.10.238", json.dumps({"ok": True, "country": "AD", "country_ko": "AD"}), "x"))
        self.assertEqual(logsentry.load_ipinfo(self.conn)["45.148.10.238"]["country_ko"], "안도라")

    def test_daily_report_excludes_internal_and_trusted(self):
        """매일 요약도 상황판과 같은 기준 — 밤 E2E(사내) 요청이 숫자를 부풀리지 않게."""
        r = logsentry.daily_report(self.conn, "2026-12-10", trusted={"1.1.1.1"})
        self.assertEqual((r["attempts"], r["blocked"]), (1, 0))
        r2 = logsentry.daily_report(self.conn, "2026-12-10", show_internal=True)
        self.assertEqual(r2["attempts"], 10)


class TestHeartbeat(unittest.TestCase):
    """[v3.22] 외부 생존 신호 — InfoGuard 가 죽거나 감시가 멈추면 신호가 끊겨 외부 서비스가 알린다."""

    def mk(self, url="https://hc-ping.com/abc", sender=None, every=5):
        self.sent = []
        return logsentry.Heartbeat(url, every, stale_after=120, sender=sender or self.sent.append)

    def test_url_must_be_https(self):
        ok = logsentry.heartbeat_url_ok
        self.assertTrue(ok("https://hc-ping.com/abc"))
        self.assertTrue(ok("http://127.0.0.1:8799/ping"))          # 이 PC 안 시험용
        for bad in ("http://hc-ping.com/abc", "", None, "ftp://x/y", "hc-ping.com/abc", "https://"):
            self.assertFalse(ok(bad), bad)
        hb = self.mk("http://hc-ping.com/abc")
        self.assertFalse(hb.on)
        self.assertIsNone(hb.tick(1000.0, 999.0))
        self.assertEqual(self.sent, [])                            # 평문 주소면 아예 안 보냄

    def test_sends_every_n_minutes_while_scanning(self):
        hb = self.mk()
        t = 10000.0
        self.assertEqual(hb.tick(t, t - 5), "ok")                  # 첫 신호
        self.assertIsNone(hb.tick(t + 60, t + 55))                 # 5분 안 됨 → 안 보냄
        self.assertIsNone(hb.tick(t + 300, t + 295))               # 보냈지만 상태 그대로 → None
        self.assertEqual(len(self.sent), 2)

    def test_stops_when_scanner_stalled(self):
        """알림 스레드만 살아 있고 로그 읽기가 멈췄으면 신호를 끊는다(가짜 '괜찮음' 방지)."""
        hb = self.mk()
        t = 10000.0
        hb.tick(t, t - 5)
        self.assertEqual(hb.tick(t + 300, t - 200), "stale")       # 마지막 성공 읽기가 500초 전
        self.assertEqual(len(self.sent), 1)                        # 이번엔 안 보냄
        self.assertIn("멈춰", hb.problem())
        self.assertEqual(hb.tick(t + 600, t + 590), "ok")          # 다시 읽기 시작 → 재개
        self.assertEqual(hb.problem(), "")
        fresh = self.mk()
        self.assertIsNone(fresh.tick(t, None))                     # 막 켜짐 — 첫 읽기 기다림(오경보 X)
        self.assertIsNone(fresh.tick(t + 60, None))
        self.assertEqual(fresh.tick(t + 121, None), "stale")       # 2분 넘게 한 번도 못 읽음 → 멈춤
        self.assertEqual(self.sent, [])

    def test_send_failure_is_reported_without_url(self):
        def boom(url):
            raise OSError("connect failed " + url)
        hb = self.mk(sender=boom)
        self.assertEqual(hb.tick(10000.0, 9999.0), "fail")
        self.assertIn("생존 신호 전송 실패", hb.problem())
        self.assertNotIn("abc", hb.problem())                      # 주소(비밀)는 문구에 안 섞임

    def test_pc_guard_always_alive_mode(self):
        # PC 지킴이는 last_scan 자리에 now 를 넣어, 루프가 도는 한 매 주기 '살아있음'을 보낸다
        # (로그를 읽지 않는 PC 쪽에선 '멈춤(stale)'이 뜨면 안 되고, 꺼지면 외부가 신호 끊김으로 알린다)
        hb = self.mk(every=5)
        t = 10000.0
        self.assertEqual(hb.tick(t, t), "ok")                      # 첫 신호 — now==now 라 항상 신선
        self.assertIsNone(hb.tick(t + 60, t + 60))                 # 5분 안 됨 → 안 보냄
        self.assertIsNone(hb.tick(t + 301, t + 301))               # 보냈지만 상태 그대로 → None(실제론 전송)
        self.assertEqual(len(self.sent), 2)                        # 두 번 전송, stale 한 번도 없음
        self.assertEqual(hb.problem(), "")                         # PC 지킴이 모드에선 '멈춤' 경고가 안 뜬다

    def test_config_string_or_dict(self):
        for cfgv, want in (("https://hc-ping.com/x", {"url": "https://hc-ping.com/x"}),
                           ({"url": "https://hc-ping.com/y", "every_minutes": 3},
                            {"url": "https://hc-ping.com/y", "every_minutes": 3})):
            fd, path = tempfile.mkstemp(suffix=".json")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"heartbeat": cfgv}, f)
            old = logsentry._HEARTBEAT
            try:
                load_config(path)
                self.assertEqual(logsentry._HEARTBEAT, want)
            finally:
                logsentry._HEARTBEAT = old
                os.remove(path)


class TestPersistent(unittest.TestCase):
    """[v3.17] 느린 공격 탐지 — 여러 날에 걸쳐 조금씩 오는 IP."""

    def _db(self):
        fd, p = tempfile.mkstemp(suffix=".db"); os.close(fd)
        conn = open_db(p); now = datetime.now()
        def ins(ip, dt):
            conn.execute("INSERT INTO intrusion(ts,ip,path,status,kind,severity,seen_at) VALUES(?,?,?,?,?,?,?)",
                         (dt.isoformat(), ip, "/x", 404, "없는 주소", "경고", "x"))
        for day in range(5):                 # 느린 공격: 5일·10건
            for k in range(2): ins("45.33.0.9", now - timedelta(days=day, hours=k))
        for k in range(30): ins("185.220.101.5", now - timedelta(minutes=k))   # 오늘 몰아침(1일)
        for day in range(3): ins("192.168.10.1", now - timedelta(days=day))    # 사내
        for day in range(3): ins("77.90.185.130", now - timedelta(days=day))   # 적음(3건)
        return conn, p

    def test_catches_slow_only(self):
        conn, p = self._db()
        try:
            r = persistent_attackers(conn)
            self.assertEqual([x["ip"] for x in r], ["45.33.0.9"])   # 느린 공격만
            self.assertEqual((r[0]["count"], r[0]["days"]), (10, 5))
        finally:
            conn.close(); os.remove(p)

    def test_block_candidates(self):
        conn, p = self._db()
        try:
            # _db 의 45.33.0.9 는 10회·5일 → min_total 15 미만이므로 기본 추천엔 안 뜸
            self.assertEqual(block_candidates(conn), [])
            # 더 많이 반복한 IP 추가
            now = datetime.now()
            for day in range(4):
                for k in range(5):
                    conn.execute("INSERT INTO intrusion(ts,ip,path,status,kind,severity,seen_at) VALUES(?,?,?,?,?,?,?)",
                                 ((now-timedelta(days=day,hours=4*k)).isoformat(), "45.33.9.9", "/a", 401, "권한 밖 경로", "경고", "x"))
                    conn.execute("INSERT INTO intrusion(ts,ip,path,status,kind,severity,seen_at) VALUES(?,?,?,?,?,?,?)",
                                 ((now-timedelta(days=day,hours=4*k)).isoformat(), "84.75.40.186", "/a", 401, "권한 밖 경로", "경고", "x"))
            conn.commit()
            ipinfo = {"45.33.9.9": {"ok": True, "kind": "cloud", "country": "US"},
                      "84.75.40.186": {"ok": True, "kind": "isp", "country": "AU"}}
            r = block_candidates(conn, ipinfo=ipinfo)
            ips = [x["ip"] for x in r]
            self.assertIn("45.33.9.9", ips)            # 호스팅 = 추천
            self.assertNotIn("84.75.40.186", ips)      # 통신사 = 제외(오탐 방지)
            self.assertEqual(r[0]["confidence"], "높음")
            self.assertEqual(block_candidates(conn, ipinfo=ipinfo, blocked={"45.33.9.9"}), [])  # 이미 차단은 빠짐
        finally:
            conn.close(); os.remove(p)

    def test_excludes_internal_and_trusted(self):
        conn, p = self._db()
        try:
            self.assertNotIn("192.168.10.1", [x["ip"] for x in persistent_attackers(conn)])  # 사내 제외
            self.assertEqual(persistent_attackers(conn, trusted={"45.33.0.9"}), [])           # 신뢰 제외
            self.assertEqual(persistent_attackers(conn, min_days=6), [])                      # 6일 이상 요구하면 없음
        finally:
            conn.close(); os.remove(p)


class TestPayloadAttack(unittest.TestCase):
    """[v3.19] 공격 페이로드 탐지(모의공격 점검으로 찾은 사각지대) — 요청 안의 공격 문자열."""

    def ev(self, path):
        return parse_line(nginx("8.8.8.8", "08:00:00", "GET", path, 200, "Mozilla/5.0"))

    def test_catches_encoded_payloads(self):
        import logsentry as L
        for path in ["/item?id=1%27%20OR%20%271%27%3D%271",            # SQLi
                     "/l?q=1%20UNION%20SELECT%20pw%20FROM%20users",    # UNION
                     "/l?q=1+union+select+pw",                         # + 인코딩
                     "/s?q=%3Cscript%3Ealert(1)%3C/script%3E",         # XSS
                     "/d?f=../../../../etc/passwd",                    # 경로 순회
                     "/..%2f..%2fwindows/win.ini",                     # 인코딩 경로 순회
                     "/p?h=%24(cat%20/etc/passwd)"]:                   # 명령 주입
            e = self.ev(path)
            self.assertTrue(L._is_suspicious(e), path)
            self.assertEqual(L._event_kind(e), "공격 페이로드", path)
            self.assertEqual(L._severity("공격 페이로드"), "위험")

    def test_no_false_positive_on_normal(self):
        import logsentry as L
        for path in ["/ko/products?page=2", "/api/orders?from=2026-01-01&to=2026-12-31",
                     "/search?q=union%20station%20seoul", "/", "/ko/login", "/health"]:
            e = self.ev(path)
            self.assertEqual(L._payload_hit(e.get("raw") or e.get("path")), "", path)   # 공격 아님

    def test_payload_beats_probe_in_kind(self):
        import logsentry as L
        # 탐침 경로 + 페이로드가 같이 있으면 더 위험한 '공격 페이로드'로
        e = self.ev("/admin?id=1%27%20OR%201=1")
        self.assertEqual(L._event_kind(e), "공격 페이로드")


class TestAiProbe(unittest.TestCase):
    """[v3.22] AI 도구 통로(MCP)·AI 설정 파일 탐색 — 실서버에서 /api/mcp 40회·/sse 25회를 보고 추가."""

    def setUp(self):
        import logsentry as L
        self.L = L
        self._b = L._AI_PROBE_PATHS

    def tearDown(self):
        self.L._AI_PROBE_PATHS = self._b

    def ev(self, path, st=404):
        return parse_line(nginx("8.8.8.8", "08:00:00", "GET", path, st, "Mozilla/5.0"))

    def test_mcp_paths_are_ai_probe_danger(self):
        L = self.L
        for path in ["/mcp", "/sse", "/api/mcp", "/API/MCP", "/mcp/", "/mcp/sse", "/v1/mcp",
                     "/.mcp.json", "/.claude.json", "/.claude/settings.json", "/.cursor/mcp.json",
                     "/sse?sessionId=1"]:
            e = self.ev(path)
            self.assertTrue(L._is_suspicious(e), path)
            self.assertEqual(L._event_kind(e), "AI 통로 탐색", path)
        self.assertEqual(L._severity("AI 통로 탐색"), "위험")

    def test_no_false_positive_on_similar_names(self):
        """이름이 짧아서 '정확히 그 주소 또는 그 아래'만 — 비슷한 정상 주소는 안 걸림."""
        L = self.L
        for path in ["/sse-stream", "/api/mcpx", "/mcpdemo", "/ko/sse_report", "/claude", "/api/orders"]:
            self.assertFalse(L.is_ai_probe_path(path), path)

    def test_counts_in_ip_score(self):
        """한 IP 가 AI 통로를 여러 번 찾으면 탐침으로 점수에 들어가 경보."""
        lines = [nginx("45.148.10.9", f"08:00:0{k}", "GET", p, 404, "Mozilla/5.0")
                 for k, p in enumerate(["/mcp", "/sse", "/api/mcp", "/.mcp.json"])]
        r = run(lines)["45.148.10.9"]
        self.assertEqual(r["probes"], 4)
        self.assertEqual(r["level"], "alert")

    def test_config_can_turn_off(self):
        """MCP 를 실제로 쓰는 회사 — 설정 "ai_probe_paths": [] 로 끈다."""
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"ai_probe_paths": []}, f)
        try:
            load_config(path)
            self.assertFalse(self.L.is_ai_probe_path("/mcp"))
            self.assertNotEqual(self.L._event_kind(self.ev("/sse", 200)), "AI 통로 탐색")
        finally:
            os.remove(path)

    def test_ai_config_file_served_is_incident(self):
        """AI 설정 파일이 성공(200)으로 열리면 '노출 사고'."""
        f = self.L.is_secret_path
        for p in ("/.claude.json", "/.claude/settings.json", "/.mcp.json", "/.cursor/mcp.json",
                  "/claude_desktop_config.json"):
            self.assertTrue(f(p), p)
        self.assertFalse(f("/claude"))

    def test_recommend_has_ai_advice(self):
        rec = recommend("45.148.10.9", "/api/mcp", 404, "Mozilla/5.0", "AI 통로 탐색")
        self.assertEqual(rec["severity"], "위험")
        self.assertIn("MCP", rec["headline"])


class TestHoneyPath(unittest.TestCase):
    """[v3.22] 미끼 주소(허니패스) — 정상 사용자는 갈 일 없는 주소. 한 번이면 즉시 알림(사고 목록)."""

    PUB = "27.100.38.10"

    def setUp(self):
        import logsentry as L
        self.L = L
        self._b = L._HONEY_PATHS

    def tearDown(self):
        self.L._HONEY_PATHS = self._b

    def cfg(self, honey):
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"honey_paths": honey}, f)
        try:
            load_config(path)
        finally:
            os.remove(path)

    def ev(self, path, st=404, ip=None, t="08:00:00"):
        return parse_line(nginx(ip or self.PUB, t, "GET", path, st, "Mozilla/5.0"))

    def test_off_by_default(self):
        """기본은 비어 있음 — 공개 저장소에 미끼 주소를 적으면 공격자도 읽고 피해 간다."""
        self.assertEqual(self.L._HONEY_PATHS, ())
        self.assertFalse(self.L.is_honey_path("/anything"))

    def test_hit_is_danger_kind(self):
        self.cfg(["/old-erp-backup/"])
        for p in ["/old-erp-backup", "/OLD-ERP-BACKUP/", "/old-erp-backup/db.zip", "/old-erp-backup?x=1"]:
            e = self.ev(p)
            self.assertTrue(self.L._is_suspicious(e), p)
            self.assertEqual(self.L._event_kind(e), "미끼 접근", p)
        self.assertFalse(self.L.is_honey_path("/old-erp-backup2"))   # 비슷한 이름은 안 걸림
        self.assertEqual(self.L._severity("미끼 접근"), "위험")

    def test_single_hit_is_incident_once_per_day(self):
        """한 번만 와도 사고 알림. 같은 IP 가 수십 번 두드려도 하루 한 건(메일 폭탄 방지), 다른 IP 는 따로."""
        self.cfg(["/old-erp-backup"])
        evs = [self.ev("/old-erp-backup", 404, t=f"08:00:{k:02d}") for k in range(30)]
        evs.append(self.ev("/old-erp-backup", 404, ip="45.148.10.9", t="08:01:00"))
        incs = self.L.detect_incidents(evs)
        self.assertEqual(sorted(i["ip"] for i in incs), ["27.100.38.10", "45.148.10.9"])
        self.assertTrue(all(i["type"] == "honey" for i in incs))
        again = self.L.detect_incidents(evs[:5])          # 다음 검사 때도 같은 key → DB 에 한 번만
        self.assertEqual(again[0]["key"], next(i["key"] for i in incs if i["ip"] == self.PUB))
        msg = self.L.fmt_incident_msg(incs[0])
        self.assertIn("미끼 접근", msg)

    def test_bad_config_root_is_ignored(self):
        """'/' 하나만 적는 실수 → 사이트 전체가 미끼가 되면 안 되니 버린다."""
        self.cfg(["/", "", "no-slash", "/real-decoy"])
        self.assertEqual(self.L._HONEY_PATHS, ("/real-decoy",))
        self.assertFalse(self.L.is_honey_path("/"))
        self.assertFalse(self.L.is_honey_path("/ko/login"))


class TestGeoMap(unittest.TestCase):
    """[v3.20] 공격 지도 — 나라별 집계 + 좌표."""

    def test_country_attacks(self):
        def ev(ip, path="/.env"):
            return parse_line(nginx(ip, "08:00:00", "GET", path, 404, "zgrab"))
        events = [ev("27.100.38.10"), ev("27.100.38.10"), ev("45.148.10.238"),
                  ev("139.162.3.141"), ev("192.168.10.1")]
        info = {"27.100.38.10": {"country": "IN"}, "45.148.10.238": {"country": "XK"},
                "139.162.3.141": {"country": "US"}, "192.168.10.1": {"country": "KR"}}
        g = country_attacks(events, info)
        d = dict((x["cc"], x) for x in g)
        self.assertEqual(d["IN"]["count"], 2)          # 많은 순
        self.assertEqual(g[0]["cc"], "IN")
        self.assertEqual(d["IN"]["country_ko"], "인도")
        self.assertIn("lat", d["IN"]); self.assertIn("lon", d["IN"])
        self.assertNotIn("XK", d)                       # 좌표 없는 나라(코소보 XK)는 제외
        self.assertNotIn("KR", d)                       # 사내(192.168)는 _is_internal 로 제외


class TestDbBackup(unittest.TestCase):
    """[R0] 업무 DB 매일 자동 백업 — 진짜 docker 대신 '가짜 실행기'로 성공·실패·이상을 재현한다."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.tmp, True)
        self.dir = os.path.join(self.tmp, "bk")
        self.off = os.path.join(self.tmp, "nas")
        self.cfg = {"container": "mes-db", "database": "mesdb", "user": "postgres",
                    "dir": self.dir, "offsite_dir": self.off, "min_bytes": 1000, "keep": 3, "keep_monthly": 2}
        self.calls = []
        self.dump_rc, self.dump_body, self.tables = 0, b"PGDMP" + b"x" * 5000, 40

    def runner(self, args, stdin_path=None, stdout_path=None, timeout=0):
        self.calls.append(list(args))
        if "pg_dump" in args:
            with open(stdout_path, "wb") as f:
                f.write(self.dump_body)
            return self.dump_rc, "", ("" if self.dump_rc == 0 else 'pg_dump: error: connection failed')
        if "pg_restore" in args:
            listing = ";\n; Archive created\n" + "".join(
                f"{3000 + i}; 0 16385 TABLE DATA public t{i} postgres\n" for i in range(self.tables))
            return 0, listing, ""
        raise AssertionError(args)

    @staticmethod
    def put(path, data):
        with open(path, "wb") as f:
            f.write(data)

    @staticmethod
    def text(path):
        with open(path, encoding="ascii") as f:
            return f.read()

    def run_once(self, when, **kw):
        cfg = dict(self.cfg, **kw)
        return logsentry.db_backup_once(cfg, runner=self.runner, now=when, disk_free=lambda p: 10 * 2**30)

    def test_ok_makes_verified_dump_and_offsite_copy(self):
        r = self.run_once(datetime(2026, 12, 21, 2, 30))
        self.assertEqual(r["status"], "ok", r)
        self.assertEqual(os.path.basename(r["file"]), "infoguard-mesdb-20261221-023000.dump")
        self.assertEqual(r["tables"], 40)
        for d in (self.dir, self.off):                    # 이 서버 + 서버 밖 둘 다, 지문 파일까지
            self.assertTrue(os.path.exists(os.path.join(d, "infoguard-mesdb-20261221-023000.dump")))
            self.assertIn(r["sha256"], self.text(os.path.join(d, "infoguard-mesdb-20261221-023000.dump.sha256")))
        self.assertEqual([f for f in os.listdir(self.dir) if f.endswith(".part")], [])
        st = logsentry.load_dbb_status(self.dir)
        self.assertEqual(st["last_ok"]["file"], r["file"])
        dump_cmd = self.calls[0]
        self.assertEqual(dump_cmd[:3], ["docker", "exec", "mes-db"])  # 셸 없이 인자 목록 그대로
        self.assertIn("-Fc", dump_cmd)
        self.assertIn("-w", dump_cmd)                     # 비밀번호를 묻지 말고 실패
        self.assertNotIn("-t", dump_cmd)                  # 터미널 모드는 바이너리를 깨뜨린다

    def test_exclude_secret_table_data(self):
        s, errs = logsentry.dbb_settings(dict(self.cfg, exclude_table_data=["public.sys_ai_provider_settings"]))
        self.assertEqual(errs, [])
        args = logsentry.dbb_dump_args(s)
        self.assertIn("--exclude-table-data=public.sys_ai_provider_settings", args)   # 키가 든 표는 내용만 뺌
        self.assertNotIn("--no-owner", args)               # -Fc 에선 효과 없음 → 복원할 때 붙인다
        for bad in (["a;b"], ["x y"], "public.t", ["--all"], ["a.b.c"]):
            _, errs = logsentry.dbb_settings(dict(self.cfg, exclude_table_data=bad))
            self.assertTrue(any("exclude_table_data" in e for e in errs), bad)

    def test_bad_names_are_refused_before_running(self):
        for bad in ("mes;del", "a b", "", "-rm", "$(x)"):
            r = self.run_once(datetime(2026, 12, 21, 3, 0), container=bad)
            self.assertEqual(r["status"], "fail")
            self.assertIn("설정 오류", r["problem"])
        self.assertEqual(self.calls, [])                  # 명령은 한 번도 실행되지 않음
        _, errs = logsentry.dbb_settings(dict(self.cfg, offsite_dir=self.dir))
        self.assertTrue(any("같음" in e for e in errs))    # 서버 밖 사본이 같은 폴더면 거절

    def test_dump_failure_leaves_no_partial_and_keeps_old(self):
        for d in range(1, 6):                              # 5일치 성공(보관 3개)
            self.run_once(datetime(2026, 12, d, 2, 30))
        before = sorted(os.listdir(self.dir))
        self.dump_rc = 1
        r = self.run_once(datetime(2026, 12, 6, 2, 30))
        self.assertEqual(r["status"], "fail")
        self.assertIn("pg_dump 실패", r["problem"])
        after = sorted(os.listdir(self.dir))
        self.assertEqual(before, after)                    # 실패한 날엔 아무것도 안 지우고, 반쪽 파일도 안 남김
        self.assertEqual(logsentry.load_dbb_status(self.dir)["last"]["status"], "fail")

    def test_garbage_or_tiny_dump_fails_verification(self):
        self.dump_body = b"HELLO" + b"x" * 5000           # 머리표가 PGDMP 가 아님
        r = self.run_once(datetime(2026, 12, 21, 2, 30))
        self.assertIn("PGDMP", r["problem"])
        self.dump_body = b"PGDMP"                          # 너무 작음
        r = self.run_once(datetime(2026, 12, 21, 4, 30))
        self.assertIn("너무 작음", r["problem"])
        self.dump_body, self.tables = b"PGDMP" + b"x" * 5000, 0
        r = self.run_once(datetime(2026, 12, 21, 6, 30))
        self.assertIn("TABLE DATA", r["problem"])          # 목차에 표가 없음
        self.assertFalse([f for f in os.listdir(self.dir) if f.endswith(".dump")])

    def test_sudden_shrink_is_flagged(self):
        self.run_once(datetime(2026, 12, 20, 2, 30))
        self.dump_body, self.tables = b"PGDMP" + b"x" * 1500, 12   # 누가 데이터를 지운 뒤
        r = self.run_once(datetime(2026, 12, 21, 2, 30))
        self.assertEqual(r["status"], "warn")
        self.assertTrue(any("줄었음" in n and "지워졌는지" in n for n in r["notes"]))
        self.assertTrue(any("표 개수" in n for n in r["notes"]))
        self.assertIn("🟠", logsentry.fmt_dbb_msg(r))

    def test_rotation_touches_only_own_files_and_keeps_monthly(self):
        os.makedirs(self.dir)
        manual = "mesdb-before-V459-20261214-2213.dump"   # 사람이 만든 배포 전 백업
        self.put(os.path.join(self.dir, manual), b"PGDMP")
        days = [datetime(2026, 10, 5), datetime(2026, 10, 20), datetime(2026, 11, 3), datetime(2026, 11, 18),
                datetime(2026, 12, 1), datetime(2026, 12, 2), datetime(2026, 12, 3), datetime(2026, 12, 4)]
        for d in days:
            self.run_once(d.replace(hour=2, minute=30))
        left = sorted(f for f in os.listdir(self.dir) if f.endswith(".dump"))
        self.assertIn(manual, left)                        # 절대 안 지움
        mine = [f for f in left if f.startswith("infoguard-")]
        # 최근 3개(12-02·03·04) + 그 이전 달마다 첫 백업 2달치(11-03·12-01) — 10월은 3달 전이라 정리
        self.assertEqual([f[16:24] for f in mine], ["20261103", "20261201", "20261202", "20261203", "20261204"])
        self.assertEqual(len([f for f in os.listdir(self.dir) if f.endswith(".sha256")]), 5)

    def test_offsite_missing_or_unwritable_is_warning(self):
        r = self.run_once(datetime(2026, 12, 21, 2, 30), offsite_dir="")
        self.assertEqual((r["status"], r["offsite"]), ("ok", "none"))     # 미설정은 매일 경고 메일 대신
        s, _ = logsentry.dbb_settings(dict(self.cfg, enabled=True, offsite_dir=""))
        st = logsentry.load_dbb_status(self.dir)
        self.assertIn("이 서버에만", logsentry.dbb_problem(s, st, datetime(2026, 12, 21, 3, 0)))  # 신호등엔 계속
        blocker = os.path.join(self.tmp, "not-a-folder")
        self.put(blocker, b"x")                      # 폴더 자리에 파일 → 쓰기 실패(NAS 끊김 흉내)
        r = self.run_once(datetime(2026, 12, 21, 4, 30), offsite_dir=os.path.join(blocker, "sub"))
        self.assertEqual((r["status"], r["offsite"]), ("warn", "fail"))
        self.assertTrue(os.path.exists(r["file"]))          # 이 서버 백업은 그대로 성공

    def test_low_disk_refused_and_lock_blocks_parallel(self):
        r = logsentry.db_backup_once(self.cfg, runner=self.runner, now=datetime(2026, 12, 21, 2, 30),
                                     disk_free=lambda p: 10 * 2**20)
        self.assertIn("공간 부족", r["problem"])
        self.assertEqual(self.calls, [])
        self.put(os.path.join(self.dir, logsentry._DBB_LOCK), b"123")
        r = self.run_once(datetime(2026, 12, 21, 3, 30))
        self.assertIn("실행 중", r["problem"])

    def test_due_and_traffic_light(self):
        s, _ = logsentry.dbb_settings(dict(self.cfg, enabled=True, at="02:30"))
        self.assertFalse(logsentry.dbb_due(datetime(2026, 12, 21, 2, 0), s, {}))     # 시각 전
        self.assertTrue(logsentry.dbb_due(datetime(2026, 12, 21, 2, 31), s, {}))
        ok = {"last_ok": {"at": "2026-12-21T02:31:00"}, "last": {"at": "2026-12-21T02:31:00", "status": "ok"}}
        self.assertFalse(logsentry.dbb_due(datetime(2026, 12, 21, 9, 0), s, ok))     # 오늘 이미 성공
        fail = {"last_ok": {"at": "2026-12-20T02:31:00"}, "last": {"at": "2026-12-21T02:31:00", "status": "fail", "problem": "pg_dump 실패: x"}}
        self.assertFalse(logsentry.dbb_due(datetime(2026, 12, 21, 3, 0), s, fail))   # 실패 직후
        self.assertTrue(logsentry.dbb_due(datetime(2026, 12, 21, 4, 40), s, fail))   # 2시간 뒤 재시도
        self.assertIn("최근 DB 백업 실패", logsentry.dbb_problem(s, fail, datetime(2026, 12, 21, 3, 0)))
        self.assertIn("시간째", logsentry.dbb_problem(s, fail, datetime(2026, 12, 22, 12, 0)))
        self.assertEqual(logsentry.dbb_problem(s, ok, datetime(2026, 12, 21, 9, 0)), "")
        off, _ = logsentry.dbb_settings(dict(self.cfg, enabled=False))
        self.assertFalse(logsentry.dbb_due(datetime(2026, 12, 21, 9, 0), off, {}))   # 기본 꺼짐
        self.assertEqual(logsentry.dbb_problem(off, fail, datetime(2026, 12, 22)), "")

    def test_backup_files_locked_readonly(self):
        # 백업을 쓴 뒤 '읽기전용'으로 잠가 흔한 랜섬웨어의 덮어쓰기(암호화)를 막는다
        r = self.run_once(datetime(2026, 12, 21, 2, 30))
        self.assertEqual(r["status"], "ok", r)
        self.assertTrue(r["locked"])
        for d in (self.dir, self.off):                        # 이 서버 + 서버 밖 사본 둘 다, 지문 파일까지
            for suffix in ("", ".sha256"):
                p = os.path.join(d, "infoguard-mesdb-20261221-023000.dump" + suffix)
                self.assertFalse(os.stat(p).st_mode & stat.S_IWRITE, p)   # 쓰기 불가 = 잠김
        locked = os.path.join(self.dir, "infoguard-mesdb-20261221-023000.dump")
        with self.assertRaises(PermissionError):              # 잠긴 백업은 덮어쓰기(암호화)가 막힘
            open(locked, "wb").close()

    def test_rotation_deletes_even_locked_backups(self):
        for d in range(1, 6):                                 # 같은 달 5일치, keep=3
            self.run_once(datetime(2026, 12, d, 2, 30))
        names = sorted(f for f in os.listdir(self.dir) if f.endswith(".dump"))
        self.assertLess(len(names), 5)                        # 잠겨 있어도 옛 백업이 회전으로 지워짐
        self.assertNotIn("infoguard-mesdb-20261202-023000.dump", names)
        for n in names:                                       # 남은 것들은 여전히 잠겨 있다
            self.assertFalse(os.stat(os.path.join(self.dir, n)).st_mode & stat.S_IWRITE)

    def test_verify_vault_detects_tamper_and_delete(self):
        self.run_once(datetime(2026, 12, 20, 2, 30))
        self.run_once(datetime(2026, 12, 21, 2, 30))
        v = logsentry.verify_vault(self.dir, "mesdb")         # 정상
        self.assertEqual(v["problems"], [], v)
        self.assertEqual((v["ok"], v["locked"]), (v["checked"], v["checked"]))
        target = os.path.join(self.dir, "infoguard-mesdb-20261221-023000.dump")
        logsentry._set_readonly(target, False)                # 랜섬웨어가 잠금 풀고
        with open(target, "wb") as f:
            f.write(b"ENCRYPTED-BY-RANSOMWARE")               # 내용을 바꿈(암호화 흉내)
        v = logsentry.verify_vault(self.dir, "mesdb")
        self.assertTrue(any("지문 불일치" in p for p in v["problems"]))
        self.assertTrue(any("잠금 풀림" in p for p in v["problems"]))
        self.assertIn("🔴", logsentry.fmt_vault_msg([v]))
        os.remove(target)                                     # 통째 삭제(지문만 남음)
        v = logsentry.verify_vault(self.dir, "mesdb")
        self.assertTrue(any("사라짐" in p for p in v["problems"]))

    def test_lock_can_be_disabled(self):
        r = self.run_once(datetime(2026, 12, 21, 2, 30), lock_readonly=False)
        self.assertEqual(r["status"], "ok")
        self.assertFalse(r["locked"])
        p = os.path.join(self.dir, "infoguard-mesdb-20261221-023000.dump")
        self.assertTrue(os.stat(p).st_mode & stat.S_IWRITE)   # 쓰기 가능(안 잠금)
        v = logsentry.verify_vault(self.dir, "mesdb")
        self.assertTrue(any("잠금 풀림" in x for x in v["problems"]))   # 금고 점검이 '안 잠김'을 경고

if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestDefender(unittest.TestCase):
    """[M1] Defender 경보 → 알림. 진짜 wevtutil 대신 가짜 실행기로 기록 모양을 고정한다."""
    NS = "http://schemas.microsoft.com/win/2004/08/events/event"

    def ev(self, rid, eid, data=None, t="2026-12-25T12:03:45.4067963Z"):
        d = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in (data or {}).items())
        return (f"<Event xmlns='{self.NS}'><System><EventID>{eid}</EventID>"
                f"<TimeCreated SystemTime='{t}'/><EventRecordID>{rid}</EventRecordID>"
                f"<Computer>PC-01</Computer></System><EventData>{d}</EventData></Event>")

    def runner(self, latest="", query=""):
        calls = []

        def run(args, timeout=30):
            calls.append(args)
            q = next((x for x in args if x.startswith("/q:")), "")
            return 0, (query if q else latest), ""
        run.calls = calls
        return run

    def test_parse_and_describe_detection(self):
        evs = logsentry.parse_def_events(self.ev(10, 1116, {
            "Threat Name": "Virus:DOS/EICAR_Test_File", "Path": "file:_C:\\Users\\a\\견적서.pdf.com",
            "Process Name": "C:\\Windows\\explorer.exe"}))
        self.assertEqual((evs[0]["rid"], evs[0]["id"]), (10, 1116))
        level, line = logsentry.def_describe(evs[0])
        self.assertEqual(level, "alert")
        self.assertIn("EICAR", line)
        self.assertIn("C:\\Users\\a\\견적서.pdf.com", line)     # 'file:_' 앞머리 떼짐
        self.assertIn("explorer.exe", line)

    def test_asr_rule_named(self):
        ev = logsentry.parse_def_events(self.ev(11, 1121, {
            "ID": "BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550", "Process Name": "C:\\x\\OUTLOOK.EXE",
            "Path": "C:\\x\\a.exe"}))[0]
        self.assertIn("메일·웹메일의 실행 파일 차단", logsentry.def_describe(ev)[1])

    def test_first_run_only_bookmarks(self):
        r = self.runner(latest=self.ev(500, 1000))
        alerts, digest, st = logsentry.def_poll({}, r)
        self.assertEqual((alerts, digest, st["bookmark"]), ([], [], 500))   # 옛 기록은 안 쏟아냄

    def test_new_alert_after_bookmark(self):
        r = self.runner(query=self.ev(501, 1116, {"Threat Name": "Trojan:X"}) + self.ev(502, 1117, {
            "Threat Name": "Trojan:X", "Action Name": "격리"}))
        alerts, _, st = logsentry.def_poll({"bookmark": 500}, r)
        self.assertEqual(len(alerts), 2)
        self.assertIn("조치 격리", alerts[1])
        self.assertEqual(st["bookmark"], 502)
        self.assertIn("EventRecordID>500", next(x for x in r.calls[0] if x.startswith("/q:")))

    def test_audit_goes_to_daily_digest(self):
        r = self.runner(query=self.ev(601, 1122, {"ID": "x", "Process Name": "WINWORD.EXE"}))
        now = datetime(2026, 12, 25, 9, 0)
        alerts, digest, st = logsentry.def_poll({"bookmark": 600, "last_digest": "2026-12-25T08:00:00"}, r, now=now)
        self.assertEqual((alerts, digest), ([], []))                 # 1시간밖에 안 지남 → 모아만 둠
        self.assertEqual(len(st["pending_watch"]), 1)
        r2 = self.runner(query="")
        _, digest, st = logsentry.def_poll(st, r2, now=now + timedelta(hours=24))
        self.assertEqual(len(digest), 1)
        self.assertEqual(st["pending_watch"], [])
        self.assertIn("🟠", logsentry.fmt_def_msg(digest, digest=True))

    def test_realtime_off_then_on(self):
        r = self.runner(query=self.ev(701, 5001))
        alerts, _, st = logsentry.def_poll({"bookmark": 700}, r)
        self.assertIn("실시간 보호가 꺼짐", alerts[0])
        self.assertIn("꺼져 있음", logsentry.def_problem(st))        # 신호등에 계속
        r2 = self.runner(query=self.ev(702, 5000))
        alerts, _, st = logsentry.def_poll(st, r2)
        self.assertTrue(alerts[0].startswith("🟢"))
        self.assertEqual(logsentry.def_problem(st), "")

    def test_read_error_shows_on_signal(self):
        def bad(args, timeout=30):
            return 5, "", "액세스가 거부되었습니다."
        _, _, st = logsentry.def_poll({"bookmark": 1}, bad)
        self.assertIn("못 읽음", logsentry.def_problem(st))
        self.assertEqual(st["bookmark"], 1)                          # 실패하면 책갈피 그대로(다음에 다시)

    def test_decode_cp949(self):
        self.assertEqual(logsentry._def_decode("실시간".encode("cp949")), "실시간")

    def test_check_once_sends_and_saves(self):
        with tempfile.TemporaryDirectory() as d:
            logsentry.save_def_state(d, {"bookmark": 800, "last_digest": "2026-12-25T08:00:00"})
            sent = []
            s, _ = logsentry.def_settings({"state_dir": d})
            r = self.runner(query=self.ev(801, 1116, {"Threat Name": "Virus:DOS/EICAR_Test_File"}))
            alerts, _, _ = logsentry.def_check_once(s, r, send=sent.append)
            self.assertEqual(len(alerts), 1)
            self.assertIn("PC 보안 경보 1건", sent[0])
            self.assertIn("랜선을 뽑고", sent[0])
            self.assertEqual(logsentry.load_def_state(d)["bookmark"], 801)


class TestRansomWatch(unittest.TestCase):
    """[R1~R3] 랜섬웨어 감시 — 임시 폴더에 진짜 파일을 만들고 지우며 '암호화되는 모양'을 흉내 낸다."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.work = os.path.join(self.root, "공유")
        self.bk = os.path.join(self.root, "backups")
        self.state = os.path.join(self.root, "state")
        for d in (self.work, self.bk, self.state):
            os.makedirs(d)
        self.sent = []

    def tearDown(self):
        self.tmp.cleanup()

    def put(self, folder, name, body=b"x"):
        p = os.path.join(folder, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(body)
        return p

    def watch(self, **over):
        raw = dict(enabled=True, watch_dirs=[self.work], backup_dirs=[self.bk], state_dir=self.state,
                   cooldown_minutes=0)
        raw.update(over)
        s, errs = logsentry.rw_settings(raw)
        self.assertEqual(errs, [])
        return logsentry.RansomWatch(s, send=self.sent.append)

    def test_settings_need_folders(self):
        _s, errs = logsentry.rw_settings({"enabled": True})
        self.assertTrue(any("비어 있음" in e for e in errs))
        _s, errs = logsentry.rw_settings({"enabled": True, "watch_dirs": "C:/x", "every_seconds": "빨리"})
        self.assertTrue(any("every_seconds" in e for e in errs))

    def test_first_tick_plants_canaries_and_stays_quiet(self):
        self.put(self.work, "보고서.xlsx")
        w = self.watch()
        items, prob = w.tick()
        self.assertEqual((items, prob, self.sent), ([], "", []))
        for d in (self.work, self.bk):
            for n in logsentry.RW_CANARY_NAMES:
                self.assertTrue(os.path.exists(os.path.join(d, n)))
        self.assertEqual(sorted(logsentry.RW_CANARY_NAMES)[0], logsentry.RW_CANARY_NAMES[0])  # 이름 순 맨 앞

    def test_canary_changed_or_deleted_alerts(self):
        w = self.watch()
        w.tick()
        self.put(self.work, logsentry.RW_CANARY_NAMES[0], b"ENCRYPTED!!")
        os.remove(os.path.join(self.bk, logsentry.RW_CANARY_NAMES[1]))
        items, _ = w.tick()
        kinds = [k for _lv, k, _ln in items]
        self.assertEqual(kinds.count("canary"), 2)
        self.assertIn("랜섬웨어 의심", self.sent[0])
        self.assertIn("랜선을 뽑기", self.sent[0])
        items, _ = w.tick()          # 다시 심었으니 그대로면 조용
        self.assertEqual(items, [])

    def test_encrypt_pattern_appended_ext_and_notes(self):
        for i in range(6):
            self.put(self.work, f"부서{i}/견적서{i}.xlsx")
        w = self.watch(canary=False)
        w.tick()
        for i in range(6):           # 암호화: 원본 지우고 '원래이름.xlsx.k3y9' 생성 + 폴더마다 안내문
            os.remove(os.path.join(self.work, f"부서{i}/견적서{i}.xlsx"))
            self.put(self.work, f"부서{i}/견적서{i}.xlsx.k3y9", b"\x00" * 9)
            self.put(self.work, f"부서{i}/HOW_TO_DECRYPT.txt")
        items, _ = w.tick()
        kinds = {k for _lv, k, _ln in items}
        self.assertEqual(kinds, {"rename", "note"})
        self.assertTrue(all(lv == "alert" for lv, _k, _ln in items))

    def test_known_bad_extension(self):
        w = self.watch(canary=False)
        w.tick()
        for i in range(3):
            self.put(self.work, f"a{i}.docx.locked")
        items, _ = w.tick()
        self.assertEqual([k for _lv, k, _ln in items], ["bad_ext"])

    def test_bulk_copy_alone_is_orange_not_red(self):
        w = self.watch(canary=False, burst_files=20)
        w.tick()
        for i in range(25):          # 평범한 대량 복사(정상 확장자, 안내문 없음)
            self.put(self.work, f"사진/IMG_{i:04}.jpg")
        items, _ = w.tick()
        self.assertEqual([(lv, k) for lv, k, _ln in items], [("watch", "burst")])
        self.assertIn("🟠", self.sent[0])

    def test_normal_edits_are_quiet(self):
        p = self.put(self.work, "회의록.docx", b"v1")
        w = self.watch(canary=False)
        w.tick()
        self.put(self.work, "회의록.docx", b"v2-longer")
        self.put(self.work, "~$회의록.docx")          # Office 임시 파일은 안 셈
        self.put(self.work, "readme.md")               # 안내문 확장자가 아니면 안내문 아님
        os.utime(p, None)
        items, _ = w.tick()
        self.assertEqual(items, [])

    def test_backup_guard_human_backup_deleted_and_modified(self):
        old = time.time() - 3600
        h = self.put(self.bk, "mesdb-before-deploy.dump", b"PGDMP" + b"1" * 50)
        a1 = self.put(self.bk, "infoguard-mesdb-20261201-0230.dump", b"PGDMP" + b"2" * 50)
        a2 = self.put(self.bk, "infoguard-mesdb-20261202-0230.dump", b"PGDMP" + b"3" * 50)
        for p in (h, a1, a2):
            os.utime(p, (old, old))
        w = self.watch(canary=False, watch_dirs=[])
        w.tick()
        os.remove(a1)                # 자동 백업 1개 정리 = 정상
        items, _ = w.tick()
        self.assertEqual(items, [])
        os.remove(h)                 # 사람이 만든 백업 삭제 = 신호
        self.put(self.bk, "infoguard-mesdb-20261202-0230.dump", b"garbage")   # 오래된 백업 내용 바뀜
        items, _ = w.tick()
        self.assertEqual(sorted(k for _lv, k, _ln in items), ["bk_del", "bk_mod"])

    def test_backup_new_file_still_writing_is_not_modified(self):
        w = self.watch(canary=False, watch_dirs=[])
        w.tick()
        self.put(self.bk, "infoguard-mesdb-20261230-0230.dump", b"PGDMP")
        w.tick()
        self.put(self.bk, "infoguard-mesdb-20261230-0230.dump", b"PGDMP" + b"9" * 500)   # 막 쓰는 중 커짐
        items, _ = w.tick()
        self.assertEqual(items, [])

    def test_doc_change_inplace_and_rename(self):   # 레드팀: 미끼 건너뛴 제자리암호화·조용한 개명
        s = dict(logsentry.RW_DEFAULTS)
        inplace = {"new": [], "modified": [f"d{i}.xlsx" for i in range(30)], "removed": []}
        self.assertIn("doc_change", [k for _l, k, _d in logsentry.rw_signals(inplace, s)])
        renamed = {"new": [f"{i}.xyz" for i in range(30)], "modified": [],
                   "removed": [f"d{i}.xlsx" for i in range(30)]}   # 완전 개명(랜덤 확장자)
        self.assertIn("doc_change", [k for _l, k, _d in logsentry.rw_signals(renamed, s)])

    def test_doc_change_ignores_new_copies(self):   # 오탐 방지: 새 파일 복사는 안 울림
        s = dict(logsentry.RW_DEFAULTS)
        copyin = {"new": [f"n{i}.pdf" for i in range(40)], "modified": [], "removed": []}
        self.assertNotIn("doc_change", [k for _l, k, _d in logsentry.rw_signals(copyin, s)])

    def test_cooldown_and_missing_folder_problem(self):
        w = self.watch(canary=False, cooldown_minutes=10)
        w.tick()
        for i in range(3):
            self.put(self.work, f"b{i}.txt.lockbit")
        t = datetime.now()
        first, _ = w.tick(now=t)
        for i in range(3, 6):
            self.put(self.work, f"b{i}.txt.lockbit")
        second, _ = w.tick(now=t + timedelta(minutes=2))
        self.assertEqual((len(first), len(second), len(self.sent)), (1, 0, 1))
        s, _e = logsentry.rw_settings(dict(enabled=True, watch_dirs=[os.path.join(self.root, "없는폴더")],
                                            state_dir=self.state))
        _items, prob = logsentry.RansomWatch(s, send=self.sent.append).tick()
        self.assertIn("폴더가 없음", prob)


class TestAttachWatch(unittest.TestCase):
    """[M2] 첨부 검문 — 파일을 '열지 않고' 이름·머리글·압축 속만 보고 변장을 가린다."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.state = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.d, True)
        self.addCleanup(__import__("shutil").rmtree, self.state, True)
        self.sent = []

    def put(self, name, data=b"hello"):
        p = os.path.join(self.d, name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def kinds(self, items):
        return {k for _lv, k, _d in items}

    def test_double_extension_exec(self):
        items = logsentry.m2_inspect(self.put("견적서_2026.pdf.exe", b"MZ\x90\x00"))
        self.assertIn("double_ext", self.kinds(items))
        self.assertTrue(any(lv == "alert" for lv, _k, _d in items))

    def test_mz_body_in_disguised_name(self):
        items = logsentry.m2_inspect(self.put("사진.png", b"MZ\x90\x00rest"))
        self.assertIn("mz", self.kinds(items))

    def test_magic_mismatch_is_watch(self):
        items = logsentry.m2_inspect(self.put("보고서.pdf", b"\x89PNG\r\n\x1a\n"))
        self.assertEqual([lv for lv, _k, _d in items], ["watch"])
        self.assertIn("magic", self.kinds(items))

    def test_clean_pdf_passes(self):
        self.assertEqual(logsentry.m2_inspect(self.put("정상.pdf", b"%PDF-1.5\n")), [])

    def test_rlo_hidden_char(self):
        items = logsentry.m2_inspect(self.put("fdp\u202e.exe", b"x"))
        self.assertIn("rlo", self.kinds(items))

    def test_zip_with_exec_member(self):
        import zipfile
        p = os.path.join(self.d, "자료.zip")
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("안내.pdf", b"%PDF")
            z.writestr("실행해주세요.exe", b"MZ")
        items = logsentry.m2_inspect(p)
        self.assertIn("zip_exec", self.kinds(items))

    def test_watch_first_tick_baseline_then_new_file(self):
        s, errs = logsentry.attach_settings(dict(enabled=True, watch_dirs=[self.d], state_dir=self.state))
        self.assertEqual(errs, [])
        self.put("원래있던.pdf", b"%PDF")
        w = logsentry.AttachWatch(s, send=self.sent.append)
        first, _ = w.tick()                          # 첫 회: 기준만, 조용
        self.assertEqual((first, self.sent), ([], []))
        self.put("견적서.pdf.exe", b"MZ")
        fresh, _ = w.tick()
        self.assertTrue(fresh and self.sent)
        self.assertIn("열지 마세요", self.sent[0])

    def test_cooldown_suppresses_repeat(self):
        s, _ = logsentry.attach_settings(dict(enabled=True, watch_dirs=[self.d],
                                              state_dir=self.state, cooldown_minutes=60))
        w = logsentry.AttachWatch(s, send=self.sent.append)
        w.tick()
        self.put("나쁜.pdf.exe", b"MZ")
        t = datetime(2026, 12, 30, 10, 0)
        first, _ = w.tick(now=t)
        # 같은 파일 그대로 — seen 에 들어가 두 번째 tick 에선 '새 파일' 아님
        second, _ = w.tick(now=t + timedelta(minutes=1))
        self.assertEqual((len(first), len(second)), (1, 0))

    def test_settings_reject_bad(self):
        _s, errs = logsentry.attach_settings(dict(enabled=True, watch_dirs=[], every_seconds="x"))
        self.assertTrue(any("every_seconds" in e for e in errs))
        self.assertTrue(any("watch_dirs" in e for e in errs))

    def test_macro_office_flagged(self):   # 레드팀: 매크로 오피스는 메일 감염 1순위
        for name in ("급여.xlsm", "보고.docm", "발표.pptm"):
            items = logsentry.m2_inspect(self.put(name, b"PK\x03\x04"))
            self.assertIn("macro", self.kinds(items), name)

    def test_web_and_note_flagged(self):   # 레드팀: HTML 스머글링 · OneNote
        self.assertIn("web", self.kinds(logsentry.m2_inspect(self.put("안내.html", b"<html>"))))
        self.assertIn("web", self.kinds(logsentry.m2_inspect(self.put("그림.svg", b"<svg>"))))
        self.assertIn("note", self.kinds(logsentry.m2_inspect(self.put("메모.one", b"\xe4"))))

    def test_trailing_space_extension_not_bypassed(self):   # 레드팀: 윈도우가 끝 공백을 떼고 실행
        import zipfile
        p = os.path.join(self.d, "첨부.zip")
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("견적서.exe ", b"MZ")      # 끝 공백으로 .exe 를 숨김
        self.assertIn("zip_exec", self.kinds(logsentry.m2_inspect(p)))

    def test_macro_member_in_zip(self):    # 레드팀: 압축 속 매크로 문서
        import zipfile
        p = os.path.join(self.d, "묶음.zip")
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("명세.DOCM", b"PK")
        self.assertIn("zip_macro", self.kinds(logsentry.m2_inspect(p)))

    def test_normal_office_not_flagged(self):   # 오탐 방지: 평범한 문서는 조용
        for name, magic in (("문서.docx", b"PK\x03\x04"), ("표.xlsx", b"PK\x03\x04"),
                            ("자료.csv", b"a,b\n"), ("사진.jpg", b"\xff\xd8\xff")):
            self.assertEqual(logsentry.m2_inspect(self.put(name, magic)), [], name)

    def test_opaque_archive_flagged(self):   # 레드팀: 암호 RAR·7z 는 안을 못 봐 백신을 통째로 피함
        for name in ("청구서.rar", "백업.7z", "자료.tar.gz", "묶음.arj"):
            self.assertIn("archive", self.kinds(logsentry.m2_inspect(self.put(name, b"Rar!"))), name)

    def test_chm_and_office_addin_are_exec(self):   # 레드팀: chm 도움말·xll/wll 오피스 추가기능 = 코드 실행
        for name in ("도움말.chm", "추가기능.xll", "매크로.wll"):
            self.assertIn("exec_ext", self.kinds(logsentry.m2_inspect(self.put(name, b"ITSF"))), name)

    def test_appx_msix_container_flagged(self):   # 레드팀: appx/msix 설치패키지
        for name in ("설치.appx", "앱.msix", "꾸러미.appxbundle"):
            self.assertIn("container", self.kinds(logsentry.m2_inspect(self.put(name, b"PK\x03\x04"))), name)

    def test_nested_archive_in_zip_flagged(self):   # 레드팀: zip 속에 또 다른 압축을 숨겨 검사 회피
        import zipfile
        inner = os.path.join(self.d, "inner.zip")
        with zipfile.ZipFile(inner, "w") as z:
            z.writestr("payload.exe", b"MZ")
        with open(inner, "rb") as f:
            innerb = f.read()
        p = os.path.join(self.d, "택배.zip")
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("inner.zip", innerb)
        self.assertIn("zip_nested", self.kinds(logsentry.m2_inspect(p)))


class TestProcWatch(unittest.TestCase):
    """[M3] 프로세스 감시 — 문서·메일·브라우저가 PowerShell·cmd 를 자식으로 띄우면 경보(보안 로그 4688)."""
    NS = "http://schemas.microsoft.com/win/2004/08/events/event"

    def ev(self, rid, data, t="2026-12-30T10:03:45.0Z"):
        d = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in data.items())
        return (f"<Event xmlns='{self.NS}'><System><EventID>4688</EventID>"
                f"<TimeCreated SystemTime='{t}'/><EventRecordID>{rid}</EventRecordID>"
                f"<Computer>PC-01</Computer></System><EventData>{d}</EventData></Event>")

    def runner(self, latest="", query=""):
        calls = []

        def run(args, timeout=30):
            calls.append(args)
            q = next((x for x in args if x.startswith("/q:")), "")
            cond = q
            return 0, (latest if "/c:1" in " ".join(args) and query == "" else (query if "EventRecordID>" in cond or query else latest)), ""
        run.calls = calls
        return run

    def test_describe_doc_spawns_shell(self):
        ev = logsentry.parse_def_events(self.ev(10, {
            "NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "ParentProcessName": "C:\\Program Files\\Microsoft Office\\WINWORD.EXE",
            "SubjectUserName": "hong", "CommandLine": "powershell -enc ZQBj"}))[0]
        lv, line = logsentry.proc_describe(ev)
        self.assertEqual(lv, "alert")
        self.assertIn("winword.exe", line)
        self.assertIn("powershell.exe", line)
        self.assertIn("hong", line)

    def test_describe_normal_pair_silent(self):
        ev = logsentry.parse_def_events(self.ev(11, {
            "NewProcessName": "C:\\x\\notepad.exe", "ParentProcessName": "C:\\Windows\\explorer.exe"}))[0]
        self.assertEqual(logsentry.proc_describe(ev), ("", ""))

    def test_lolbin_children_caught(self):   # 레드팀: Follina(msdt) · 지속성(schtasks) 등 LOLBin
        for child in ("msdt.exe", "schtasks.exe", "forfiles.exe", "pcalua.exe", "wsl.exe"):
            ev = logsentry.parse_def_events(self.ev(20, {
                "NewProcessName": "C:\\s\\" + child,
                "ParentProcessName": "C:\\o\\WINWORD.EXE"}))[0]
            self.assertEqual(logsentry.proc_describe(ev)[0], "alert", child)

    def test_recovery_destruction_commands(self):   # 레드팀: 섀도/백업 삭제는 부모 무관 탐지
        for child, cmd in (("vssadmin.exe", "vssadmin delete shadows /all /quiet"),
                           ("wbadmin.exe", "wbadmin delete catalog -quiet"),
                           ("bcdedit.exe", "bcdedit /set recoveryenabled no"),
                           ("cipher.exe", "cipher /w:C:")):
            ev = logsentry.parse_def_events(self.ev(30, {
                "NewProcessName": "C:\\W\\" + child,
                "ParentProcessName": "C:\\mal\\ransom.exe", "CommandLine": cmd}))[0]
            self.assertEqual(logsentry.proc_describe(ev)[0], "alert", cmd)

    def test_benign_vss_list_ignored(self):   # 오탐 방지: 섀도 '조회'는 조용
        ev = logsentry.parse_def_events(self.ev(31, {
            "NewProcessName": "C:\\W\\vssadmin.exe",
            "ParentProcessName": "C:\\W\\svchost.exe", "CommandLine": "vssadmin list shadows"}))[0]
        self.assertEqual(logsentry.proc_describe(ev), ("", ""))

    def test_onenote_spawns_shell(self):   # 레드팀: OneNote 첨부(TA577·Qakbot) → 쉘
        ev = logsentry.parse_def_events(self.ev(40, {
            "NewProcessName": "C:\\s\\powershell.exe",
            "ParentProcessName": "C:\\o\\ONENOTE.EXE", "CommandLine": "powershell -enc AAA"}))[0]
        self.assertEqual(logsentry.proc_describe(ev)[0], "alert")

    def test_vss_list_silent_even_under_watched_parent(self):   # 오탐 방지: 감시부모라도 '조회'는 조용(삭제만 경보)
        ev = logsentry.parse_def_events(self.ev(41, {
            "NewProcessName": "C:\\W\\vssadmin.exe",
            "ParentProcessName": "C:\\Windows\\explorer.exe", "CommandLine": "vssadmin list shadows"}))[0]
        self.assertEqual(logsentry.proc_describe(ev), ("", ""))

    def test_fileless_recovery_destruction(self):   # 레드팀: 네이티브 도구 없이 powershell·WMI·fsutil 로 복구 파괴
        for cmd in ("powershell -c Get-WmiObject Win32_Shadowcopy | %{$_.Delete()}",
                    "powershell vssadmin delete shadows /all /quiet",
                    "pwsh -c Get-CimInstance Win32_ShadowCopy | Remove-CimInstance",
                    "cmd /c wbadmin delete catalog -quiet",
                    "fsutil usn deletejournal /d c:"):
            ev = logsentry.parse_def_events(self.ev(50, {   # 감시 부모가 아니어도(svchost) 잡혀야 함
                "NewProcessName": "C:\\s\\powershell.exe",
                "ParentProcessName": "C:\\Windows\\System32\\svchost.exe", "CommandLine": cmd}))[0]
            self.assertEqual(logsentry.proc_describe(ev)[0], "alert", cmd)

    def test_benign_wmi_shadow_list_silent(self):   # 오탐 방지: WMI 로 '조회'만(삭제 동사 없음) 하면 조용
        ev = logsentry.parse_def_events(self.ev(52, {
            "NewProcessName": "C:\\s\\powershell.exe",
            "ParentProcessName": "C:\\W\\svchost.exe",
            "CommandLine": "powershell Get-WmiObject Win32_Shadowcopy | Format-Table"}))[0]
        self.assertEqual(logsentry.proc_describe(ev), ("", ""))

    def test_benign_console_children_ignored(self):   # 오탐 방지: conhost · explorer 는 조용
        for child in ("conhost.exe", "explorer.exe"):
            ev = logsentry.parse_def_events(self.ev(21, {
                "NewProcessName": "C:\\s\\" + child,
                "ParentProcessName": "C:\\o\\WINWORD.EXE"}))[0]
            self.assertEqual(logsentry.proc_describe(ev), ("", ""), child)

    def test_first_run_only_bookmarks(self):
        def run(args, timeout=30):
            return 0, self.ev(500, {"NewProcessName": "x", "ParentProcessName": "y"}), ""
        alerts, st = logsentry.proc_poll({}, run)
        self.assertEqual((alerts, st["bookmark"]), ([], 500))

    def test_alert_after_bookmark(self):
        def run(args, timeout=30):
            return 0, self.ev(501, {
                "NewProcessName": "C:\\s\\cmd.exe", "ParentProcessName": "C:\\o\\OUTLOOK.EXE"}), ""
        alerts, st = logsentry.proc_poll({"bookmark": 500}, run)
        self.assertEqual(len(alerts), 1)
        self.assertIn("outlook.exe", alerts[0])
        self.assertEqual(st["bookmark"], 501)

    def test_read_error_reported(self):
        def bad(args, timeout=30):
            return 5, "", "액세스가 거부되었습니다."
        _alerts, st = logsentry.proc_poll({"bookmark": 1}, bad)
        self.assertIn("못 읽음", logsentry.proc_problem(st))
        self.assertEqual(st["bookmark"], 1)

    def test_check_once_sends_and_saves(self):
        with tempfile.TemporaryDirectory() as d:
            logsentry.save_proc_state(d, {"bookmark": 800})
            sent = []
            s, _ = logsentry.proc_settings({"state_dir": d})

            def run(args, timeout=30):
                return 0, self.ev(801, {
                    "NewProcessName": "C:\\s\\mshta.exe", "ParentProcessName": "C:\\x\\EXCEL.EXE"}), ""
            alerts, _st = logsentry.proc_check_once(s, run, send=sent.append)
            self.assertEqual(len(alerts), 1)
            self.assertIn("수상한 프로그램 실행", sent[0])
            self.assertEqual(logsentry.load_proc_state(d)["bookmark"], 801)


class TestAutoBlock(unittest.TestCase):
    """고신뢰 사고(미끼·비밀경로) 자동 차단 — 무엇을 막고 무엇을 '절대' 안 막는지 고정한다."""

    def setUp(self):
        old = logsentry._TRUSTED_IPS
        logsentry._TRUSTED_IPS = ("203.0.113.9",)
        self.addCleanup(setattr, logsentry, "_TRUSTED_IPS", old)

    def s(self, **kw):
        return logsentry.auto_block_settings(dict({"enabled": True}, **kw))

    def test_settings_normalize_and_drop_unsafe_types(self):
        s = logsentry.auto_block_settings({"enabled": True, "on_types": ["honey", "login", "exposure", "rate"],
                                           "ttl_minutes": -5, "scope": "weird"})
        self.assertEqual(s["on_types"], ["honey", "exposure"])   # login·rate 같은 저신뢰 유형은 버림
        self.assertEqual(s["ttl_minutes"], 0)                    # 음수는 0(수동 해제)
        self.assertEqual(s["scope"], "ip")                       # 모르는 값은 ip
        self.assertFalse(logsentry.auto_block_settings({})["enabled"])   # 기본 꺼짐

    def test_picks_only_configured_high_confidence_types(self):
        incs = [{"ip": "203.0.113.5", "type": "honey"},
                {"ip": "203.0.113.6", "type": "exposure"},
                {"ip": "203.0.113.7", "type": "login"},          # 저신뢰 — 자동 차단 안 함
                {"ip": "203.0.113.8", "type": "attack_ok"}]      # 기본 on_types 엔 없음 → 제외
        picks = logsentry.auto_block_pick(incs, self.s())
        self.assertEqual([p["ip"] for p in picks], ["203.0.113.5", "203.0.113.6"])
        self.assertTrue(all("자동 차단" in p["reason"] for p in picks))

    def test_never_blocks_trusted_private_self_badformat_or_already(self):
        incs = [{"ip": "203.0.113.9", "type": "honey"},   # 신뢰 IP
                {"ip": "192.168.0.5", "type": "honey"},   # 사설(사내)
                {"ip": "127.0.0.1", "type": "honey"},     # 자기자신
                {"ip": "nope", "type": "honey"},          # 형식 오류
                {"ip": "203.0.113.5", "type": "honey"}]   # 이미 막힘
        self.assertEqual(logsentry.auto_block_pick(incs, self.s(), blocked={"203.0.113.5"}), [])

    def test_private_blocked_only_when_skip_private_false(self):
        incs = [{"ip": "192.168.0.5", "type": "honey"}]
        self.assertEqual(logsentry.auto_block_pick(incs, self.s(skip_private=False))[0]["ip"], "192.168.0.5")
        self.assertEqual(logsentry.auto_block_pick(incs, self.s(skip_private=True)), [])

    def test_disabled_or_no_types_picks_nothing(self):
        incs = [{"ip": "203.0.113.5", "type": "honey"}]
        self.assertEqual(logsentry.auto_block_pick(incs, logsentry.auto_block_settings({"enabled": False})), [])
        self.assertEqual(logsentry.auto_block_pick(incs, self.s(on_types=["login"])), [])

    def test_subnet_scope_dedupes_by_24(self):
        incs = [{"ip": "203.0.113.5", "type": "honey"}, {"ip": "203.0.113.6", "type": "honey"}]
        picks = logsentry.auto_block_pick(incs, self.s(scope="subnet"))
        self.assertEqual(len(picks), 1)                   # 같은 /24 는 한 번만
        self.assertEqual(picks[0]["scope"], "subnet")
        self.assertEqual(logsentry.auto_block_pick(incs, self.s(scope="subnet"), blocked={"203.0.113.0/24"}), [])

    def test_end_to_end_from_detected_incidents(self):
        # 실제 탐지 경로: 미끼 주소 접근 로그 → detect_incidents → auto_block_pick 이 그 IP 를 고른다
        old = logsentry._HONEY_PATHS
        logsentry._HONEY_PATHS = ("/admin-trap",)
        self.addCleanup(setattr, logsentry, "_HONEY_PATHS", old)
        e = {"ip": "203.0.113.50", "path": "/admin-trap", "status": 404, "method": "GET",
             "ts": datetime(2026, 12, 31, 10, 0, 0), "ua": "curl/8"}
        incs = logsentry.detect_incidents([e])
        self.assertTrue(any(i["type"] == "honey" for i in incs))
        picks = logsentry.auto_block_pick(incs, self.s())
        self.assertEqual([p["ip"] for p in picks], ["203.0.113.50"])

if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestSelfIntegrity(unittest.TestCase):
    """지킴이 자기 무결성 — 코드 지문이 바뀌면(바꿔치기) 알아챈다."""

    def test_first_ok_changed_then_quiet(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = os.path.join(tmp, "infoguard.py")
            with open(script, "wb") as f:
                f.write(b"print(1)\n")
            base = os.path.join(tmp, "infoguard-self.sha256")
            self.assertEqual(logsentry.self_integrity_check(script, base)[0], "first")   # 기준 처음 기록
            self.assertTrue(os.path.exists(base))
            self.assertEqual(logsentry.self_integrity_check(script, base)[0], "ok")       # 안 바뀜
            with open(script, "wb") as f:
                f.write(b"print(2)\n")                                                    # 코드 변조
            self.assertEqual(logsentry.self_integrity_check(script, base)[0], "changed")  # 바뀜 감지
            self.assertEqual(logsentry.self_integrity_check(script, base)[0], "ok")       # 갱신 뒤 다시 조용
            logsentry._set_readonly(base, False)                                          # 뒷정리(기준 파일 잠금 해제)

    def test_missing_script_is_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(logsentry.self_integrity_check(os.path.join(tmp, "none.py"),
                                                            os.path.join(tmp, "b.sha256"))[0], "error")


class TestAttachQuarantine(unittest.TestCase):
    """🔴 위험 첨부 자동 격리 — 삭제가 아니라 잠긴 격리함으로 '이동'."""

    def test_alert_file_moved_and_locked(self):
        with tempfile.TemporaryDirectory() as tmp:
            watch = os.path.join(tmp, "dl"); os.makedirs(watch)
            qdir = os.path.join(tmp, "q")
            s, errs = logsentry.attach_settings({"enabled": True, "watch_dirs": [watch],
                                                 "quarantine": True, "quarantine_dir": qdir, "state_dir": tmp})
            self.assertEqual(errs, [])
            aw = logsentry.AttachWatch(s, send=lambda t: None)
            aw.tick()                                                 # 기준선(빈 폴더)
            bad = os.path.join(watch, "견적서.pdf.exe")
            with open(bad, "wb") as f:
                f.write(b"MZ\x90\x00")                                # 문서로 위장한 실행파일(🔴)
            fresh, _ = aw.tick()
            self.assertFalse(os.path.exists(bad))                     # 원본 폴더에서 사라짐
            moved = os.path.join(qdir, "견적서.pdf.exe")
            self.assertTrue(os.path.exists(moved))                    # 격리함으로 이동(삭제 아님)
            self.assertFalse(os.stat(moved).st_mode & stat.S_IWRITE)  # 잠김(읽기전용)
            self.assertTrue(any(k == "quarantine" for _l, k, _d in fresh))
            logsentry._set_readonly(moved, False)                     # 뒷정리

    def test_quarantine_dir_same_as_watch_is_error(self):
        _s, errs = logsentry.attach_settings({"enabled": True, "watch_dirs": ["C:/dl"],
                                              "quarantine": True, "quarantine_dir": "C:/dl", "state_dir": "C:/st"})
        self.assertTrue(any("quarantine_dir" in e for e in errs))

    def test_off_by_default_leaves_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            watch = os.path.join(tmp, "dl"); os.makedirs(watch)
            s, _ = logsentry.attach_settings({"enabled": True, "watch_dirs": [watch], "state_dir": tmp})
            self.assertFalse(s["quarantine"])                         # 기본 꺼짐
            aw = logsentry.AttachWatch(s, send=lambda t: None)
            aw.tick()
            bad = os.path.join(watch, "x.pdf.exe")
            with open(bad, "wb") as f:
                f.write(b"MZ\x90\x00")
            aw.tick()
            self.assertTrue(os.path.exists(bad))                      # 안 켰으면 파일 그대로(경보만)


class TestProcStop(unittest.TestCase):
    """수상한 프로세스 멈추기(일시정지/종료) — 기본은 경보만, 켜면 PID 를 멈춘다."""
    NS = "http://schemas.microsoft.com/win/2004/08/events/event"

    def ev4688(self, rid, data):
        d = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in data.items())
        return (f"<Event xmlns='{self.NS}'><System><EventID>4688</EventID>"
                f"<TimeCreated SystemTime='2026-12-31T10:00:00.0Z'/><EventRecordID>{rid}</EventRecordID>"
                f"<Computer>PC</Computer></System><EventData>{d}</EventData></Event>")

    def test_pid_parse_hex_and_dec(self):
        self.assertEqual(logsentry._proc_pid({"data": {"NewProcessId": "0x1a2c"}}), 0x1a2c)
        self.assertEqual(logsentry._proc_pid({"data": {"NewProcessId": "4660"}}), 4660)
        self.assertIsNone(logsentry._proc_pid({"data": {}}))

    def test_oncatch_normalize(self):
        self.assertEqual(logsentry.proc_settings({"on_catch": "suspend"})[0]["on_catch"], "suspend")
        self.assertEqual(logsentry.proc_settings({"on_catch": "nuke"})[0]["on_catch"], "alert")   # 모르는 값→경보만
        self.assertEqual(logsentry.proc_settings({})[0]["on_catch"], "alert")                     # 기본 경보만

    def test_responder_none_when_alert_only(self):
        s, _ = logsentry.proc_settings({"on_catch": "alert"})
        self.assertIsNone(logsentry._make_proc_responder(s))

    def test_responder_stops_pid_and_annotates(self):
        s, _ = logsentry.proc_settings({"on_catch": "suspend"})
        calls = []
        def fake_stop(pid, mode):
            calls.append((pid, mode)); return True, "일시정지함"
        resp = logsentry._make_proc_responder(s, stop=fake_stop)
        note = resp({"data": {"NewProcessId": "0x10"}})
        self.assertEqual(calls, [(16, "suspend")])
        self.assertIn("일시정지함", note)

    def test_proc_poll_appends_stop_note_to_alert(self):
        # 파괴 명령(섀도 삭제) 4688 → alert → responder 가 '종료함'을 줄 뒤에 붙인다
        xml = self.ev4688(900, {"NewProcessName": "C:\\Windows\\System32\\vssadmin.exe",
                                "ParentProcessName": "C:\\x\\cmd.exe", "NewProcessId": "0x20",
                                "CommandLine": "vssadmin delete shadows /all /quiet"})
        def runner(args, timeout=30):
            return 0, xml, ""
        stopped = []
        def responder(evx):
            stopped.append(logsentry._proc_pid(evx)); return "⛔ 종료함"
        alerts, _st = logsentry.proc_poll({"bookmark": 1}, runner, responder=responder)
        self.assertEqual(len(alerts), 1)
        self.assertIn("섀도 복사본 삭제", alerts[0])
        self.assertIn("종료함", alerts[0])
        self.assertEqual(stopped, [0x20])

if __name__ == "__main__":
    unittest.main(verbosity=2)
