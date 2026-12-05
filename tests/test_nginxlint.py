import contextlib
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from nginxlint.cli import main
from nginxlint.parser import ParseError, parse
from nginxlint.rules import check_text

SAMPLES = ROOT / "samples"


def ids(text):
    return [f.rule_id for f in check_text(text)]


def wrap(body, http_extra="server_tokens off; client_max_body_size 1m;"):
    return f"http {{ {http_extra} {body} }}"


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class TestParser(unittest.TestCase):
    def test_blocks_and_directives(self):
        root = parse("http { server { listen 80; # 주석\n server_name a.test; } }")
        server = next(n for n in root.walk() if n.name == "server")
        self.assertEqual(server.direct("listen")[0].args, ["80"])
        self.assertEqual(server.direct("server_name")[0].line, 2)

    # 따옴표 안 문자는 지시문과 블록을 나누는 구분자가 아니다. 토큰화에서 문맥을 놓치면 올바른 설정도 깨진다.
    def test_quoted_value_keeps_semicolon_and_braces(self):
        root = parse('add_header X "a;b{c}";')
        self.assertEqual(root.children[0].args, ["X", "a;b{c}"])

    def test_errors(self):
        for bad in ["http { listen 80", "listen 80; }", "http { listen 80 }", 'a "x;']:
            with self.assertRaises(ParseError, msg=bad):
                parse(bad)

    def test_parse_error_becomes_ng000(self):
        fs = check_text("http { listen 80")
        self.assertEqual([f.rule_id for f in fs], ["NG000"])
        self.assertEqual(fs[0].severity, "HIGH")


class TestRules(unittest.TestCase):
    def test_ng001(self):
        self.assertIn("NG001", ids(wrap("", "server_tokens on; client_max_body_size 1m;")))
        self.assertIn("NG001", ids(wrap("", "client_max_body_size 1m;")))  # 미지정 LOW
        self.assertNotIn("NG001", ids(wrap("")))

    def test_ng002(self):
        bad = wrap("server { add_header Access-Control-Allow-Origin *; }")
        good = wrap("server { add_header Access-Control-Allow-Origin https://a.test; }")
        self.assertIn("NG002", ids(bad))
        self.assertNotIn("NG002", ids(good))

    def test_ng003(self):
        self.assertIn("NG003", ids(wrap("server { ssl_protocols TLSv1 TLSv1.2; }")))
        self.assertIn("NG003", ids(wrap("server { ssl_protocols TLSv1.1; }")))
        self.assertNotIn("NG003", ids(wrap("server { ssl_protocols TLSv1.2 TLSv1.3; }")))

    def test_ng004(self):
        tls = "server { listen 443 ssl; server_name a.test; }"
        plain = "server { listen 80; server_name a.test; }"
        redir = "server { listen 80; server_name a.test; return 301 https://$host$request_uri; }"
        self.assertIn("NG004", ids(wrap(plain + tls)))
        self.assertNotIn("NG004", ids(wrap(redir + tls)))
        self.assertNotIn("NG004", ids(wrap(plain)))  # TLS 쌍이 없으면 지적하지 않음

    def test_ng005(self):
        sev = lambda t: [f.severity for f in check_text(t) if f.rule_id == "NG005"]
        self.assertEqual(sev(wrap("", "server_tokens off; client_max_body_size 0;")), ["MEDIUM"])
        self.assertEqual(sev(wrap("", "server_tokens off; client_max_body_size 2g;")), ["MEDIUM"])
        self.assertEqual(sev(wrap("", "server_tokens off; client_max_body_size 100m;")), [])
        self.assertEqual(sev(wrap("", "server_tokens off;")), ["LOW"])

    def test_ng006(self):
        loc = lambda p, u: wrap(f"server {{ location {p} {{ proxy_pass {u}; }} }}")
        self.assertIn("NG006", ids(loc("/api", "http://b.test/")))
        self.assertIn("NG006", ids(loc("/v1/", "http://b.test/v1")))
        self.assertNotIn("NG006", ids(loc("/ok/", "http://b.test/ok/")))
        self.assertNotIn("NG006", ids(loc("/p/", "http://b.test")))
        self.assertNotIn("NG006", ids(loc("~ ^/re/", "http://b.test/")))
        self.assertNotIn("NG006", ids(loc("/d/", "http://$h/x")))

    def test_ng007(self):
        loc = lambda p, a: wrap(f"server {{ location {p} {{ alias {a}; }} }}")
        self.assertIn("NG007", ids(loc("/img", "/data/img/")))
        self.assertIn("NG007", ids(loc("/img/", "/data/img")))
        self.assertNotIn("NG007", ids(loc("/img/", "/data/img/")))

    def test_ng008(self):
        bad = wrap("server { location /x { if ($a) { set $b 1; } } }")
        ok = wrap("server { location /x { if ($a) { return 403; } } }")
        server_level = wrap("server { if ($a) { set $b 1; } }")
        self.assertIn("NG008", ids(bad))
        self.assertNotIn("NG008", ids(ok))
        self.assertNotIn("NG008", ids(server_level))

    def test_ng009(self):
        dup = wrap("server { listen 80; server_name a.test; } server { listen 80; server_name a.test; }")
        other_port = wrap("server { listen 80; server_name a.test; } server { listen 81; server_name a.test; }")
        self.assertIn("NG009", ids(dup))
        self.assertNotIn("NG009", ids(other_port))

    def test_ng009_many_servers_reports_only_the_duplicate(self):
        servers = " ".join(
            f"server {{ listen 80; server_name h{i}.test; }}" for i in range(200)
        )
        servers += " server { listen 80; server_name h7.test; }"
        fs = [f for f in check_text(wrap(servers)) if f.rule_id == "NG009"]
        self.assertEqual(len(fs), 1)
        self.assertIn("h7.test", fs[0].message)

    def test_ng010_include_info(self):
        fs = [f for f in check_text("include mime.types;") if f.rule_id == "NG010"]
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0].severity, "INFO")


class TestSamples(unittest.TestCase):
    def counts(self, name):
        fs = check_text((SAMPLES / name).read_text(encoding="utf-8"))
        by = {}
        for f in fs:
            by[f.severity] = by.get(f.severity, 0) + 1
        return len(fs), by, {f.rule_id for f in fs}

    def test_good_has_no_findings(self):
        self.assertEqual(self.counts("good.conf")[0], 0)

    def test_bad_counts(self):
        total, by, rule_ids = self.counts("bad.conf")
        self.assertEqual(total, 9)
        self.assertEqual(by, {"HIGH": 2, "MEDIUM": 6, "INFO": 1})
        self.assertEqual(
            rule_ids,
            {"NG001", "NG002", "NG003", "NG004", "NG005", "NG007", "NG008", "NG009", "NG010"},
        )

    def test_proxy_slash_counts(self):
        total, by, rule_ids = self.counts("proxy_slash.conf")
        self.assertEqual((total, rule_ids), (2, {"NG006"}))


class TestCli(unittest.TestCase):
    def test_json_schema_keys(self):
        code, out, _ = run_cli("check", str(SAMPLES / "bad.conf"), "--format", "json")
        self.assertEqual(code, 0)
        d = json.loads(out)
        self.assertEqual(set(d), {"tool", "version", "summary", "files", "findings"})
        self.assertEqual(set(d["summary"]), {"files", "total", "by_severity"})
        self.assertEqual(set(d["summary"]["by_severity"]), {"HIGH", "MEDIUM", "LOW", "INFO"})
        self.assertEqual(set(d["findings"][0]), {"rule_id", "severity", "file", "line", "message", "hint"})
        self.assertEqual(d["summary"]["total"], len(d["findings"]))

    def test_markdown_output(self):
        code, out, _ = run_cli("check", str(SAMPLES / "bad.conf"))
        self.assertEqual(code, 0)
        self.assertIn("# NginxLint 리포트", out)
        self.assertIn("NG003", out)

    def test_fail_on_exit_codes(self):
        bad, good = str(SAMPLES / "bad.conf"), str(SAMPLES / "good.conf")
        self.assertEqual(run_cli("check", bad, "--fail-on", "high")[0], 1)
        self.assertEqual(run_cli("check", good, "--fail-on", "info")[0], 0)
        # bad.conf에는 INFO 1건뿐인 파일이 아니므로 info 기준도 실패
        self.assertEqual(run_cli("check", bad, "--fail-on", "info")[0], 1)

    def test_info_only_does_not_fail_on_low(self):
        p = SAMPLES.parent / "tests" / "_info_only.conf"
        p.write_text("http { server_tokens off; client_max_body_size 1m; include a.conf; }", encoding="utf-8")
        try:
            self.assertEqual(run_cli("check", str(p), "--fail-on", "low")[0], 0)
            self.assertEqual(run_cli("check", str(p), "--fail-on", "info")[0], 1)
        finally:
            p.unlink()

    def test_unreadable_file_is_exit_2(self):
        code, _, err = run_cli("check", str(SAMPLES / "없는파일.conf"))
        self.assertEqual(code, 2)
        self.assertIn("읽기 실패", err)

    def test_multiple_files(self):
        code, out, _ = run_cli(
            "check", str(SAMPLES / "good.conf"), str(SAMPLES / "proxy_slash.conf"), "--format", "json"
        )
        d = json.loads(out)
        self.assertEqual(d["summary"]["files"], 2)
        self.assertEqual(d["summary"]["total"], 2)


if __name__ == "__main__":
    unittest.main()
