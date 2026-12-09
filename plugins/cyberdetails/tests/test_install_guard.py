"""Install guard tests: no network (a loopback stub stands in for the API)."""
import json
import os
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

HOOK = Path(__file__).resolve().parents[1] / "hooks" / "install_guard.py"
sys.path.insert(0, str(HOOK.parent))
import install_guard as g  # noqa: E402


def targets(command):
    found, skipped, seen = g.install_targets(command)
    return found, [(e, n) for e, n, _ in skipped], seen


class ParseTests(unittest.TestCase):
    def test_exact_versions_per_ecosystem(self):
        cases = {
            "npm install lodash@4.17.20": [("npm", "lodash", "4.17.20")],
            "pnpm add @types/node@20.1.0 -D": [("npm", "@types/node", "20.1.0")],
            "yarn global add left-pad@v1.3.0": [("npm", "left-pad", "1.3.0")],
            "bun add zod@3.22.4": [("npm", "zod", "3.22.4")],
            "pip install requests==2.19.0": [("PyPI", "requests", "2.19.0")],
            "python3 -m pip install -U 'requests[socks]==2.19.0'": [("PyPI", "requests", "2.19.0")],
            "uv pip install urllib3===1.26.4": [("PyPI", "urllib3", "1.26.4")],
            "uv add django==4.2.0": [("PyPI", "django", "4.2.0")],
            "go get golang.org/x/net@v0.17.0": [("Go", "golang.org/x/net", "v0.17.0")],
            "cargo install ripgrep --version 13.0.0": [("crates.io", "ripgrep", "13.0.0")],
            "cargo add serde@=1.0.100": [("crates.io", "serde", "1.0.100")],
            "gem install rails -v 6.1.0": [("RubyGems", "rails", "6.1.0")],
            "gem install rack:2.2.3": [("RubyGems", "rack", "2.2.3")],
            "composer require monolog/monolog:2.9.1": [("Packagist", "monolog/monolog", "2.9.1")],
            "composer require guzzlehttp/guzzle 7.4.0": [("Packagist", "guzzlehttp/guzzle", "7.4.0")],
            # running a package downloads it too
            "npx create-react-app@5.0.1 my-app": [("npm", "create-react-app", "5.0.1")],
            "npx -y -p typescript@5.0.4 tsc --version": [("npm", "typescript", "5.0.4")],
            "npm exec --package=cowsay@1.5.0 -- cowsay hi": [("npm", "cowsay", "1.5.0")],
            "npm exec -- cowsay@1.5.0 hi": [("npm", "cowsay", "1.5.0")],
            "pnpm dlx degit@2.8.4 user/repo": [("npm", "degit", "2.8.4")],
            "bunx prettier@3.0.0 --check .": [("npm", "prettier", "3.0.0")],
            "uvx ruff@0.4.4 check": [("PyPI", "ruff", "0.4.4")],
            "uvx --from 'httpie==3.2.1' http GET x": [("PyPI", "httpie", "3.2.1")],
            "pipx run black==23.1.0 .": [("PyPI", "black", "23.1.0")],
            "uv tool install ruff==0.4.4": [("PyPI", "ruff", "0.4.4")],
        }
        for command, want in cases.items():
            with self.subTest(command=command):
                found, _, seen = targets(command)
                self.assertTrue(seen)
                self.assertEqual(found, want)

    def test_ranges_and_tags_are_not_checked_but_reported(self):
        for command, want in {
            "npm install express": ("npm", "express"),
            "npm i lodash@^4.17.0": ("npm", "lodash"),
            "npm i lodash@latest": ("npm", "lodash"),
            "npm i lodash@4.17": ("npm", "lodash"),
            "pip install 'requests>=2'": ("PyPI", "requests"),
            "pip install django==4.*": ("PyPI", "django"),
            "go get golang.org/x/net@latest": ("Go", "golang.org/x/net"),
            "cargo add serde@1.0.100": ("crates.io", "serde"),  # caret requirement
            "gem install rails -v '~> 6.1'": ("RubyGems", "rails"),
            "composer require monolog/monolog:^2.0": ("Packagist", "monolog/monolog"),
            "npx create-react-app my-app": ("npm", "create-react-app"),
            "uvx ruff check": ("PyPI", "ruff"),
        }.items():
            with self.subTest(command=command):
                found, skipped, seen = targets(command)
                self.assertTrue(seen)
                self.assertEqual(found, [])
                self.assertIn(want, skipped)

    def test_paths_urls_and_flag_values_are_not_packages(self):
        for command in ("npm install ./local-pkg", "npm i https://example.com/x.tgz", "npm i git+ssh://h/r.git",
                        "npm install --prefix ./dir", "npm i github:user/repo", "pip install .",
                        "pip install -e ./src", "pip install ./dist/x-1.0-py3-none-any.whl",
                        "pip install --index-url https://pypi.example/simple"):
            with self.subTest(command=command):
                found, skipped, seen = targets(command)
                self.assertTrue(seen)
                self.assertEqual((found, skipped), ([], []))

    def test_requirements_file_is_reported_not_read(self):
        found, skipped, _ = targets("pip install -r requirements.txt")
        self.assertEqual(found, [])
        self.assertEqual(skipped, [("PyPI", "requirements.txt")])

    def test_compound_commands_prefixes_and_redirects(self):
        found, _, _ = targets("cd app && sudo -u ci env CI=1 npm install a@1.0.0 2>/dev/null; "
                              "FOO=bar pip3 install b==2.0.0 | tee log\nyarn add c@3.0.0")
        self.assertEqual(found, [("npm", "a", "1.0.0"), ("PyPI", "b", "2.0.0"), ("npm", "c", "3.0.0")])

    def test_redirect_targets_are_not_packages(self):
        found, skipped, _ = targets("npm i a@1.0.0 >out.txt 2>> b@2.0.0")
        self.assertEqual((found, skipped), ([("npm", "a", "1.0.0")], []))

    def test_other_commands_are_ignored(self):
        for command in ("ls -la", "npm test", "npm run build", "pip list", "go build ./...",
                        "echo npm install lodash@4.17.20", "git commit -m 'pip install x==1'"):
            with self.subTest(command=command):
                self.assertFalse(targets(command)[2])

    def test_unparseable_command_is_reported(self):
        found, skipped, seen = targets("npm install 'lodash@4.17.20")
        self.assertTrue(seen)
        self.assertEqual(found, [])
        self.assertEqual(skipped, [("", "the command")])


def row(name, version, **kw):
    return {"ecosystem": "npm", "name": name, "version": version, "status": "vulnerable",
            "findings": [], "findings_total": 0, "upgrade_to": None, "remove": False, "unfixed": 0, **kw}


def finding(cve, urgency, blocked):
    return {"id": "GHSA-xxxx-yyyy-zzzz", "cves": [cve], "urgency": urgency, "blocked": blocked,
            "path": f"/cve/{cve}"}


class DecisionTests(unittest.TestCase):
    def decide(self, command, packages=None, error=None):
        def fake(base, pkgs):
            if error:
                raise g.CheckError(error)
            return {"packages": packages}
        with mock.patch.object(g, "query", side_effect=fake) as q, \
                mock.patch.dict(os.environ, {"CD_API_URL": ""}, clear=False):
            out = g.decide(command)
        return out, q

    def test_known_exploited_is_denied_with_fix(self):
        out, _ = self.decide("npm install lodash@4.17.20", [row(
            "lodash", "4.17.20", findings=[finding("CVE-2021-23337", "known_exploited", True)],
            findings_total=1, upgrade_to="4.17.21")])
        h = out["hookSpecificOutput"]
        self.assertEqual(h["permissionDecision"], "deny")
        self.assertIn("lodash@4.17.20 (npm): known exploited CVE-2021-23337 (1 finding in total)", h["permissionDecisionReason"])
        self.assertIn("Use 4.17.21 or later", h["permissionDecisionReason"])
        self.assertIn("https://cyberdetails.org/cve/CVE-2021-23337", h["permissionDecisionReason"])

    def test_compromised_release_is_denied_with_clean_version(self):
        f = {"id": "GHSA-pjwm-rvh2-c87w", "cves": ["CVE-2021-4229"], "urgency": "malicious_package",
             "blocked": True, "path": "/cve/CVE-2021-4229"}
        out, _ = self.decide("npm i ua-parser-js@0.7.29", [row("ua-parser-js", "0.7.29", findings=[f],
                                                            findings_total=1, upgrade_to="0.7.30")])
        reason = out["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("ua-parser-js@0.7.29 (npm): compromised release (shipped malware) CVE-2021-4229", reason)
        self.assertIn("Use 0.7.30 or later", reason)
        self.assertNotIn("Remove it", reason)

    def test_malicious_package_is_denied(self):
        out, _ = self.decide("npm i evil@1.0.0", [row(
            "evil", "1.0.0", remove=True, findings=[finding("CVE-2024-0001", "malicious_package", True)])])
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("known malicious package", out["hookSpecificOutput"]["permissionDecisionReason"])
        self.assertIn("Remove it", out["hookSpecificOutput"]["permissionDecisionReason"])

    def test_high_asks_the_user(self):
        out, _ = self.decide("npm i a@1.0.0", [row("a", "1.0.0", findings_total=2, findings=[
            finding("CVE-2020-3003", "standard", False), finding("CVE-2020-1001", "high", False)])])
        h = out["hookSpecificOutput"]
        self.assertEqual(h["permissionDecision"], "ask")
        self.assertIn("a@1.0.0 (npm): high risk CVE-2020-1001 (2 findings in total)", h["permissionDecisionReason"])

    def test_blocked_reason_names_the_exploited_cve_first(self):
        out, _ = self.decide("npm i a@1.0.0", [row("a", "1.0.0", findings_total=2, findings=[
            finding("CVE-2020-9009", "standard", False), finding("CVE-2021-44228", "known_exploited", True)])])
        reason = out["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertIn("known exploited CVE-2021-44228 (2 findings in total)", reason)
        self.assertNotIn("CVE-2020-9009", reason)

    def test_standard_and_clean_stay_silent(self):
        out, _ = self.decide("npm i a@1.0.0 b@2.0.0", [
            row("a", "1.0.0", findings=[finding("CVE-2020-2", "standard", False)]),
            row("b", "2.0.0", status="no_known_vulnerabilities")])
        self.assertIsNone(out)

    def test_api_failure_lets_the_command_run_and_says_so(self):
        out, _ = self.decide("npm i a@1.0.0", error="the CyberDetails API could not be reached")
        h = out["hookSpecificOutput"]
        self.assertNotIn("permissionDecision", h)
        self.assertIn("not checked, the CyberDetails API could not be reached", h["additionalContext"])

    def test_package_missing_from_answer_is_not_clean(self):
        out, _ = self.decide("npm i a@1.0.0 b@2.0.0", [row("a", "1.0.0", status="no_known_vulnerabilities")])
        self.assertIn("b@2.0.0 (npm): missing from the API answer", out["hookSpecificOutput"]["additionalContext"])

    def test_unpinned_install_does_not_call_the_api(self):
        out, q = self.decide("npm install express")
        q.assert_not_called()
        self.assertIn("express (npm): no exact version", out["hookSpecificOutput"]["additionalContext"])

    def test_server_text_is_flattened(self):
        out, _ = self.decide("npm i a@1.0.0", [row(
            "a", "1.0.0", findings=[finding("CVE-2021-1", "known_exploited", True)],
            upgrade_to="1.0.1\x1b[31m‮")])
        self.assertIn("Use 1.0.1[31m or later", out["hookSpecificOutput"]["permissionDecisionReason"])

    def test_untrusted_paths_and_ids_are_dropped(self):
        f = {"id": "<script>", "cves": ["javascript:x"], "urgency": "known_exploited", "blocked": True,
             "path": "https://evil.example/cve/CVE-2021-1"}
        out, _ = self.decide("npm i a@1.0.0", [row("a", "1.0.0", findings=[f])])
        reason = out["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertNotIn("evil.example", reason)
        self.assertNotIn("<script>", reason)
        self.assertNotIn("javascript", reason)

    def test_advisory_id_without_cve_is_shown(self):
        f = {"id": "MAL-2024-1234", "cves": [], "urgency": "malicious_package", "blocked": True}
        out, _ = self.decide("npm i a@1.0.0", [row("a", "1.0.0", findings=[f], remove=True)])
        self.assertIn("a@1.0.0 (npm): known malicious package MAL-2024-1234", out["hookSpecificOutput"]["permissionDecisionReason"])


class ConfigTests(unittest.TestCase):
    def test_api_base_rules(self):
        for value, ok in (("", True), ("https://cyberdetails.org/", True), ("http://127.0.0.1:8766", True),
                          ("http://localhost:8000", True), ("http://cyberdetails.org", False),
                          ("https://u:p@cyberdetails.org", False), ("ftp://x", False)):
            with self.subTest(value=value), mock.patch.dict(os.environ, {"CD_API_URL": value}):
                if ok:
                    g.api_base()
                else:
                    self.assertRaises(g.CheckError, g.api_base)

    def test_invalid_key_is_refused_without_echo(self):
        with mock.patch.dict(os.environ, {"CD_API_KEY": "bad key\n"}):
            with self.assertRaises(g.CheckError) as ctx:
                g.headers()
        self.assertNotIn("bad key", str(ctx.exception))


class EndToEndTests(unittest.TestCase):
    """The real script, stdin to stdout, against a loopback stub API."""

    def setUp(self):
        self.requests = []
        test = self

        class Stub(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                test.requests.append((self.path, dict(self.headers), body))
                pkgs = [dict(p, status="vulnerable", findings=[finding("CVE-2021-23337", "known_exploited", True)],
                             findings_total=1, upgrade_to="4.17.21") for p in body["packages"]]
                data = json.dumps({"packages": pkgs}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Stub)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def run_hook(self, event, env_extra=None):
        env = {k: v for k, v in os.environ.items() if k not in ("CD_API_KEY", "CD_API_URL")}
        env["CD_API_URL"] = f"http://127.0.0.1:{self.server.server_port}"
        env.update(env_extra or {})
        return subprocess.run([sys.executable, "-I", str(HOOK)], input=json.dumps(event), text=True,
                              capture_output=True, env=env, timeout=30)

    def test_only_ecosystem_name_version_leave_the_machine(self):
        event = {"tool_name": "Bash", "cwd": "/home/secret-project", "session_id": "s",
                 "tool_input": {"command": "cd /home/secret-project && npm install lodash@4.17.20"}}
        p = self.run_hook(event, {"CD_API_KEY": "test-key-not-a-secret"})
        self.assertEqual(p.returncode, 0, p.stderr)
        out = json.loads(p.stdout)
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertEqual(len(self.requests), 1)
        path, hdrs, body = self.requests[0]
        self.assertEqual(path, "/api/v1/sca/query")
        self.assertEqual(body, {"packages": [{"ecosystem": "npm", "name": "lodash", "version": "4.17.20"}],
                                "block_at": "known_exploited", "block_unknown": False})
        self.assertNotIn("secret-project", json.dumps(body) + json.dumps(hdrs))
        self.assertNotIn("test-key-not-a-secret", p.stdout + p.stderr)

    def test_non_install_and_other_tools_make_no_request(self):
        for event in ({"tool_name": "Bash", "tool_input": {"command": "ls"}},
                      {"tool_name": "Write", "tool_input": {"file_path": "/x"}}, "not json"):
            with self.subTest(event=event):
                p = self.run_hook(event)
                self.assertEqual((p.returncode, p.stdout), (0, ""))
        self.assertEqual(self.requests, [])

    def test_unreachable_api_fails_open(self):
        self.server.shutdown()
        self.server.server_close()
        p = self.run_hook({"tool_name": "Bash", "tool_input": {"command": "npm i lodash@4.17.20"}})
        self.server = HTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)  # for tearDown
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.assertEqual(p.returncode, 0)
        h = json.loads(p.stdout)["hookSpecificOutput"]
        self.assertNotIn("permissionDecision", h)
        self.assertIn("could not be reached", h["additionalContext"])


if __name__ == "__main__":
    unittest.main()
