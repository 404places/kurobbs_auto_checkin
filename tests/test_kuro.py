import base64
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import auto_checkin
import kuro_login
import settings

REPO_ROOT = Path(__file__).resolve().parent.parent
SH_SCRIPT = REPO_ROOT / "kuro_login.sh"


def _make_jwt(payload: dict) -> str:
    header = base64.urlsafe_b64encode(
        json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8")
    ).rstrip(b"=").decode("ascii")
    body = base64.urlsafe_b64encode(
        json.dumps(payload).encode("utf-8")
    ).rstrip(b"=").decode("ascii")
    return f"{header}.{body}.signature"


class TestSettings(unittest.TestCase):
    def test_load_defaults(self):
        with patch.dict(os.environ, {"TOKEN": "abc.def.ghi"}, clear=True):
            cfg = settings.Settings.load()
        self.assertEqual(cfg.token, "abc.def.ghi")
        self.assertEqual(cfg.kuro_devcode, settings.DEFAULT_KURO_DEVCODE)
        self.assertEqual(cfg.kuro_distinct_id, "")
        self.assertEqual(cfg.kuro_source, "android")
        self.assertEqual(cfg.kuro_expire_warn_days, 7)
        self.assertEqual(cfg.kuro_max_age_warn_days, 60)
        self.assertEqual(cfg.sensitive_values(), ["abc.def.ghi"])

    def test_load_custom_kuro_options_and_sensitive_values(self):
        env = {
            "TOKEN": "my-secret-token",
            "KURO_DEVCODE": "custom_devcode_1234",
            "KURO_DISTINCT_ID": "distinct_id_5678",
            "KURO_SOURCE": "H5",
            "KURO_EXPIRE_WARN_DAYS": "10",
            "KURO_MAX_AGE_WARN_DAYS": "45",
        }
        with patch.dict(os.environ, env, clear=True):
            cfg = settings.Settings.load()
        self.assertEqual(cfg.kuro_devcode, "custom_devcode_1234")
        self.assertEqual(cfg.kuro_distinct_id, "distinct_id_5678")
        self.assertEqual(cfg.kuro_source, "h5")
        self.assertEqual(cfg.kuro_expire_warn_days, 10)
        self.assertEqual(cfg.kuro_max_age_warn_days, 45)
        self.assertIn("custom_devcode_1234", cfg.sensitive_values())
        self.assertIn("distinct_id_5678", cfg.sensitive_values())

    def test_reject_invalid_source_and_header_injection(self):
        with patch.dict(
            os.environ, {"TOKEN": "t", "KURO_SOURCE": "desktop"}, clear=True
        ):
            with self.assertRaises(settings.SettingsError):
                settings.Settings.load()

        with patch.dict(
            os.environ,
            {"TOKEN": "t", "KURO_DEVCODE": "abc12345\r\nX-Injected: 1"},
            clear=True,
        ):
            with self.assertRaises(settings.SettingsError):
                settings.Settings.load()


class TestAutoCheckin(unittest.TestCase):
    def test_build_kuro_headers_for_sources(self):
        android_h = auto_checkin.build_kuro_headers(
            token="tok", devcode="dev12345", distinct_id="dist1234", source="android"
        )
        self.assertEqual(android_h["source"], "android")
        self.assertEqual(android_h["version"], "2.2.0")
        self.assertEqual(android_h["distinct_id"], "dist1234")
        self.assertEqual(android_h["token"], "tok")

        ios_h = auto_checkin.build_kuro_headers(source="ios")
        self.assertEqual(ios_h["osversion"], "iOS")
        self.assertEqual(ios_h["source"], "ios")

        h5_h = auto_checkin.build_kuro_headers(source="h5")
        self.assertEqual(h5_h["source"], "h5")
        self.assertEqual(h5_h["origin"], "https://www.kurobbs.com")
        self.assertNotIn("distinct_id", h5_h)
        self.assertNotIn("token", h5_h)

    def test_code_220_raises_token_expired_exception(self):
        client = auto_checkin.KurobbsClient("dummy-token")
        expired_resp = auto_checkin.Response(code=220, msg="登录已过期", success=False)

        with patch.object(client, "_post", return_value=expired_resp):
            with self.assertRaises(auto_checkin.KurobbsTokenExpiredException) as ctx:
                client.get_mine_info()
        self.assertIn("220", str(ctx.exception))

        with patch.object(client, "_post", return_value=expired_resp):
            with self.assertRaises(auto_checkin.KurobbsTokenExpiredException):
                client.get_user_game_list(12345)

        with self.assertRaises(auto_checkin.KurobbsTokenExpiredException):
            client._process_sign_action(
                "sign_in", lambda: expired_resp, "成功", "失败"
            )

    def test_non_220_error_preserves_code_and_msg(self):
        client = auto_checkin.KurobbsClient("dummy-token")
        err_resp = auto_checkin.Response(code=500, msg="系统繁忙", success=False)
        with patch.object(client, "_post", return_value=err_resp):
            with self.assertRaises(auto_checkin.KurobbsClientException) as ctx:
                client.get_mine_info()
        self.assertNotIsInstance(ctx.exception, auto_checkin.KurobbsTokenExpiredException)
        self.assertIn("code=500", str(ctx.exception))
        self.assertIn("系统繁忙", str(ctx.exception))

    def test_jwt_inspection_and_expiry_warning(self):
        now = 1_700_000_000.0
        tok_soon = _make_jwt({"userId": "1", "exp": now + 3 * 86400})
        warn_soon = auto_checkin.build_token_expiry_warning(tok_soon, 7, 60, now_ts=now)
        self.assertIsNotNone(warn_soon)
        self.assertIn("3 天", warn_soon)

        # Millisecond exp timestamp
        tok_ok = _make_jwt({"userId": "1", "exp": (now + 30 * 86400) * 1000})
        self.assertIsNone(
            auto_checkin.build_token_expiry_warning(tok_ok, 7, 60, now_ts=now)
        )

        # Only createdTime present -> age warning
        tok_old = _make_jwt({"userId": "1", "createdTime": now - 65 * 86400})
        warn_old = auto_checkin.build_token_expiry_warning(tok_old, 7, 60, now_ts=now)
        self.assertIsNotNone(warn_old)
        self.assertIn("65 天", warn_old)

        self.assertIsNone(auto_checkin.inspect_kuro_token("not-a-jwt"))

    def test_build_secrets_url_validation(self):
        with patch.dict(
            os.environ,
            {
                "GITHUB_SERVER_URL": "https://github.com",
                "GITHUB_REPOSITORY": "alice/kurobbs_auto_checkin",
            },
            clear=True,
        ):
            self.assertEqual(
                auto_checkin.build_secrets_url(),
                "https://github.com/alice/kurobbs_auto_checkin/settings/secrets/actions",
            )

        with patch.dict(
            os.environ,
            {
                "GITHUB_SERVER_URL": "http://evil.example.com",
                "GITHUB_REPOSITORY": "alice/repo",
            },
            clear=True,
        ):
            self.assertIsNone(auto_checkin.build_secrets_url())


class TestKuroLogin(unittest.TestCase):
    def test_sdk_login_android_and_h5(self):
        mock_resp = MagicMock()
        mock_resp.raise_for_status.return_value = None
        mock_resp.json.return_value = {
            "code": 200,
            "msg": "成功",
            "data": {"token": "jwt.token.value"},
        }
        with patch("kuro_login.requests.post", return_value=mock_resp) as post_mock:
            token = kuro_login.sdk_login(
                mobile="13800138000",
                code="123456",
                devcode="devcode12345678",
                distinct_id="distinct12345678",
                source="android",
            )
            self.assertEqual(token, "jwt.token.value")
            self.assertEqual(post_mock.call_args.args[0], kuro_login.SDK_LOGIN_URL)

            token_h5 = kuro_login.sdk_login(
                mobile="13800138000",
                code="123456",
                devcode="devcode12345678",
                distinct_id="distinct12345678",
                source="h5",
            )
            self.assertEqual(token_h5, "jwt.token.value")
            self.assertEqual(post_mock.call_args.args[0], kuro_login.H5_LOGIN_URL)

    def test_validation_rejects_bad_inputs(self):
        with self.assertRaises(kuro_login.KuroLoginError):
            kuro_login.validate_mobile("123")
        with self.assertRaises(kuro_login.KuroLoginError):
            kuro_login.validate_sms_code("abcdef")
        with self.assertRaises(kuro_login.KuroLoginError):
            kuro_login.validate_repo("-bad/repo")
        with self.assertRaises(kuro_login.KuroLoginError):
            kuro_login.set_github_secret("gh", "BAD_SECRET", "val")

    def test_set_github_secret_uses_stdin_only(self):
        proc = MagicMock(returncode=0, stderr="", stdout="")
        with patch("kuro_login.subprocess.run", return_value=proc) as run_mock:
            kuro_login.set_github_secret(
                "/usr/bin/gh", "TOKEN", "super-secret-value", repo="alice/repo"
            )
        call_args = run_mock.call_args
        argv = call_args.args[0]
        self.assertEqual(
            argv, ["/usr/bin/gh", "secret", "set", "TOKEN", "--repo", "alice/repo"]
        )
        self.assertNotIn("super-secret-value", argv)
        self.assertEqual(call_args.kwargs["input"], "super-secret-value")
        self.assertNotIn("shell", call_args.kwargs)

    def test_save_and_load_env_file_never_persists_token(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            env_path = Path(tmpdir) / ".kuro_login.env"
            kuro_login.save_env_file(
                env_path,
                {
                    "KURO_MOBILE": "13800138000",
                    "KURO_DEVCODE": "devcode12345678",
                    "KURO_DISTINCT_ID": "distinct12345678",
                    "KURO_SOURCE": "android",
                    "GITHUB_REPOSITORY": "alice/repo",
                    "TOKEN": "should-never-be-saved",
                },
            )
            mode = stat.S_IMODE(env_path.stat().st_mode)
            self.assertEqual(mode, 0o600)
            content = env_path.read_text(encoding="utf-8")
            self.assertNotIn("should-never-be-saved", content)
            loaded = kuro_login.load_env_file(env_path)
            self.assertEqual(loaded["KURO_MOBILE"], "13800138000")
            self.assertNotIn("TOKEN", loaded)

    def test_verify_kuro_token_success_and_error(self):
        mine_resp = MagicMock()
        mine_resp.raise_for_status.return_value = None
        mine_resp.json.return_value = {
            "code": 200,
            "msg": "成功",
            "data": {"mine": {"userId": 1001, "userName": "Rover"}},
        }
        role_resp = MagicMock()
        role_resp.raise_for_status.return_value = None
        role_resp.json.return_value = {
            "code": 200,
            "msg": "成功",
            "data": {"defaultRoleList": [{"roleId": "1"}, {"roleId": "2"}]},
        }
        with patch("kuro_login.requests.Session") as session_cls:
            session_cls.return_value.post.side_effect = [mine_resp, role_resp]
            summary = kuro_login.verify_kuro_token(
                token="tok123",
                devcode="devcode12345678",
                distinct_id="distinct12345678",
                source="android",
            )
        self.assertEqual(
            summary, {"user_id": 1001, "user_name": "Rover", "role_count": 2}
        )

        bad_resp = MagicMock()
        bad_resp.raise_for_status.return_value = None
        bad_resp.json.return_value = {"code": 220, "msg": "登录已过期", "data": None}
        with patch("kuro_login.requests.Session") as session_cls:
            session_cls.return_value.post.return_value = bad_resp
            with self.assertRaises(kuro_login.KuroLoginError) as ctx:
                kuro_login.verify_kuro_token(
                    token="tok123",
                    devcode="devcode12345678",
                    distinct_id="distinct12345678",
                )
        self.assertIn("220", str(ctx.exception))


class TestKuroLoginShell(unittest.TestCase):
    def _create_shims(self, bin_dir: Path, log_file: Path, dialog_resp: dict) -> None:
        jq_code = f"""#!{sys.executable}
import json, sys
args = sys.argv[1:]
expr = args[-1] if args else ""
data = json.load(sys.stdin)
if expr == ".code // empty":
    v = data.get("code")
    if v is not None: print(v)
elif expr == ".error // empty":
    v = data.get("error")
    if v: print(v)
elif expr == ".text // empty":
    v = data.get("text")
    if v is not None: print(v)
elif expr == '.msg // "未知错误"':
    print(data.get("msg") or "未知错误")
elif expr == ".data.token // empty":
    v = (data.get("data") or {{}}).get("token")
    if v: print(v)
elif expr == ".data.mine.userId // 0":
    v = ((data.get("data") or {{}}).get("mine") or {{}}).get("userId")
    print(0 if v is None else v)
elif expr == '.data.mine.userName // ""':
    v = ((data.get("data") or {{}}).get("mine") or {{}}).get("userName")
    print("" if v is None else v)
elif expr == "(.data.defaultRoleList // []) | length":
    roles = (data.get("data") or {{}}).get("defaultRoleList") or []
    print(len(roles))
else:
    sys.exit(2)
"""
        curl_code = f"""#!{sys.executable}
import json, sys
url = sys.argv[-1]
with open({str(log_file)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"cmd": "curl", "url": url, "argv": sys.argv[1:]}}) + "\\n")
if url.endswith("/user/sdkLogin") or url.endswith("/user/sdkLoginForH5"):
    print(json.dumps({{"code": 200, "msg": "成功", "data": {{"token": "shell.jwt.token"}}}}))
elif url.endswith("/user/mineV2"):
    print(json.dumps({{"code": 200, "msg": "成功", "data": {{"mine": {{"userId": 1001, "userName": "Rover"}}}}}}))
elif url.endswith("/gamer/role/default"):
    print(json.dumps({{"code": 200, "msg": "成功", "data": {{"defaultRoleList": [{{"roleId": "1"}}]}}}}))
else:
    sys.exit(22)
"""
        gh_code = f"""#!{sys.executable}
import json, sys
stdin_val = sys.stdin.read() if sys.argv[1:3] == ["secret", "set"] else ""
with open({str(log_file)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"cmd": "gh", "argv": sys.argv[1:], "stdin": stdin_val}}) + "\\n")
"""
        dialog_code = f"""#!{sys.executable}
import json, sys
with open({str(log_file)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"cmd": "termux-dialog", "argv": sys.argv[1:]}}) + "\\n")
print(json.dumps({json.dumps(dialog_resp)}))
"""
        toast_code = f"""#!{sys.executable}
import json, sys
with open({str(log_file)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"cmd": "termux-toast", "argv": sys.argv[1:]}}) + "\\n")
"""
        for name, content in {
            "jq": jq_code,
            "curl": curl_code,
            "gh": gh_code,
            "termux-dialog": dialog_code,
            "termux-toast": toast_code,
        }.items():
            target = bin_dir / name
            target.write_text(content, encoding="utf-8")
            target.chmod(0o755)

    def _run_sh(self, args, bin_dir: Path, extra_env=None):
        env = {
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "HOME": str(bin_dir.parent),
        }
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["bash", str(SH_SCRIPT), *args],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
        )

    def test_help_and_validation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            log_file = tmp / "calls.jsonl"
            self._create_shims(bin_dir, log_file, {"code": 0, "text": "123456"})

            res_help = self._run_sh(["--help"], bin_dir)
            self.assertEqual(res_help.returncode, 0)
            for flag in ("--dialog", "--code", "--update-secret", "--trigger-checkin"):
                self.assertIn(flag, res_help.stdout)

            for bad_args in (
                ["--mobile", "123", "--code", "123456"],
                ["--mobile", "13800138000", "--code", "abc"],
                ["--mobile", "13800138000", "--code", "123456", "--source", "desktop"],
                ["--mobile", "13800138000", "--code", "123456", "--repo", "-bad/repo"],
            ):
                res_bad = self._run_sh(bad_args, bin_dir)
                self.assertNotEqual(res_bad.returncode, 0)

    def test_env_file_does_not_execute_command_substitution_and_save_config_mode(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            log_file = tmp / "calls.jsonl"
            self._create_shims(bin_dir, log_file, {"code": 0, "text": "123456"})

            pwn_marker = tmp / "should_not_exist"
            bad_env = tmp / ".kuro_login.env"
            bad_env.write_text(
                f"KURO_MOBILE=$(touch {pwn_marker})\n", encoding="utf-8"
            )
            res = self._run_sh(["--env-file", str(bad_env), "--code", "123456"], bin_dir)
            self.assertNotEqual(res.returncode, 0)
            self.assertFalse(pwn_marker.exists())

            cfg_file = tmp / "saved.env"
            res_ok = self._run_sh(
                [
                    "--env-file",
                    str(cfg_file),
                    "--mobile",
                    "13800138000",
                    "--code",
                    "654321",
                    "--devcode",
                    "devcode12345678",
                    "--distinct-id",
                    "distinct12345678",
                    "--repo",
                    "alice/repo",
                    "--save-config",
                ],
                bin_dir,
            )
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            self.assertEqual(stat.S_IMODE(cfg_file.stat().st_mode), 0o600)
            saved_text = cfg_file.read_text(encoding="utf-8")
            self.assertIn("KURO_MOBILE=13800138000", saved_text)
            self.assertNotIn("shell.jwt.token", saved_text)
            self.assertNotIn("654321", saved_text)

    def test_code_update_secret_and_trigger_checkin_stdin_only(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            log_file = tmp / "calls.jsonl"
            self._create_shims(bin_dir, log_file, {"code": 0, "text": "123456"})

            res = self._run_sh(
                [
                    "--env-file",
                    str(tmp / "missing.env"),
                    "--mobile",
                    "13800138000",
                    "--code",
                    "123456",
                    "--devcode",
                    "devcode12345678",
                    "--distinct-id",
                    "distinct12345678",
                    "--repo",
                    "alice/repo",
                    "--update-secret",
                    "--trigger-checkin",
                ],
                bin_dir,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertNotIn("shell.jwt.token", res.stdout)

            events = [
                json.loads(line)
                for line in log_file.read_text(encoding="utf-8").splitlines()
            ]
            gh_events = [e for e in events if e["cmd"] == "gh"]
            secret_events = [e for e in gh_events if e["argv"][:2] == ["secret", "set"]]
            self.assertEqual(len(secret_events), 4)
            for ev in secret_events:
                self.assertNotIn("shell.jwt.token", ev["argv"])
            token_ev = next(e for e in secret_events if e["argv"][2] == "TOKEN")
            self.assertEqual(token_ev["stdin"], "shell.jwt.token")
            self.assertIn(
                ["workflow", "run", "auto_checkin.yaml", "--repo", "alice/repo"],
                [e["argv"] for e in gh_events],
            )

    def test_dialog_mode_update_and_cancel(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            log_file = tmp / "calls.jsonl"
            self._create_shims(
                bin_dir, log_file, {"code": -1, "text": "654321", "error": ""}
            )

            cfg_file = tmp / ".kuro_login.env"
            cfg_file.write_text(
                "KURO_MOBILE=13800138000\n"
                "KURO_DEVCODE=devcode12345678\n"
                "KURO_DISTINCT_ID=distinct12345678\n"
                "GITHUB_REPOSITORY=alice/repo\n",
                encoding="utf-8",
            )
            res = self._run_sh(
                ["--env-file", str(cfg_file), "--dialog", "--update-secret"],
                bin_dir,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            events = [
                json.loads(line)
                for line in log_file.read_text(encoding="utf-8").splitlines()
            ]
            self.assertTrue(any(e["cmd"] == "termux-dialog" for e in events))
            self.assertTrue(any(e["cmd"] == "termux-toast" for e in events))

            # User cancels dialog (code: -2) -> prints 已取消 and exits 0 without calling curl or gh
            cancel_log = tmp / "cancel.jsonl"
            cancel_bin = tmp / "cancel_bin"
            cancel_bin.mkdir()
            self._create_shims(cancel_bin, cancel_log, {"code": -2, "text": ""})
            res_cancel = self._run_sh(
                ["--env-file", str(cfg_file), "--dialog", "--update-secret"],
                cancel_bin,
            )
            self.assertEqual(res_cancel.returncode, 0, res_cancel.stderr)
            self.assertIn("已取消", res_cancel.stdout)
            cancel_events = [
                json.loads(line)
                for line in cancel_log.read_text(encoding="utf-8").splitlines()
            ]
            self.assertFalse(
                any(e["cmd"] in {"curl", "gh"} for e in cancel_events)
            )

            # termux-dialog returns explicit error -> exits non-zero with message
            err_log = tmp / "err.jsonl"
            err_bin = tmp / "err_bin"
            err_bin.mkdir()
            self._create_shims(err_bin, err_log, {"error": "permission denied"})
            res_err = self._run_sh(
                ["--env-file", str(cfg_file), "--dialog", "--update-secret"],
                err_bin,
            )
            self.assertNotEqual(res_err.returncode, 0)
            self.assertIn("permission denied", res_err.stderr)

    def test_auto_generated_devcode_and_distinct_id_are_non_empty(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            log_file = tmp / "calls.jsonl"
            self._create_shims(bin_dir, log_file, {"code": -1, "text": "123456"})

            res = self._run_sh(
                [
                    "--env-file",
                    str(tmp / "missing.env"),
                    "--mobile",
                    "13800138000",
                    "--code",
                    "123456",
                    "--repo",
                    "alice/repo",
                    "--update-secret",
                ],
                bin_dir,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            events = [
                json.loads(line)
                for line in log_file.read_text(encoding="utf-8").splitlines()
            ]
            curl_ev = next(
                e for e in events if e["cmd"] == "curl" and e["url"].endswith("/sdkLogin")
            )
            devcode_headers = [
                a for a in curl_ev["argv"] if a.startswith("devcode:")
            ]
            self.assertEqual(len(devcode_headers), 1)
            self.assertRegex(
                devcode_headers[0], r"^devcode: [A-Za-z0-9]{16,64}$"
            )

            gh_devcode = next(
                e
                for e in events
                if e["cmd"] == "gh" and e["argv"][:3] == ["secret", "set", "KURO_DEVCODE"]
            )
            self.assertRegex(gh_devcode["stdin"], r"^[A-Za-z0-9]{16,64}$")


if __name__ == "__main__":
    unittest.main()
