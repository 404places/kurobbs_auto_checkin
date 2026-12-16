import argparse
import os
import re
import secrets
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from settings import (  # noqa: E402
    ALLOWED_KURO_SOURCES,
    DEFAULT_KURO_SOURCE,
    SettingsError,
    build_kuro_headers,
    validate_header_value,
)

SDK_LOGIN_URL = "https://api.kurobbs.com/user/sdkLogin"
H5_LOGIN_URL = "https://api.kurobbs.com/user/sdkLoginForH5"
USER_MINE_URL = "https://api.kurobbs.com/user/mineV2"
ROLE_LIST_URL = "https://api.kurobbs.com/gamer/role/default"
DEFAULT_ENV_FILE = SCRIPT_DIR / ".kuro_login.env"
ALLOWED_ENV_KEYS = (
    "KURO_MOBILE",
    "KURO_DEVCODE",
    "KURO_DISTINCT_ID",
    "KURO_SOURCE",
    "GITHUB_REPOSITORY",
)
ALLOWED_SECRET_NAMES = {"TOKEN", "KURO_DEVCODE", "KURO_DISTINCT_ID", "KURO_SOURCE"}
CHECKIN_WORKFLOW_FILE = "auto_checkin.yaml"

_MOBILE_RE = re.compile(r"^\d{6,20}$")
_CODE_RE = re.compile(r"^\d{4,8}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


class KuroLoginError(Exception):
    """Raised when SMS login or secret update fails."""


def mask_secret(value: str) -> str:
    """Return a masked preview of a secret value."""
    trimmed = (value or "").strip()
    if len(trimmed) <= 6:
        return "***"
    return f"{trimmed[:3]}***{trimmed[-3:]}"


def validate_mobile(mobile: str) -> str:
    trimmed = (mobile or "").strip()
    if not _MOBILE_RE.fullmatch(trimmed):
        raise KuroLoginError("手机号格式不正确，应为 6-20 位数字。")
    return trimmed


def validate_sms_code(code: str) -> str:
    trimmed = (code or "").strip()
    if not _CODE_RE.fullmatch(trimmed):
        raise KuroLoginError("短信验证码格式不正确，应为 4-8 位数字。")
    return trimmed


def validate_source(source: str) -> str:
    normalized = (source or DEFAULT_KURO_SOURCE).strip().lower()
    if normalized not in ALLOWED_KURO_SOURCES:
        allowed = ", ".join(sorted(ALLOWED_KURO_SOURCES))
        raise KuroLoginError(f"source 必须是 {allowed} 之一，收到: {source!r}")
    return normalized


def validate_repo(repo: str) -> str:
    trimmed = (repo or "").strip()
    if not trimmed:
        return ""
    if not _REPO_RE.fullmatch(trimmed) or trimmed.startswith("-"):
        raise KuroLoginError("仓库名格式应为 owner/repo。")
    return trimmed


def validate_device_id(value: str, name: str) -> str:
    try:
        return validate_header_value(value, name)
    except SettingsError as exc:
        raise KuroLoginError(str(exc)) from exc


def load_env_file(path: Path) -> Dict[str, str]:
    """Load allowed key=value settings from a local config file."""
    if not path.exists():
        return {}
    values: Dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        if key in ALLOWED_ENV_KEYS:
            values[key] = val.strip().strip('"').strip("'")
    return values


def save_env_file(path: Path, values: Dict[str, str]) -> None:
    """Persist non-token configuration keys locally with owner-only permissions."""
    lines = ["# Local config for kuro_login.py (never stores TOKEN or SMS code)"]
    for key in ALLOWED_ENV_KEYS:
        val = (values.get(key) or "").strip()
        if val:
            if "\n" in val or "\r" in val:
                raise KuroLoginError(f"配置项 {key} 包含非法换行符。")
            lines.append(f"{key}={val}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)


def sdk_login(
    mobile: str,
    code: str,
    devcode: str,
    distinct_id: str,
    source: str = DEFAULT_KURO_SOURCE,
) -> str:
    """Exchange SMS code from kurobbs web/app for a Kurobbs token."""
    valid_mobile = validate_mobile(mobile)
    valid_code = validate_sms_code(code)
    valid_source = validate_source(source)
    valid_devcode = validate_device_id(devcode, "KURO_DEVCODE")
    valid_distinct_id = validate_device_id(distinct_id, "KURO_DISTINCT_ID")

    if not valid_devcode:
        raise KuroLoginError("devcode 不能为空。")

    url = H5_LOGIN_URL if valid_source == "h5" else SDK_LOGIN_URL
    headers = build_kuro_headers(
        devcode=valid_devcode,
        distinct_id=valid_distinct_id,
        source=valid_source,
    )
    payload = {
        "code": valid_code,
        "devCode": valid_devcode,
        "gameList": "",
        "mobile": valid_mobile,
    }

    try:
        response = requests.post(url, headers=headers, data=payload, timeout=15)
        response.raise_for_status()
        body = response.json()
    except requests.RequestException as exc:
        raise KuroLoginError(f"登录请求失败: {exc}") from exc
    except ValueError as exc:
        raise KuroLoginError("登录响应不是有效的 JSON。") from exc

    if not isinstance(body, dict):
        raise KuroLoginError("登录响应格式异常。")

    resp_code = body.get("code")
    resp_msg = str(body.get("msg") or "未知错误")
    if resp_code != 200:
        raise KuroLoginError(f"登录失败 (code={resp_code}, msg={resp_msg})")

    data = body.get("data") or {}
    token = (data.get("token") or "").strip() if isinstance(data, dict) else ""
    if not token:
        raise KuroLoginError("登录成功但响应中缺少 token。")
    return token


def _post_kuro_json(
    session: requests.Session, url: str, data: Dict[str, Any], action: str
) -> Dict[str, Any]:
    try:
        response = session.post(url, data=data, timeout=15)
        response.raise_for_status()
        body = response.json()
    except requests.RequestException as exc:
        raise KuroLoginError(f"{action}请求失败: {exc}") from exc
    except ValueError as exc:
        raise KuroLoginError(f"{action}响应不是有效的 JSON。") from exc

    if not isinstance(body, dict):
        raise KuroLoginError(f"{action}响应格式异常。")

    resp_code = body.get("code")
    resp_msg = str(body.get("msg") or "未知错误")
    payload = body.get("data")
    if resp_code != 200 or not payload:
        raise KuroLoginError(f"{action}失败 (code={resp_code}, msg={resp_msg})")
    if not isinstance(payload, dict):
        raise KuroLoginError(f"{action}返回数据格式异常。")
    return payload


def verify_kuro_token(
    token: str,
    devcode: str,
    distinct_id: str,
    source: str = DEFAULT_KURO_SOURCE,
) -> Dict[str, Any]:
    """Verify a Kurobbs token against mineV2 and role/default using requests only."""
    try:
        headers = build_kuro_headers(
            token=token,
            devcode=devcode,
            distinct_id=distinct_id,
            source=source,
        )
    except SettingsError as exc:
        raise KuroLoginError(str(exc)) from exc

    session = requests.Session()
    session.headers.update(headers)

    mine_data = _post_kuro_json(session, USER_MINE_URL, {"type": 1}, "获取用户信息")
    mine = mine_data.get("mine") if isinstance(mine_data.get("mine"), dict) else {}
    user_id = mine.get("userId", 0)
    user_name = mine.get("userName", "")

    role_count = 0
    if user_id:
        role_data = _post_kuro_json(
            session, ROLE_LIST_URL, {"queryUserId": user_id}, "获取角色列表"
        )
        raw_roles = role_data.get("defaultRoleList") or []
        role_count = len(raw_roles) if isinstance(raw_roles, list) else 0

    return {
        "user_id": user_id,
        "user_name": user_name,
        "role_count": role_count,
    }


def set_github_secret(gh_bin: str, name: str, value: str, repo: str = "") -> None:
    """Update a GitHub Actions secret via gh CLI stdin (never via argv or shell)."""
    if name not in ALLOWED_SECRET_NAMES:
        raise KuroLoginError(f"不允许更新的 Secret 名称: {name}")
    valid_repo = validate_repo(repo)
    cmd = [gh_bin, "secret", "set", name]
    if valid_repo:
        cmd.extend(["--repo", valid_repo])

    proc = subprocess.run(
        cmd,
        input=value,
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise KuroLoginError(f"更新 GitHub Secret {name} 失败: {err or '未知错误'}")


def trigger_checkin_workflow(gh_bin: str, repo: str = "") -> None:
    """Trigger the GitHub Actions check-in workflow manually."""
    valid_repo = validate_repo(repo)
    cmd = [gh_bin, "workflow", "run", CHECKIN_WORKFLOW_FILE]
    if valid_repo:
        cmd.extend(["--repo", valid_repo])

    proc = subprocess.run(
        cmd,
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise KuroLoginError(f"触发工作流 {CHECKIN_WORKFLOW_FILE} 失败: {err or '未知错误'}")


def _resolve_value(
    cli_val: Optional[str], env_key: str, file_cfg: Dict[str, str], default: str = ""
) -> str:
    if cli_val is not None and cli_val.strip():
        return cli_val.strip()
    env_val = (os.getenv(env_key) or "").strip()
    if env_val:
        return env_val
    file_val = (file_cfg.get(env_key) or "").strip()
    if file_val:
        return file_val
    return default


def _parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "使用库街区网页发送的短信验证码直接调用 sdkLogin 获取 Token，"
            "支持 Termux / Tasker 一键更新 GitHub Secrets。"
        )
    )
    parser.add_argument("--mobile", help="手机号（也可通过 KURO_MOBILE 或本地配置提供）")
    parser.add_argument("--code", help="6 位短信验证码（Tasker 自动化可传入此参数）")
    parser.add_argument("--devcode", help="固定设备码 KURO_DEVCODE（留空则自动生成或复用本地配置）")
    parser.add_argument("--distinct-id", help="固定设备标识 KURO_DISTINCT_ID")
    parser.add_argument(
        "--source",
        choices=sorted(ALLOWED_KURO_SOURCES),
        help="登录来源类型（默认 android）",
    )
    parser.add_argument("--repo", help="目标 GitHub 仓库 owner/repo（默认使用当前 git 仓库）")
    parser.add_argument(
        "--env-file",
        default=str(DEFAULT_ENV_FILE),
        help=f"本地非敏感配置文件路径（默认 {DEFAULT_ENV_FILE.name}）",
    )
    parser.add_argument(
        "--save-config",
        action="store_true",
        help="将手机号、固定 devcode/distinct_id、source 与仓库名保存到本地配置文件（不保存 TOKEN）",
    )
    parser.add_argument(
        "--update-secret",
        action="store_true",
        help="通过 gh CLI 自动更新 GitHub Secrets（TOKEN / KURO_DEVCODE / KURO_DISTINCT_ID / KURO_SOURCE）",
    )
    parser.add_argument(
        "--trigger-checkin",
        action="store_true",
        help="更新 Secret 后立即触发一次 auto_checkin.yaml 补签（需配合 --update-secret）",
    )
    parser.add_argument(
        "--print-token",
        action="store_true",
        help="在使用 --update-secret 时同时输出完整 Token",
    )
    parser.add_argument(
        "--no-verify",
        action="store_true",
        help="跳过登录后对 mineV2 / 角色列表的可用性验证",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = _parse_args(argv)
    env_path = Path(args.env_file).expanduser()
    file_cfg = load_env_file(env_path)

    try:
        source = validate_source(
            _resolve_value(args.source, "KURO_SOURCE", file_cfg, DEFAULT_KURO_SOURCE)
        )
        devcode = validate_device_id(
            _resolve_value(args.devcode, "KURO_DEVCODE", file_cfg), "KURO_DEVCODE"
        ) or secrets.token_hex(16)
        distinct_id = validate_device_id(
            _resolve_value(args.distinct_id, "KURO_DISTINCT_ID", file_cfg),
            "KURO_DISTINCT_ID",
        ) or secrets.token_hex(16)
        repo = validate_repo(
            _resolve_value(args.repo, "GITHUB_REPOSITORY", file_cfg)
        )

        mobile = _resolve_value(args.mobile, "KURO_MOBILE", file_cfg)
        if not mobile:
            if not sys.stdin.isatty():
                raise KuroLoginError(
                    "非交互模式下缺少手机号，请通过 --mobile、KURO_MOBILE 或 --save-config 配置。"
                )
            mobile = input("请输入库街区手机号: ").strip()
        mobile = validate_mobile(mobile)

        code = (args.code or "").strip()
        if not code:
            if not sys.stdin.isatty():
                raise KuroLoginError(
                    "非交互模式下缺少短信验证码，请传入 --code。"
                )
            print("请先在浏览器打开 https://www.kurobbs.com/mc/home/ 获取短信验证码（不要点网页登录）。")
            code = input("请输入收到的短信验证码: ").strip()
        code = validate_sms_code(code)

        if args.save_config:
            save_env_file(
                env_path,
                {
                    "KURO_MOBILE": mobile,
                    "KURO_DEVCODE": devcode,
                    "KURO_DISTINCT_ID": distinct_id,
                    "KURO_SOURCE": source,
                    "GITHUB_REPOSITORY": repo,
                },
            )
            print(f"已保存本地配置到 {env_path}（权限 600，不包含 TOKEN/验证码）。")

        token = sdk_login(
            mobile=mobile,
            code=code,
            devcode=devcode,
            distinct_id=distinct_id,
            source=source,
        )
        print(f"登录成功，已获取新 Token（预览: {mask_secret(token)}）。")

        if not args.no_verify:
            summary = verify_kuro_token(
                token=token,
                devcode=devcode,
                distinct_id=distinct_id,
                source=source,
            )
            print(
                f"Token 验证通过：userId={summary['user_id']}, "
                f"userName={summary['user_name']}, 绑定角色数={summary['role_count']}"
            )

        if args.update_secret:
            gh_bin = shutil.which("gh")
            if not gh_bin:
                raise KuroLoginError(
                    "未找到 gh CLI，请先安装并执行 `gh auth login`（Termux: `pkg install gh`）。"
                )
            secrets_to_sync = {
                "TOKEN": token,
                "KURO_DEVCODE": devcode,
                "KURO_DISTINCT_ID": distinct_id,
                "KURO_SOURCE": source,
            }
            for secret_name, secret_val in secrets_to_sync.items():
                set_github_secret(gh_bin, secret_name, secret_val, repo=repo)
            print("已自动更新 GitHub Secrets: TOKEN, KURO_DEVCODE, KURO_DISTINCT_ID, KURO_SOURCE。")

            if args.trigger_checkin:
                trigger_checkin_workflow(gh_bin, repo=repo)
                print(f"已触发工作流 {CHECKIN_WORKFLOW_FILE} 进行补签。")

            if args.print_token:
                print(f"\nTOKEN={token}")
        else:
            print("\n请将以下值配置到 GitHub Secrets：")
            print(f"TOKEN={token}")
            print(f"KURO_DEVCODE={devcode}")
            print(f"KURO_DISTINCT_ID={distinct_id}")
            print(f"KURO_SOURCE={source}")

        return 0
    except KuroLoginError as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
