import argparse
import base64
import json
import os
import re
import sys
import time
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional
from zoneinfo import ZoneInfo

import requests
from loguru import logger
from pydantic import BaseModel, Field

from logging_utils import configure_logger
from push import push
from settings import (
    DEFAULT_KURO_DEVCODE,
    DEFAULT_KURO_SOURCE,
    DEFAULT_KURO_VERSION,
    DEFAULT_KURO_VERSION_CODE,
    Settings,
    SettingsError,
    build_kuro_headers as _build_kuro_headers,
    parse_bool,
)
from skyland import SkylandClient, SkylandClientException

TOKEN_EXPIRED_CODE = 220
TOKEN_EXPIRED_KEYWORDS = (
    "登录已过期",
    "token失效",
    "token无效",
    "请先登录",
    "未登录",
    "重新登录",
)

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SERVER_URL_RE = re.compile(r"^https://[A-Za-z0-9.-]+$")


class Response(BaseModel):
    code: int = Field(..., alias="code", description="返回值")
    msg: str = Field(..., alias="msg", description="提示信息")
    success: Optional[bool] = Field(None, alias="success", description="token有时才有")
    data: Optional[Any] = Field(None, alias="data", description="请求成功才有")


class KurobbsClientException(Exception):
    """Custom exception for Kurobbs client errors."""


class KurobbsTokenExpiredException(KurobbsClientException):
    """Raised when the Kurobbs token is expired or rejected as unauthenticated."""


def build_kuro_headers(
    token: str = "",
    devcode: str = DEFAULT_KURO_DEVCODE,
    distinct_id: str = "",
    source: str = DEFAULT_KURO_SOURCE,
) -> Dict[str, str]:
    """Build Kurobbs HTTP headers tailored to the configured client source."""
    try:
        return _build_kuro_headers(
            token=token,
            devcode=devcode,
            distinct_id=distinct_id,
            source=source,
        )
    except SettingsError as exc:
        raise KurobbsClientException(str(exc)) from exc


def _normalize_epoch_seconds(raw_ts: Any) -> Optional[float]:
    if isinstance(raw_ts, bool) or not isinstance(raw_ts, (int, float)):
        return None
    ts = float(raw_ts)
    if ts <= 0:
        return None
    # Handle millisecond timestamps if provided by the backend.
    if ts > 1e12:
        ts /= 1000.0
    return ts


def inspect_kuro_token(
    token: str, now_ts: Optional[float] = None
) -> Optional[Dict[str, Any]]:
    """
    Decode JWT payload locally to estimate token age and remaining lifetime.

    This is purely for client-side expiry reminders and never used for auth.
    """
    parts = (token or "").strip().split(".")
    if len(parts) != 3 or not parts[1]:
        return None

    payload_b64 = parts[1]
    padding = "=" * (-len(payload_b64) % 4)
    try:
        decoded = base64.urlsafe_b64decode(payload_b64 + padding)
        payload = json.loads(decoded.decode("utf-8"))
    except Exception:  # noqa: BLE001
        return None

    if not isinstance(payload, dict):
        return None

    current_ts = time.time() if now_ts is None else float(now_ts)
    exp_ts = _normalize_epoch_seconds(payload.get("exp"))
    created_ts = _normalize_epoch_seconds(
        payload.get("createdTime") or payload.get("iat")
    )

    info: Dict[str, Any] = {}
    if exp_ts is not None:
        info["exp"] = exp_ts
        info["remaining_days"] = (exp_ts - current_ts) / 86400.0
    if created_ts is not None:
        info["created_time"] = created_ts
        info["age_days"] = max(0.0, (current_ts - created_ts) / 86400.0)

    return info or None


def build_token_expiry_warning(
    token: str,
    expire_warn_days: int,
    max_age_warn_days: int,
    now_ts: Optional[float] = None,
) -> Optional[str]:
    """Return a human-readable warning string if the token looks close to expiry."""
    info = inspect_kuro_token(token, now_ts=now_ts)
    if not info:
        return None

    remaining_days = info.get("remaining_days")
    if remaining_days is not None and expire_warn_days > 0:
        if remaining_days <= 0:
            return "提示：JWT 解析显示当前 Token 可能已临近或到达有效期，请留意更新。"
        if remaining_days <= expire_warn_days:
            days_text = max(1, int(remaining_days))
            return f"提醒：当前 Token 预计约 {days_text} 天后过期，建议提前使用 kuro_login.py 更换。"
        return None

    age_days = info.get("age_days")
    if (
        age_days is not None
        and max_age_warn_days > 0
        and age_days >= max_age_warn_days
    ):
        return (
            f"提醒：当前 Token 已使用约 {int(age_days)} 天，接近常见有效期，"
            "建议近期使用 kuro_login.py 更换。"
        )
    return None


def build_secrets_url() -> Optional[str]:
    """Return the repository's GitHub Actions Secrets URL when running in Actions."""
    repo = (os.getenv("GITHUB_REPOSITORY") or "").strip()
    server_url = (os.getenv("GITHUB_SERVER_URL") or "https://github.com").strip().rstrip("/")
    if not _REPO_RE.fullmatch(repo) or not _SERVER_URL_RE.fullmatch(server_url):
        return None
    return f"{server_url}/{repo}/settings/secrets/actions"


class KurobbsClient:
    FIND_ROLE_LIST_API_URL = "https://api.kurobbs.com/gamer/role/default"
    SIGN_URL = "https://api.kurobbs.com/encourage/signIn/v2"
    USER_SIGN_URL = "https://api.kurobbs.com/user/signIn"
    USER_MINE_URL = "https://api.kurobbs.com/user/mineV2"

    def __init__(
        self,
        token: str,
        devcode: str = DEFAULT_KURO_DEVCODE,
        distinct_id: str = "",
        source: str = DEFAULT_KURO_SOURCE,
    ):
        if not token:
            raise KurobbsClientException("TOKEN is required to call Kurobbs APIs.")

        self.token = token
        self.session = requests.Session()
        self.session.headers.update(
            build_kuro_headers(
                token=self.token,
                devcode=devcode,
                distinct_id=distinct_id,
                source=source,
            )
        )
        self.result: Dict[str, str] = {}
        self.exceptions: List[Exception] = []

    @staticmethod
    def is_token_expired_response(res: Response) -> bool:
        if res.code == TOKEN_EXPIRED_CODE:
            return True
        msg_lower = (res.msg or "").lower()
        return any(keyword in msg_lower for keyword in TOKEN_EXPIRED_KEYWORDS)

    def _raise_for_api_error(self, res: Response, action: str) -> None:
        if self.is_token_expired_response(res):
            raise KurobbsTokenExpiredException(
                f"Token 已失效 (code={res.code}, msg={res.msg})，请重新获取并更新 Secret TOKEN"
            )
        raise KurobbsClientException(f"{action}失败 (code={res.code}, msg={res.msg})")

    def _post(self, url: str, data: Dict[str, Any]) -> Response:
        """Make a POST request to the specified URL with the given data."""
        try:
            response = self.session.post(url, data=data, timeout=15)
            response.raise_for_status()
        except requests.RequestException as exc:
            raise KurobbsClientException(f"Request to {url} failed: {exc}") from exc

        try:
            res = Response.model_validate_json(response.content)
        except Exception as exc:  # noqa: BLE001
            raise KurobbsClientException(f"Failed to parse response from {url}") from exc

        logger.debug(
            "POST {} -> code={}, success={}, msg={}",
            url,
            res.code,
            res.success,
            res.msg,
        )
        return res

    def get_mine_info(self, type: int = 1) -> Dict[str, Any]:
        """Get mine info."""
        res = self._post(self.USER_MINE_URL, {"type": type})
        if res.code != 200 or not res.data:
            self._raise_for_api_error(res, "获取用户信息")
        return res.data

    def get_user_game_list(self, user_id: int) -> Dict[str, Any]:
        """Get the list of games for the user."""
        res = self._post(self.FIND_ROLE_LIST_API_URL, {"queryUserId": user_id})
        if res.code != 200 or not res.data:
            self._raise_for_api_error(res, "获取角色列表")
        return res.data

    def verify_token(self) -> Dict[str, Any]:
        """Verify that the token can authenticate and fetch bound roles."""
        mine_info = self.get_mine_info()
        mine = mine_info.get("mine", {}) if isinstance(mine_info, dict) else {}
        user_id = mine.get("userId", 0)
        user_name = mine.get("userName", "")

        role_list: List[Dict[str, Any]] = []
        if user_id:
            game_list_data = self.get_user_game_list(user_id=user_id)
            raw_roles = game_list_data.get("defaultRoleList") or []
            for role in raw_roles:
                role_list.append(
                    {
                        "gameId": role.get("gameId"),
                        "roleName": role.get("roleName", ""),
                        "roleId": role.get("roleId", ""),
                    }
                )

        return {
            "user_id": user_id,
            "user_name": user_name,
            "role_count": len(role_list),
            "roles": role_list,
        }

    def checkin(self) -> Response:
        """Perform the check-in operation."""
        mine_info = self.get_mine_info()
        user_game_list = self.get_user_game_list(
            user_id=mine_info.get("mine", {}).get("userId", 0)
        )

        beijing_tz = ZoneInfo("Asia/Shanghai")
        beijing_time = datetime.now(beijing_tz)

        role_list = user_game_list.get("defaultRoleList") or []
        if not role_list:
            raise KurobbsClientException("No default role found for the user.")
        role_info = role_list[0]

        data = {
            "gameId": role_info.get("gameId", 2),
            "serverId": role_info.get("serverId"),
            "roleId": role_info.get("roleId", 0),
            "userId": role_info.get("userId", 0),
            "reqMonth": f"{beijing_time.month:02d}",
        }
        return self._post(self.SIGN_URL, data)

    def sign_in(self) -> Response:
        """Perform the sign-in operation."""
        return self._post(self.USER_SIGN_URL, {"gameId": 2})

    def _process_sign_action(
        self,
        action_name: str,
        action_method: Callable[[], Response],
        success_message: str,
        failure_message: str,
    ):
        """Handle the common logic for sign-in actions."""
        resp = action_method()
        # code=1511 为"请勿重复签到"，视为成功处理
        if resp.success or resp.code == 1511:
            msg = success_message if resp.success else f"{success_message}(重复签到)"
            self.result[action_name] = msg
            logger.info("{} -> {}", action_name, msg)
        elif self.is_token_expired_response(resp):
            self._raise_for_api_error(resp, action_name)
        else:
            self.exceptions.append(
                KurobbsClientException(
                    f"{failure_message} (code={resp.code}, msg={resp.msg})"
                )
            )

    def start(self):
        """Start the sign-in process."""
        self._process_sign_action(
            action_name="checkin",
            action_method=self.checkin,
            success_message="签到奖励签到成功",
            failure_message="签到奖励签到失败",
        )

        self._process_sign_action(
            action_name="sign_in",
            action_method=self.sign_in,
            success_message="社区签到成功",
            failure_message="社区签到失败",
        )

        self._log()

    @property
    def msg(self) -> str:
        return ", ".join(self.result.values()) + "!" if self.result else ""

    def _log(self):
        """Log the results and raise exceptions if any."""
        if msg := self.msg:
            logger.info(msg)
        if self.exceptions:
            raise KurobbsClientException("; ".join(map(str, self.exceptions)))


def _parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Auto check-in script for Kurobbs and Skyland."
    )
    parser.add_argument(
        "--check-kuro",
        action="store_true",
        help="Verify the configured Kurobbs TOKEN locally without running check-in or push.",
    )
    return parser.parse_args(argv)


def _run_kuro_check(settings: Settings) -> int:
    try:
        kurobbs = KurobbsClient(
            settings.token,
            devcode=settings.kuro_devcode,
            distinct_id=settings.kuro_distinct_id,
            source=settings.kuro_source,
        )
        summary = kurobbs.verify_token()
        logger.info(
            "库街区 Token 有效：userId={}, userName={}, 绑定角色数={}",
            summary["user_id"],
            summary["user_name"],
            summary["role_count"],
        )
        token_info = inspect_kuro_token(settings.token)
        if token_info:
            if "remaining_days" in token_info:
                logger.info("JWT 预计剩余天数: {:.1f} 天", token_info["remaining_days"])
            if "age_days" in token_info:
                logger.info("JWT 已创建约 {:.1f} 天", token_info["age_days"])
        if warning := build_token_expiry_warning(
            settings.token,
            settings.kuro_expire_warn_days,
            settings.kuro_max_age_warn_days,
        ):
            logger.warning(warning)
        return 0
    except KurobbsClientException as exc:
        logger.error("库街区 Token 校验失败: {}", exc)
        return 1


def main(argv: Optional[List[str]] = None):
    args = _parse_args(argv)

    # Configure logging as early as possible to avoid leaking secrets in GitHub Actions logs.
    raw_devcode = (os.getenv("KURO_DEVCODE") or "").strip()
    configure_logger(
        debug=parse_bool(os.getenv("DEBUG", "")),
        secrets=[
            os.getenv("TOKEN", ""),
            os.getenv("SKYLAND_TOKEN", ""),
            raw_devcode if raw_devcode != DEFAULT_KURO_DEVCODE else "",
            os.getenv("KURO_DISTINCT_ID", ""),
        ],
    )

    try:
        settings = Settings.load()
    except SettingsError as exc:
        logger.error(str(exc))
        sys.exit(1)

    if args.check_kuro:
        sys.exit(_run_kuro_check(settings))

    has_error = False
    summary_parts = []  # 汇总所有签到结果

    # --- 库街区签到 ---
    try:
        kurobbs = KurobbsClient(
            settings.token,
            devcode=settings.kuro_devcode,
            distinct_id=settings.kuro_distinct_id,
            source=settings.kuro_source,
        )
        kurobbs.start()
        if kurobbs.msg:
            summary_parts.append(f"【库街区】{kurobbs.msg}")
        if warning := build_token_expiry_warning(
            settings.token,
            settings.kuro_expire_warn_days,
            settings.kuro_max_age_warn_days,
        ):
            logger.warning(warning)
            summary_parts.append(f"【库街区】⚠️ {warning}")
    except KurobbsTokenExpiredException as e:
        logger.error(str(e))
        hint = "请在手机 Termux 运行 `python kuro_login.py --update-secret` 更新"
        if secrets_url := build_secrets_url():
            hint += f"，或前往 [GitHub Secrets]({secrets_url}) 手动更新"
        summary_parts.append(f"【库街区】🔑 {e}（{hint}）")
        has_error = True
    except KurobbsClientException as e:
        logger.error(str(e))
        summary_parts.append(f"【库街区】❌ {e}")
        has_error = True
    except Exception as e:  # noqa: BLE001
        logger.exception("An unexpected error occurred: {}", e)
        summary_parts.append(f"【库街区】❌ 异常: {e}")
        has_error = True

    # --- 森空岛签到 ---
    if settings.skyland_tokens:
        for idx, sk_token in enumerate(settings.skyland_tokens, 1):
            logger.info("森空岛签到 - 账号 {}/{}", idx, len(settings.skyland_tokens))
            try:
                skyland = SkylandClient(sk_token)
                skyland.start()
                if skyland.msg:
                    summary_parts.append(f"【森空岛 #{idx}】{skyland.msg}")
            except SkylandClientException as e:
                logger.error(str(e))
                summary_parts.append(f"【森空岛 #{idx}】❌ {e}")
                has_error = True
            except Exception as e:  # noqa: BLE001
                logger.exception("森空岛签到异常: {}", e)
                summary_parts.append(f"【森空岛 #{idx}】❌ 异常: {e}")
                has_error = True
    else:
        logger.info("未配置 SKYLAND_TOKEN，跳过森空岛签到")

    # --- 汇总推送 ---
    if summary_parts:
        title = "签到通知" if not has_error else "签到通知（有异常）"
        content = "\n".join(summary_parts)
        push(title, content)

    if has_error:
        sys.exit(1)


if __name__ == "__main__":
    main()
