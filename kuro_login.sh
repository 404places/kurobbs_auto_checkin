#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

SDK_LOGIN_URL="https://api.kurobbs.com/user/sdkLogin"
H5_LOGIN_URL="https://api.kurobbs.com/user/sdkLoginForH5"
USER_MINE_URL="https://api.kurobbs.com/user/mineV2"
ROLE_LIST_URL="https://api.kurobbs.com/gamer/role/default"
CHECKIN_WORKFLOW_FILE="auto_checkin.yaml"
DEFAULT_ENV_FILE="${SCRIPT_DIR}/.kuro_login.env"
DEFAULT_KURO_VERSION="2.2.0"
DEFAULT_KURO_VERSION_CODE="2200"
DEFAULT_KURO_SOURCE="android"

DIALOG_MODE=0
SAVE_CONFIG=0
UPDATE_SECRET=0
TRIGGER_CHECKIN=0
PRINT_TOKEN=0
NO_VERIFY=0

CLI_MOBILE=""
CLI_CODE=""
CLI_DEVCODE=""
CLI_DISTINCT_ID=""
CLI_SOURCE=""
CLI_REPO=""
ENV_FILE="$DEFAULT_ENV_FILE"

CFG_MOBILE=""
CFG_DEVCODE=""
CFG_DISTINCT_ID=""
CFG_SOURCE=""
CFG_REPO=""

usage() {
  cat <<EOF
用法: $(basename "$0") [选项]

使用库街区网页发送的短信验证码直接调用 sdkLogin 获取 Token（零 Python 依赖）。
适用于 Termux（支持 Termux:API 原生弹窗）与 Tasker。

选项:
  --mobile <num>        手机号（也可通过 KURO_MOBILE 或本地配置提供）
  --code <digits>       6 位短信验证码（Tasker 自动化可传入此参数）
  --devcode <id>        固定设备码 KURO_DEVCODE（留空则自动生成或复用本地配置）
  --distinct-id <id>    固定设备标识 KURO_DISTINCT_ID
  --source <type>       登录来源类型: android | ios | h5（默认 android）
  --repo <owner/repo>   目标 GitHub 仓库 owner/repo（默认使用当前 git 仓库）
  --env-file <path>     本地非敏感配置文件路径（默认 .kuro_login.env）
  --save-config         将手机号、固定 devcode/distinct_id、source 与仓库名保存到本地配置文件（不保存 TOKEN）
  --update-secret       通过 gh CLI 自动更新 GitHub Secrets（TOKEN / KURO_DEVCODE / KURO_DISTINCT_ID / KURO_SOURCE）
  --trigger-checkin     更新 Secret 后立即触发一次 ${CHECKIN_WORKFLOW_FILE} 补签（需配合 --update-secret）
  --print-token         在使用 --update-secret 时同时输出完整 Token
  --no-verify           跳过登录后对 mineV2 / 角色列表的可用性验证
  --dialog              使用 termux-dialog / termux-toast 弹出原生安卓交互界面
  -h, --help            显示此帮助信息
EOF
}

notify_toast() {
  local msg="$1"
  if [[ "$DIALOG_MODE" -eq 1 ]] && command -v termux-toast >/dev/null 2>&1; then
    termux-toast -g middle "$msg" >/dev/null 2>&1 || true
  fi
}

notify_system() {
  local title="$1"
  local msg="$2"
  if [[ "$DIALOG_MODE" -eq 1 ]] && command -v termux-notification >/dev/null 2>&1; then
    termux-notification --id "kurobbs-token-sync" --title "$title" --content "$msg" >/dev/null 2>&1 || true
  fi
}

fail() {
  local msg="$1"
  echo "错误: $msg" >&2
  notify_toast "失败: $msg"
  notify_system "库街区 Token 更新失败" "$msg"
  exit 1
}

require_cmd() {
  local cmd="$1"
  local hint="$2"
  if ! command -v "$cmd" >/dev/null 2>&1; then
    fail "缺少命令 '$cmd'。$hint"
  fi
}

mask_secret() {
  local val="$1"
  local len=${#val}
  if (( len <= 6 )); then
    printf '***'
  else
    printf '%s***%s' "${val:0:3}" "${val: -3}"
  fi
}

generate_hex_id() {
  local raw=""
  if [[ -r /proc/sys/kernel/random/uuid ]]; then
    IFS= read -r raw < /proc/sys/kernel/random/uuid || true
    raw="${raw//-/}"
    raw="${raw//$'\r'/}"
  fi
  if [[ -z "$raw" && -r /dev/urandom ]] && command -v od >/dev/null 2>&1; then
    raw="$(od -An -tx1 -N16 /dev/urandom | tr -d ' \t\r\n')"
  fi
  if [[ ! "$raw" =~ ^[A-Za-z0-9]{16,64}$ ]]; then
    fail "无法生成有效的随机设备标识。"
  fi
  printf '%s' "$raw"
}

validate_mobile() {
  local val="$1"
  if [[ ! "$val" =~ ^[0-9]{6,20}$ ]]; then
    fail "手机号格式不正确，应为 6-20 位数字。"
  fi
}

validate_sms_code() {
  local val="$1"
  if [[ ! "$val" =~ ^[0-9]{4,8}$ ]]; then
    fail "短信验证码格式不正确，应为 4-8 位数字。"
  fi
}

normalize_and_validate_source() {
  local val
  val="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  case "$val" in
    android|ios|h5) printf '%s' "$val" ;;
    *) fail "source 必须是 android、ios 或 h5 之一，收到: '$1'" ;;
  esac
}

validate_header_value() {
  local val="$1"
  local name="$2"
  if [[ -z "$val" ]]; then
    return 0
  fi
  if [[ ! "$val" =~ ^[A-Za-z0-9._-]{8,128}$ ]]; then
    fail "${name} 必须是 8-128 位字母、数字、'.'、'_' 或 '-'。"
  fi
}

validate_repo() {
  local val="$1"
  if [[ -z "$val" ]]; then
    return 0
  fi
  if [[ "$val" == -* ]] || [[ ! "$val" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
    fail "仓库名格式应为 owner/repo。"
  fi
}

trim_ws() {
  local s="$1"
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "$s"
}

strip_matching_quotes() {
  local s="$1"
  local len=${#s}
  if (( len >= 2 )); then
    if [[ "${s:0:1}" == '"' && "${s: -1}" == '"' ]]; then
      s="${s:1:len-2}"
    elif [[ "${s:0:1}" == "'" && "${s: -1}" == "'" ]]; then
      s="${s:1:len-2}"
    fi
  fi
  printf '%s' "$s"
}

load_env_file() {
  local path="$1"
  [[ -f "$path" ]] || return 0
  local line key val
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    line="$(trim_ws "$line")"
    [[ -z "$line" || "$line" == \#* || "$line" != *=* ]] && continue
    key="$(trim_ws "${line%%=*}")"
    val="$(trim_ws "${line#*=}")"
    val="$(strip_matching_quotes "$val")"
    case "$key" in
      KURO_MOBILE) CFG_MOBILE="$val" ;;
      KURO_DEVCODE) CFG_DEVCODE="$val" ;;
      KURO_DISTINCT_ID) CFG_DISTINCT_ID="$val" ;;
      KURO_SOURCE) CFG_SOURCE="$val" ;;
      GITHUB_REPOSITORY) CFG_REPO="$val" ;;
      *) ;; # Strictly ignore non-allowlisted keys
    esac
  done < "$path"
}

save_env_file() {
  local path="$1"
  local mobile="$2"
  local devcode="$3"
  local distinct_id="$4"
  local source="$5"
  local repo="$6"
  local dir
  dir="$(dirname -- "$path")"
  mkdir -p "$dir"
  (
    umask 077
    {
      echo "# Local config for kuro_login.sh (never stores TOKEN or SMS code)"
      [[ -n "$mobile" ]] && printf 'KURO_MOBILE=%s\n' "$mobile"
      [[ -n "$devcode" ]] && printf 'KURO_DEVCODE=%s\n' "$devcode"
      [[ -n "$distinct_id" ]] && printf 'KURO_DISTINCT_ID=%s\n' "$distinct_id"
      [[ -n "$source" ]] && printf 'KURO_SOURCE=%s\n' "$source"
      [[ -n "$repo" ]] && printf 'GITHUB_REPOSITORY=%s\n' "$repo"
    } > "$path"
  )
  chmod 600 "$path"
}

resolve_value() {
  local cli_val="$1"
  local env_val="$2"
  local cfg_val="$3"
  local default_val="${4:-}"
  if [[ -n "$cli_val" ]]; then
    printf '%s' "$cli_val"
  elif [[ -n "$env_val" ]]; then
    printf '%s' "$env_val"
  elif [[ -n "$cfg_val" ]]; then
    printf '%s' "$cfg_val"
  else
    printf '%s' "$default_val"
  fi
}

DIALOG_TEXT=""

prompt_dialog_text() {
  local title="$1"
  local hint="$2"
  local numeric="${3:-0}"
  local raw dialog_err rc text
  local -a args=(text -t "$title" -i "$hint")
  if [[ "$numeric" -eq 1 ]]; then
    args+=(-n)
  fi
  if ! raw="$(termux-dialog "${args[@]}" < /dev/null)"; then
    fail "调用 termux-dialog 失败，请确认已安装 Termux:API 应用与 termux-api 包。"
  fi
  dialog_err="$(printf '%s' "$raw" | jq -r '.error // empty' 2>/dev/null || true)"
  if [[ -n "$dialog_err" ]]; then
    fail "termux-dialog 返回错误: ${dialog_err}"
  fi
  rc="$(printf '%s' "$raw" | jq -r '.code // empty' 2>/dev/null || true)"
  if [[ -z "$rc" ]]; then
    fail "termux-dialog 未返回有效结果，请检查是否已给 Termux:API 授予「显示在其他应用上层 / 后台弹出界面」权限。"
  fi
  # termux-dialog text returns code=-1 on OK (DialogInterface.BUTTON_POSITIVE) and 0 on some widgets.
  if [[ "$rc" != "-1" && "$rc" != "0" ]]; then
    echo "已取消。"
    notify_toast "已取消"
    exit 0
  fi
  text="$(printf '%s' "$raw" | jq -r '.text // empty' 2>/dev/null || true)"
  DIALOG_TEXT="$(trim_ws "$text")"
}

build_curl_headers() {
  local source="$1"
  local devcode="$2"
  local distinct_id="$3"
  local token="${4:-}"

  CURL_HEADERS=()
  case "$source" in
    android)
      CURL_HEADERS+=(
        -H "osversion: Android"
        -H "devcode: ${devcode}"
        -H "countrycode: CN"
        -H "ip: 10.0.2.233"
        -H "model: 2211133C"
        -H "source: android"
        -H "lang: zh-Hans"
        -H "version: ${DEFAULT_KURO_VERSION}"
        -H "versioncode: ${DEFAULT_KURO_VERSION_CODE}"
        -H "content-type: application/x-www-form-urlencoded; charset=utf-8"
        -H "user-agent: okhttp/3.11.0"
      )
      ;;
    ios)
      CURL_HEADERS+=(
        -H "osversion: iOS"
        -H "devcode: ${devcode}"
        -H "countrycode: CN"
        -H "source: ios"
        -H "lang: zh-Hans"
        -H "version: ${DEFAULT_KURO_VERSION}"
        -H "versioncode: ${DEFAULT_KURO_VERSION_CODE}"
        -H "content-type: application/x-www-form-urlencoded; charset=utf-8"
        -H "user-agent: KuroGameBox/${DEFAULT_KURO_VERSION}"
      )
      ;;
    h5)
      CURL_HEADERS+=(
        -H "devcode: ${devcode}"
        -H "source: h5"
        -H "lang: zh-Hans"
        -H "content-type: application/x-www-form-urlencoded; charset=utf-8"
        -H "origin: https://www.kurobbs.com"
        -H "referer: https://www.kurobbs.com/"
        -H "user-agent: Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36"
      )
      ;;
  esac
  if [[ -n "$distinct_id" ]]; then
    CURL_HEADERS+=(-H "distinct_id: ${distinct_id}")
  fi
  if [[ -n "$token" ]]; then
    CURL_HEADERS+=(-H "token: ${token}")
  fi
}

sdk_login() {
  local mobile="$1"
  local code="$2"
  local devcode="$3"
  local distinct_id="$4"
  local source="$5"
  [[ -n "$devcode" ]] || fail "devcode 不能为空。"
  local url="$SDK_LOGIN_URL"
  if [[ "$source" == "h5" ]]; then
    url="$H5_LOGIN_URL"
  fi

  build_curl_headers "$source" "$devcode" "$distinct_id"

  local body
  if ! body="$(curl -fsS --compressed --max-time 15 \
    "${CURL_HEADERS[@]}" \
    --data-urlencode "code=${code}" \
    --data-urlencode "devCode=${devcode}" \
    --data-urlencode "gameList=" \
    --data-urlencode "mobile=${mobile}" \
    "$url")"; then
    fail "登录请求失败，请检查网络连接。"
  fi

  local resp_code resp_msg token
  resp_code="$(printf '%s' "$body" | jq -r '.code // empty' 2>/dev/null || true)"
  resp_msg="$(printf '%s' "$body" | jq -r '.msg // "未知错误"' 2>/dev/null || printf '未知错误')"
  if [[ -z "$resp_code" ]]; then
    fail "登录响应不是有效的 JSON。"
  fi
  if [[ "$resp_code" != "200" ]]; then
    fail "登录失败 (code=${resp_code}, msg=${resp_msg})"
  fi

  token="$(printf '%s' "$body" | jq -r '.data.token // empty' 2>/dev/null || true)"
  if [[ -z "$token" ]]; then
    fail "登录成功但响应中缺少 token。"
  fi
  printf '%s' "$token"
}

verify_kuro_token() {
  local token="$1"
  local devcode="$2"
  local distinct_id="$3"
  local source="$4"

  build_curl_headers "$source" "$devcode" "$distinct_id" "$token"

  local mine_body mine_code mine_msg user_id user_name
  if ! mine_body="$(curl -fsS --compressed --max-time 15 \
    "${CURL_HEADERS[@]}" \
    --data-urlencode "type=1" \
    "$USER_MINE_URL")"; then
    fail "验证 Token（获取用户信息）请求失败。"
  fi

  mine_code="$(printf '%s' "$mine_body" | jq -r '.code // empty' 2>/dev/null || true)"
  mine_msg="$(printf '%s' "$mine_body" | jq -r '.msg // "未知错误"' 2>/dev/null || printf '未知错误')"
  if [[ "$mine_code" != "200" ]]; then
    fail "获取用户信息失败 (code=${mine_code:-unknown}, msg=${mine_msg})"
  fi

  user_id="$(printf '%s' "$mine_body" | jq -r '.data.mine.userId // 0' 2>/dev/null || printf '0')"
  user_name="$(printf '%s' "$mine_body" | jq -r '.data.mine.userName // ""' 2>/dev/null || true)"

  local role_count="0"
  if [[ -n "$user_id" && "$user_id" != "0" && "$user_id" != "null" ]]; then
    local role_body role_code role_msg
    if ! role_body="$(curl -fsS --compressed --max-time 15 \
      "${CURL_HEADERS[@]}" \
      --data-urlencode "queryUserId=${user_id}" \
      "$ROLE_LIST_URL")"; then
      fail "验证 Token（获取角色列表）请求失败。"
    fi
    role_code="$(printf '%s' "$role_body" | jq -r '.code // empty' 2>/dev/null || true)"
    role_msg="$(printf '%s' "$role_body" | jq -r '.msg // "未知错误"' 2>/dev/null || printf '未知错误')"
    if [[ "$role_code" != "200" ]]; then
      fail "获取角色列表失败 (code=${role_code:-unknown}, msg=${role_msg})"
    fi
    role_count="$(printf '%s' "$role_body" | jq -r '(.data.defaultRoleList // []) | length' 2>/dev/null || printf '0')"
  fi

  echo "Token 验证通过：userId=${user_id}, userName=${user_name}, 绑定角色数=${role_count}"
}

set_github_secret() {
  local name="$1"
  local value="$2"
  local repo="$3"
  case "$name" in
    TOKEN|KURO_DEVCODE|KURO_DISTINCT_ID|KURO_SOURCE) ;;
    *) fail "不允许更新的 Secret 名称: ${name}" ;;
  esac
  validate_repo "$repo"

  local -a cmd=(gh secret set "$name")
  if [[ -n "$repo" ]]; then
    cmd+=(--repo "$repo")
  fi

  local err_out
  if ! err_out="$(printf '%s' "$value" | "${cmd[@]}" 2>&1)"; then
    fail "更新 GitHub Secret ${name} 失败: ${err_out:-未知错误}"
  fi
}

trigger_checkin_workflow() {
  local repo="$1"
  validate_repo "$repo"

  local -a cmd=(gh workflow run "$CHECKIN_WORKFLOW_FILE")
  if [[ -n "$repo" ]]; then
    cmd+=(--repo "$repo")
  fi

  local err_out
  if ! err_out="$("${cmd[@]}" < /dev/null 2>&1)"; then
    fail "触发工作流 ${CHECKIN_WORKFLOW_FILE} 失败: ${err_out:-未知错误}"
  fi
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --mobile)
        [[ $# -ge 2 ]] || fail "--mobile 需要参数值。"
        CLI_MOBILE="$2"
        shift 2
        ;;
      --code)
        [[ $# -ge 2 ]] || fail "--code 需要参数值。"
        CLI_CODE="$2"
        shift 2
        ;;
      --devcode)
        [[ $# -ge 2 ]] || fail "--devcode 需要参数值。"
        CLI_DEVCODE="$2"
        shift 2
        ;;
      --distinct-id)
        [[ $# -ge 2 ]] || fail "--distinct-id 需要参数值。"
        CLI_DISTINCT_ID="$2"
        shift 2
        ;;
      --source)
        [[ $# -ge 2 ]] || fail "--source 需要参数值。"
        CLI_SOURCE="$2"
        shift 2
        ;;
      --repo)
        [[ $# -ge 2 ]] || fail "--repo 需要参数值。"
        CLI_REPO="$2"
        shift 2
        ;;
      --env-file)
        [[ $# -ge 2 ]] || fail "--env-file 需要参数值。"
        ENV_FILE="$2"
        shift 2
        ;;
      --save-config)
        SAVE_CONFIG=1
        shift
        ;;
      --update-secret)
        UPDATE_SECRET=1
        shift
        ;;
      --trigger-checkin)
        TRIGGER_CHECKIN=1
        shift
        ;;
      --print-token)
        PRINT_TOKEN=1
        shift
        ;;
      --no-verify)
        NO_VERIFY=1
        shift
        ;;
      --dialog)
        DIALOG_MODE=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        fail "未知参数: $1（使用 --help 查看帮助）"
        ;;
    esac
  done
}

main() {
  parse_args "$@"

  require_cmd curl "Termux 可运行: pkg install curl jq gh termux-api"
  require_cmd jq "Termux 可运行: pkg install curl jq gh termux-api"
  if [[ "$UPDATE_SECRET" -eq 1 || "$TRIGGER_CHECKIN" -eq 1 ]]; then
    require_cmd gh "Termux 可运行: pkg install gh && gh auth login"
  fi
  if [[ "$DIALOG_MODE" -eq 1 ]]; then
    require_cmd termux-dialog "请确认已安装 Termux:API 应用并运行: pkg install termux-api"
  fi

  load_env_file "$ENV_FILE"

  local source devcode distinct_id repo mobile code token
  source="$(resolve_value "$CLI_SOURCE" "${KURO_SOURCE:-}" "$CFG_SOURCE" "$DEFAULT_KURO_SOURCE")"
  source="$(normalize_and_validate_source "$source")"

  devcode="$(resolve_value "$CLI_DEVCODE" "${KURO_DEVCODE:-}" "$CFG_DEVCODE")"
  devcode="$(trim_ws "$devcode")"
  validate_header_value "$devcode" "KURO_DEVCODE"
  if [[ -z "$devcode" ]]; then
    devcode="$(generate_hex_id)"
  fi

  distinct_id="$(resolve_value "$CLI_DISTINCT_ID" "${KURO_DISTINCT_ID:-}" "$CFG_DISTINCT_ID")"
  distinct_id="$(trim_ws "$distinct_id")"
  validate_header_value "$distinct_id" "KURO_DISTINCT_ID"
  if [[ -z "$distinct_id" ]]; then
    distinct_id="$(generate_hex_id)"
  fi

  repo="$(resolve_value "$CLI_REPO" "${GITHUB_REPOSITORY:-}" "$CFG_REPO")"
  repo="$(trim_ws "$repo")"
  validate_repo "$repo"

  mobile="$(resolve_value "$CLI_MOBILE" "${KURO_MOBILE:-}" "$CFG_MOBILE")"
  mobile="$(trim_ws "$mobile")"
  if [[ -z "$mobile" ]]; then
    if [[ "$DIALOG_MODE" -eq 1 ]]; then
      prompt_dialog_text "库街区登录" "请输入手机号" 1
      mobile="$DIALOG_TEXT"
    elif [[ -t 0 ]]; then
      printf '请输入库街区手机号: '
      IFS= read -r mobile
      mobile="$(trim_ws "$mobile")"
    else
      fail "非交互模式下缺少手机号，请通过 --mobile、KURO_MOBILE 或 --save-config 配置。"
    fi
  fi
  validate_mobile "$mobile"

  code="$(trim_ws "$CLI_CODE")"
  if [[ -z "$code" ]]; then
    if [[ "$DIALOG_MODE" -eq 1 ]]; then
      prompt_dialog_text "库街区更新 Token" "请输入 6 位短信验证码（勿点网页登录）" 1
      code="$DIALOG_TEXT"
    elif [[ -t 0 ]]; then
      echo "请先在浏览器打开 https://www.kurobbs.com/mc/home/ 获取短信验证码（不要点网页登录）。"
      printf '请输入收到的短信验证码: '
      IFS= read -r code
      code="$(trim_ws "$code")"
    else
      fail "非交互模式下缺少短信验证码，请传入 --code。"
    fi
  fi
  validate_sms_code "$code"

  if [[ "$SAVE_CONFIG" -eq 1 ]]; then
    save_env_file "$ENV_FILE" "$mobile" "$devcode" "$distinct_id" "$source" "$repo"
    echo "已保存本地配置到 ${ENV_FILE}（权限 600，不包含 TOKEN/验证码）。"
  fi

  token="$(sdk_login "$mobile" "$code" "$devcode" "$distinct_id" "$source")"
  echo "登录成功，已获取新 Token（预览: $(mask_secret "$token")）。"

  if [[ "$NO_VERIFY" -eq 0 ]]; then
    verify_kuro_token "$token" "$devcode" "$distinct_id" "$source"
  fi

  if [[ "$UPDATE_SECRET" -eq 1 ]]; then
    set_github_secret "TOKEN" "$token" "$repo"
    set_github_secret "KURO_DEVCODE" "$devcode" "$repo"
    set_github_secret "KURO_DISTINCT_ID" "$distinct_id" "$repo"
    set_github_secret "KURO_SOURCE" "$source" "$repo"
    echo "已自动更新 GitHub Secrets: TOKEN, KURO_DEVCODE, KURO_DISTINCT_ID, KURO_SOURCE。"

    local done_msg="GitHub Secrets 已更新（$(mask_secret "$token")）"
    if [[ "$TRIGGER_CHECKIN" -eq 1 ]]; then
      trigger_checkin_workflow "$repo"
      echo "已触发工作流 ${CHECKIN_WORKFLOW_FILE} 进行补签。"
      done_msg="GitHub Secrets 已更新并已触发补签"
    fi

    notify_toast "$done_msg"
    notify_system "库街区 Token 已更新" "$done_msg"

    if [[ "$PRINT_TOKEN" -eq 1 ]]; then
      echo ""
      echo "TOKEN=${token}"
    fi
  else
    notify_toast "已获取新 Token（$(mask_secret "$token")）"
    echo ""
    echo "请将以下值配置到 GitHub Secrets："
    echo "TOKEN=${token}"
    echo "KURO_DEVCODE=${devcode}"
    echo "KURO_DISTINCT_ID=${distinct_id}"
    echo "KURO_SOURCE=${source}"
  fi
}

main "$@"
