# 库街区 Auto Sign Job

你可以在每天指定的时间自动运行签到脚本(包含社区签到和奖励签到)，而无需手动操作。

## 如何使用

### 1. Fork 仓库

首先，点击右上角的 `Fork` 按钮，将这个仓库 Fork 到你自己的 GitHub 账户下。

### 2. 设置 GitHub Secrets

为了确保签到脚本能够正常运行，你需要将必要的敏感信息存储在 GitHub Secrets 中：

1. 进入你 Fork 后的仓库页面。
2. 点击 `Settings` 选项卡。
3. 在左侧菜单中选择 `Secrets and variables` > `Actions`。
4. 点击 `New repository secret` 按钮。
5. 在 `Name` 字段中输入 `TOKEN`，在 `Value` 字段中输入你的签到脚本所需的 token。
6. 点击 `Add secret` 保存。

#### 可选环境变量（建议配合固定设备指纹）

| 环境变量 | 说明 | 默认值 |
| - | - | - |
| `KURO_DEVCODE` | 固定设备码（建议与 `kuro_login.py` 登录时一致） | 内置兼容值 |
| `KURO_DISTINCT_ID` | 固定设备标识（与 `kuro_login.py` 保持一致） | 空 |
| `KURO_SOURCE` | 客户端来源（`android` / `ios` / `h5`） | `android` |
| `KURO_EXPIRE_WARN_DAYS` | JWT `exp` 剩余天数低于此值时提前提醒（`0` 关闭） | `7` |
| `KURO_MAX_AGE_WARN_DAYS` | JWT 无 `exp` 时按创建时间提醒天数（`0` 关闭） | `60` |

### 2.1 免模拟器 / 免抓包获取与更新 Token

库街区 Token 通常每 2～3 个月会自然过期。参考 [mxyooR/Kuro_login](https://github.com/mxyooR/Kuro_login) 的 `sdkLogin` 方式，可以复用网页端短信验证码直接换取 Token，无需安卓模拟器或 Root 抓包。

#### 方式一：手机 Termux + 桌面弹窗一键更新（推荐，零 Python 依赖，仅约 50MB）

使用 [`kuro_login.sh`](kuro_login.sh)（只依赖 `curl`、`jq`、`gh` 和 `termux-api`，无需安装约 670MB 的 Python 环境）：

1. **安装同源插件**：确保 `Termux`、`Termux:API`、`Termux:Widget` 来自同一发行源（例如全部从 F-Droid 安装，或全部从 GitHub Releases 安装，否则会签名冲突）。
2. **Termux 一次性准备**：

   ```bash
   pkg update && pkg install -y curl jq gh termux-api
   gh auth login
   ```

   然后克隆仓库（或仅下载 [`kuro_login.sh`](kuro_login.sh) 并 `chmod +x kuro_login.sh`）。

3. **首次配置与同步**（本地 `.kuro_login.env` 权限为 `600`，**不保存 `TOKEN` 或短信验证码**）：
   - 手机浏览器打开 [库街区网页版](https://www.kurobbs.com/mc/home/)，输入手机号点击「获取验证码」（**不要点击网页上的登录按钮**）。
   - 回到 Termux 运行（如果是单文件部署请加上 `--repo 你的用户名/仓库名`）：

     ```bash
     ./kuro_login.sh --save-config --repo 你的用户名/仓库名 --update-secret --trigger-checkin
     ```

   - 按提示输入手机号和短信验证码后，脚本会自动完成 `sdkLogin`、验证角色列表、更新仓库 Secrets（`TOKEN` / `KURO_DEVCODE` / `KURO_DISTINCT_ID` / `KURO_SOURCE`）并触发一次补签。

4. **添加手机桌面弹窗快捷方式（Termux:Widget）**：

   > 注意：需放在 `~/.shortcuts/`（**不要**放在 `~/.shortcuts/tasks/` 后台目录，否则 Android 会拦截后台拉起 `termux-dialog` 弹窗）。

   ```bash
   mkdir -p ~/.shortcuts
   cat <<'EOF' > ~/.shortcuts/update_token.sh
   #!/data/data/com.termux/files/usr/bin/bash
   "$HOME/kuro_login.sh" --dialog --update-secret --trigger-checkin
   EOF
   chmod +x ~/.shortcuts/update_token.sh
   ```

   （若你是整仓克隆在 `~/kurobbs_auto_checkin`，把上面的路径改为 `"$HOME/kurobbs_auto_checkin/kuro_login.sh"`。）
   在手机桌面添加 `Termux:Widget` 小组件并选择 `update_token.sh`。以后 Token 过期时：
   - 浏览器点「获取验证码」（不点登录）→ 点桌面图标 → 原生弹窗输入 6 位验证码 → 弹窗提示更新并补签完成。

5. **可选：配合 Tasker + Termux:Tasker 半自动更新**：
   - 当 Tasker 监听到包含库街区短信验证码的通知并提取 6 位数字 `%code` 后，可直接非交互调用：

     ```bash
     ./kuro_login.sh --code "$1" --update-secret --trigger-checkin
     ```

#### 方式二：电脑端 Python 脚本（仅需 `requests`）

[`kuro_login.py`](kuro_login.py) 仅依赖 `requests`（无需安装 `pydantic` / `cryptography`），适合在电脑端快速获取或更新 Token：

```bash
pip install requests
python kuro_login.py --save-config --update-secret --trigger-checkin
```

本地快速校验当前 `TOKEN` 是否有效（需完整依赖 `requirements.txt`）：

```bash
TOKEN="你的token" python auto_checkin.py --check-kuro
```

### 3. 修改脚本（可选）

如果你需要修改签到脚本的逻辑，可以编辑 [`auto_checkin.py`](auto_checkin.py) 文件。

### 4. 触发工作流

#### 自动触发

工作流已经配置为每天北京时间早上 6 点（UTC 时间 22:00）自动运行。你无需手动操作，只需确保仓库中的代码和 Secrets 配置正确即可。

#### 手动触发

如果你想立即运行工作流，可以手动触发：

1. 进入你 Fork 后的仓库页面。
2. 点击 `Actions` 选项卡。
3. 在左侧菜单中选择 `Auto Sign Job`。
4. 点击右上角的 `Run workflow` 按钮，选择 `Run workflow` 即可手动触发。

### 5. 查看运行结果

每次工作流运行后，你可以在 `Actions` 选项卡中查看运行结果。如果签到成功，你应该能够看到相应的日志输出。签到失败则会报错。

### 6. 第三方结果推送（可选）


|推送渠道|必需环境变量|	可选环境变量|
|-|-|-|
|Telegram	|TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID	|TELEGRAM_API_URL, TELEGRAM_HTTP_PROXY
|企业微信应用	|WECOM_CORPID, WECOM_SECRET, WECOM_AGENTID	|WECOM_TOUSER (默认 @all)
|企业微信机器人	|WECOM_ROBOT_KEY	|-
|钉钉机器人	|DINGTALK_ACCESS_TOKEN	|DINGTALK_SECRET (加签密钥)
|飞书机器人	|FEISHU_BOT_TOKEN	|-
Gotify	|GOTIFY_URL, GOTIFY_TOKEN	|-

## 注意事项

- 确保 `TOKEN` 的安全性，不要将其直接写在代码中。
- 如果需要修改定时任务的执行时间，可以编辑 [`.github/workflows/auto_sign.yaml`](.github/workflows/auto_checkin.yaml) 文件中的
  `cron` 表达式。
- 如需查看更详细的排查日志，可以在 Secrets 中添加 `DEBUG=true`，日志会自动对 TOKEN、Bark、Server酱等敏感值进行脱敏。

## 特别感谢

本项目的签到脚本部分参考了 [TomyJan-API-Collection](https://github.com/TomyJan/Kuro-API-Collection) 的 API 实现。感谢TomyJan
的开源贡献

## 贡献

如果你有任何改进建议或发现问题，欢迎提交 Issue 或 Pull Request.
