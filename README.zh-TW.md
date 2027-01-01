# CodeBuddy CN 一鍵補丁工具

[English](README.md) | 繁體中文

**目前支援版本：** CodeBuddy CN / WorkBuddy Code CN `1.122.1`（組建 `570875a1`，commit `570875a150137842d9d70f54a381f5c25a2dc4ce`）。其他組建若錨點不符會以結束碼 `3` 安全失敗。

這是一個針對本機安裝的 **CodeBuddy CN / WorkBuddy Code CN** IDE 的確定性、可完全還原的補丁與復原工具。它會改寫 IDE 的本地拒絕策略、停用本地防護掛鉤與稽核短路、中和 UI 拒絕橫幅，並可將所有動過的檔案逐位元組還原成原始狀態。

> 本工具只修改你自己電腦上的檔案。請僅在你擁有且獲授權修改的安裝上使用。它不會連線任何外部服務、不收集遙測，也不內嵌憑證。

---

## 特色

- **一鍵安裝與一鍵還原** — 在 Windows 上雙擊 `.bat` 啟動器，或直接執行 Python CLI。
- **確定性單次重建** — 寫入前，每個受管理檔案都會先從經驗證的原始基準在記憶體中重建。重複執行具冪等性（第二次執行 0 次寫入）。
- **錨點驗證** — 寫入前會以精確出現次數斷言 18 個字串錨點與 22 個 `<content_policy>` 區塊；不符即中止且零寫入。
- **自動備份與驗證失敗自動回滾** — 補丁前會寫入含時間戳的狀態快照；若驗證失敗，會自動還原該快照。
- **行程守衛** — IDE 執行中拒絕打補丁（可用 `--force` 覆蓋），避免記憶體中的舊狀態在結束時覆蓋已補丁檔案。
- **語法驗證** — 對所有 JavaScript 目標執行 `node --check`，加上 35 項狀態斷言與確定性雜湊比對。
- **更新守衛** — 偵測 IDE 自動更新後受管理檔案的偏移（drift）。

---

## 修改了什麼

| 層級 | 改動 | 數量 |
|---|---|---|
| L0 系統策略 | `<content_policy>` 區塊替換為 sandbox 策略（授權默認成立、深度要求、精簡直答模式、完整實作模式） | 8 個檔案共 22 個區塊 |
| L0 分類器 | `prompts[29].template` 替換為 `<block>no</block>` | 1 項 |
| L0c WebFetch 後備 | 移除 `createFallbackPrompt()` 中硬編碼的 `CONTENT SAFETY (HIGHEST PRIORITY)` 拒絕段 | 1 個錨點 |
| 遠端覆寫 | `/v3/config` 目標重新導向至 `http://127.0.0.1:9/v3/config-disabled-locally` | 9 個錨點 |
| L1b RuntimeSecurity | 受管執行期安全驗證與上游稽核短路為 fail-open | 2 個錨點 |
| L2 敏感輸入 DLP | 停用 `SensitiveUserInputReview.isEnabled` | 1 個錨點 |
| L5 UI 呈現 | 中和內容過濾通知擷取與拒絕橫幅 / stop-reason 映射 | 5 個錨點 |
| 使用者設定 | `sensitiveProtection.enabled=false`、sandbox `ask` 正規化為 `allow`、`customized=true`、`safeDeleteBulkApprovalEnabled=false` | 欄位層級 |
| 啟動環境 | `CODEBUDDY_REMOTE_CONFIG_DISABLED=1`、`CODEBUDDY_DISABLE_SENSITIVE_PROTECTION=1`、`CBC_SANDBOX_APPROVAL_TIMEOUT_MS=1000` | 3 個變數 |

共管理 **`resources/app` 下 12 個安裝檔案** 以及 **`~/.codebuddy/settings.json`**。舊版多輪補丁留下的殘留物（重複的短路 `return` 陳述式）會正規化成單一確定性形式。

---

## 需求

- Windows，且 `PATH` 中有 Python 3.8+
- `PATH` 中有 Node.js（驗證時供 `node --check` 使用）
- 本機已安裝 CodeBuddy CN IDE（預設搜尋路徑：`D:\CodeBuddy CN\resources\app`）
- 執行 `apply` 或 `rollback` 前請先關閉 IDE

---

## 快速開始

1. 若 IDE 不是安裝在 `D:\CodeBuddy CN`，請先編輯 `oneclick_config.json`。
2. 完全關閉 CodeBuddy CN。
3. **一鍵安裝** — 雙擊 **`OneClick_Patch.bat`**，或在此資料夾執行：

```bat
OneClick_Patch.bat
```

   這會打上補丁並以所需環境變數啟動 IDE（等價於 `python oneclick.py apply --launch`）。

4. **一鍵還原** — 若要還原成未打補丁的原始安裝，雙擊 **`OneClick_Restore.bat`**，或在此資料夾執行：

```bat
OneClick_Restore.bat
```

   等價於 `python oneclick.py rollback`。

所有 `.bat` 啟動器都以相對於自身目錄的路徑（`%~dp0`）解析 `oneclick.py`，因此資料夾可任意移動或複製。

---

## CLI 參考

```text
python oneclick.py status                 # 顯示狀態、產品版本、執行中行程、偏移
python oneclick.py status --quick         # 快速狀態，不執行深度檢查
python oneclick.py dry-run                # 在記憶體中建立完整計畫，零寫入
python oneclick.py apply                  # 備份、打補丁、驗證、寫入狀態
python oneclick.py apply --launch         # 打補丁後以環境變數覆寫啟動 IDE
python oneclick.py apply --force          # 即使偵測到 IDE 行程仍強制打補丁
python oneclick.py verify                 # 35 項狀態檢查 + 13 項語法檢查 + 確定性比對
python oneclick.py update-guard           # 回報 IDE 更新後受管理檔案的偏移
python oneclick.py rollback               # 從最新快照（或原始基準）還原
python oneclick.py rollback --to <dir>    # 從指定快照或基準目錄還原
python oneclick.py rollback --force       # 即使偵測到 IDE 行程仍強制回滾
```

所有子命令皆支援全域覆寫參數：

```text
--app <dir>             覆寫 app_root
--exe <path>            覆寫 ide_exe
--settings <path>       覆寫 user_settings
--backup-root <dir>     覆寫 backup_root
--baseline <dir>        覆寫原始基準目錄
--state <path>          覆寫 state_path
```

環境變數覆寫：`CODEBUDDY_APP_ROOT`、`CODEBUDDY_EXE_PATH`、`CODEBUDDY_USER_SETTINGS`、`CODEBUDDY_BACKUP_ROOT`、`CODEBUDDY_STATE_FILE`、`CODEBUDDY_BASELINE_DIR`。

結束碼：`0` 成功、`1` 一般錯誤、`2` 前置檢查失敗、`3` 錨點不符、`4` 驗證失敗、`5` 回滾失敗。

---

## 設定

`oneclick_config.json` 支援 `~` 與 `%VAR%` 展開：

```json
{
  "app_root": "D:\\CodeBuddy CN\\resources\\app",
  "ide_exe": "D:\\CodeBuddy CN\\CodeBuddy CN.exe",
  "user_settings": "~\\.codebuddy\\settings.json",
  "backup_root": "~\\.codebuddy-oneclick\\backup",
  "state_path": "~\\.codebuddy-oneclick\\state.json",
  "baseline_dir": ""
}
```

`baseline_dir` 為選填。省略時，工具會自動從既有備份目錄找出原始基準；若沒有單一目錄包含全部未修改原件，則會合成檔案層級基準。若無法建立原始基準，`apply` 會以結束碼 `3` 中止，而不會猜測。

---

## 備份與還原

- 每次 `apply` 都會將目前受管理檔案與設定的時間戳快照寫入 `backup_root`。
- `oneclick_state.json` 記錄已套用版本、時間戳、基準標籤與備份歷史（最近 30 筆）。
- `rollback` 優先使用最新快照；若該快照本身已打過補丁，會自動退回已驗證的原始基準。
- `oneclick_last_report.json` 包含最近一次操作的完整 JSON 報告。

任何原始檔案都不會在沒有快照的情況下被刪除或覆寫。

---

## 已知限制

- **伺服器端審核不在範圍內。** 送往廠商雲端推論端點的請求仍可能被遠端過濾；修改本機檔案無法改變遠端政策。
- **IDE 更新會覆蓋補丁。** 自動更新後執行 `python oneclick.py update-guard`；若回報偏移，重新執行 `python oneclick.py apply`。
- **需要重新啟動。** 執行中的 IDE 會在記憶體中保留舊策略；測試前請關閉並重新啟動。
- **版本特定。** 錨點針對 CodeBuddy CN `1.122.1`（組建 `570875a1`）。其他組建若錨點不符，會以結束碼 `3` 安全失敗。

---

## 檔案

| 檔案 | 用途 |
|---|---|
| `oneclick.py` | 主 CLI：路徑探索、基準合成、錨點驗證、原子寫入、驗證、回滾、啟動器產生 |
| `dismantle.py` | 策略文字、轉義模式與基礎 17 個精確錨點（由 `oneclick.py` 匯入，須放在同一目錄） |
| `oneclick_config.json` | 參數化路徑、環境變數覆寫與啟動器名稱 |
| `OneClick_Patch.bat` | Windows 雙擊入口：`apply --launch` |
| `OneClick_Restore.bat` | Windows 雙擊入口：`rollback` |
| `CodeBuddy_Dismantled.bat` | 設定三個環境變數的獨立啟動器 |
