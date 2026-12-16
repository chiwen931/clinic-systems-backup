# 完美境界牙醫診所系統私有備份

建立日期：2026-12-16

這個 repository 只備份程式、部署說明與操作手冊，不包含正式資料庫、病患資料、員工密碼、Cloudflare 密鑰或任何 secret 值。

## 內容

- `scheduling/current/`：排班打卡系統強制掃 QR 版前後端與部署說明。
- `scheduling/rollback/`：排班打卡舊版前端，必要時可恢復定位打卡。
- `scheduling/manuals/`：排班打卡完整版與一般助理版操作手冊。
- `inventory/current/`：材料庫存系統目前部署組合（新增人員下拉選單版前端＋D1 降讀取 15 秒版後端）。
- `inventory/manuals/`：材料庫存操作手冊。
- `inventory/docs/`：審查、部署與驗證文件。

## 安全處理

- 排班打卡程式內的預設管理者／專用機密碼已改為 `CHANGE_ME_BEFORE_DEPLOY`，部署前必須換成正式密碼。
- 材料庫存程式內的種子使用者 Email 已改為 `user@example.invalid`。
- `QR_SECRET`、`SESSION_SECRET` 等密鑰只應放在 Cloudflare 環境變數，不可寫入本 repository。
- 測試資料不可上傳或覆蓋正式 Cloudflare／D1 資料庫。

## 版本紀錄

每次修改程式後，應更新 `VERSIONS.md`，記錄日期、系統、修改內容、部署檔案與驗證結果。
