# 專案規則

這個 repo 是軟體測試課程的期末專案：量測 LLM 產生的種子和字典對 fuzzing 的幫助。設計寫在 `docs/src/40-design.md`，分析方法寫在 `experiment/analysis_plan.md`。

## 每次更動都要更新 HTML 說明文件

1. 在 `docs/changes/<Issue 編號>-<名稱>.md` 新增或修改一筆紀錄，寫明**做了什麼**、**為什麼**、**怎麼驗證**。只寫實際做過的驗證。
2. 進度有變就改 `docs/src/status.toml`；設計或重現步驟有變就改 `docs/src/` 對應的檔案。
3. 執行 `make doc`，把 `docs/index.html` 一起 commit。不要直接編輯 `docs/index.html`。

git hook 和 CI 會檢查，沒有更新文件的 commit 會被擋下。不要用 `--no-verify` 跳過。

## Git 流程

- 每項工作一個 Issue、一個分支（`infra/1-docs-skeleton`）、一個 PR。用 `make merge PR=n` 合併，它會等 CI 全部通過，並保留每個 commit。
- commit 訊息格式：`feat:`、`fix:`、`docs:`、`ci:`、`test:`、`chore:`。不回填日期。
- commit 一律用 GitHub noreply email（`make setup` 會設定）。

## 絕對不能進 repo

- 課程 PDF、`Proposal.pdf`、`make_proposal.py`、`private.toml`：含學號或課程教材。
- cJSON、libarchive 和 Stage C 目標尚未公開的 crash，包含重現檔、stack trace 和描述。只能存在 repo 以外的私人資料夾；Issue、PR 和文件只寫代號。
- 通報漏洞、公開 repo 都要先問過作者。

## 凍結之後

打上 `campaign-frozen` 之後，不能再改 `experiment/` 的執行器、旗標、種子和分析計畫。真的要改，就寫進變更紀錄，並說明對結果的影響。

## 常用指令

`make test` 單元測試、`make check` 風格與隱私檢查、`make doc` 重建文件、`make image` 建置映像檔。
