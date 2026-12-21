---
issue: 14
title: 公開前的最後檢查：授權、公開版 PDF、刪除含逾時報告的 log
date: 2026-12-22
---
**做了什麼**：

- 新增 `LICENSE`，用作者選的 MIT 授權。README 和 `THIRD_PARTY.md` 註明取自其他專案的檔案維持原本的授權。
- 用 `make report` 產生不含姓名學號的 `report/report.pdf` 和 `report/slides.pdf`，README 改成連到 PDF。投影片由 `report/slides.md` 產生；上台時用的版本另外在 PowerPoint 裡改過，README 有註明。
- README 的揭露說明改成和 `docs/src/60-disclosure.md` 一致：修復公開之前，repo 只寫類別、CWE 和狀態。
- 執行 `make prepublish`，它列出 10 筆 Fuzzing 紀錄。其中 8 筆成功的紀錄，log 裡有 libarchive 逾時的呼叫堆疊，都停在 `archive_read_data` 補零，也就是報告 3.6 節說明的稀疏檔案。作者決定只刪除這 8 筆的 log，保留執行紀錄。另外 2 筆是中途取消的執行，log 裡沒有報告。
- `tools/prepublish.py` 修正三處：
  - 改用 GitHub API 讀 log。`gh run view --log` 會讀本機快取，log 在 GitHub 上刪除之後還讀得到。
  - API 回 404 表示 log 已經刪除，視為沒有內容。
  - 中途取消的紀錄改成看 log 內容判斷。

  建議的處理方式也改成只刪 log。

**為什麼**：repo 公開之後，任何人都能下載 Actions 的 log。只刪 log 會保留每個 PR 的 CI 結果，版本追溯不受影響。沒有授權的 repo，別人不能合法重用裡面的程式，所以公開前要由作者選定授權。

**怎麼驗證**：

- 刪除後逐筆用 API 確認：8 筆的 run log 和 job log 都回 404，執行紀錄還在，結論仍是 success。
- 用 API 讀 2 筆取消的紀錄，各 4 個檔案，`SUMMARY: ` 出現 0 次，只出現 `GITHUB_STEP_SUMMARY`。
- 另外檢查 CI 工作流程的 78 筆 log，沒有 sanitizer 或 libFuzzer 的報告。
- 用 Stage C 發現的觸發方式、熱點所在的函式和行號，以及縮放數據的關鍵字，搜尋 93 個 commit（含沒有合併的 PR）的所有檔案和 commit 訊息，以及所有 Issue、PR 和留言，都沒有出現。
- 用 pdftotext 逐行比對公開版報告和 12/20 產生的繳交版，只有封面一行不同：公開版沒有姓名學號。兩份公開版 PDF 裡沒有姓名、學號，也沒有 9 位數字。報告 16 頁，投影片 10 頁。
- `tests/test_prepublish.py` 新增四種情況的測試：log 已刪除、取消的紀錄、API 回 404、解開 zip。把取消紀錄的規則改回舊版，測試會失敗。
- 修改後對這個 repo 實際執行 `make prepublish`：所有 commit、commit 訊息、Issue、PR 和留言都沒有個人資料，Actions 紀錄也沒有問題，結束碼 0。
