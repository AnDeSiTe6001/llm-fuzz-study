---
issue: 11
title: libconfuse 的 8 組 LLM 種子和字典
date: 2026-12-18
---
**做了什麼**：用和主實驗相同的流程，產生 libconfuse 的 8 組種子和字典，每組 42 個種子。統計結果更新到 `results/seeds/summary.json`。說明文件的種子章節補上 libconfuse 的接受判定、`valid` 類被拒絕的原因，以及一次退回。

**為什麼**：Stage C 的 C2 共跑 8 次，第 i 次用第 i 組。種子要先 commit，實驗用的才會是 repo 裡的版本。

**怎麼驗證**：

- 先產生第 1 組，看過內容再產生第 2 到 8 組。336 個種子都在 ASan 和 UBSan 建置上執行過，沒有 crash 或逾時，全部保留。私人資料夾裡只有第 4 組被退回的一次回應，原因是種子太大，不是 crash。
- 把第 3 組被拒絕的 `section.valid__keystrval-and-raw` 拆成小檔測試：`blob { x }`、`blob { 123 }`、`raw r { "{" }` 都被接受，`blob { free text }` 和 `blob { a ; b }` 被拒絕。
- 12/18 02:06 UTC 列出 google/oss-fuzz master（`660b8f3b`）`projects/` 底下全部 1,418 個專案，沒有 libconfuse。名稱相近的只有另一個函式庫 libconfig。
- `make doc` 之後執行種子、說明文件和報告的單元測試，28 個通過。看過說明文件種子章節的截圖。
