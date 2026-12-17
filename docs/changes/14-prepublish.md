---
issue: 14
title: 公開 repo 之前的檢查工具
date: 2026-12-17
---
**做了什麼**：新增 `tools/prepublish.py`，用 `make prepublish` 執行。它檢查每個 commit 的內容、訊息和作者 email，包含沒有合併的 PR；再檢查 Issue、PR、留言和 release 的文字；最後列出可能含有 crash 的 Actions 紀錄和 artifact。它只讀取和列出問題，不會刪除任何東西。

另外修正合併工具：PR 和 main 有衝突時，GitHub 不會執行 CI，工具卻會空等兩分鐘，再說「查不到 CI 狀態」。現在先檢查衝突，直接說明要怎麼處理。

**為什麼**：repo 公開之後，過去的 commit、留言和 Actions 紀錄任何人都看得到，刪除分支也沒有用。先在私有期間查清楚，才決定能不能公開。

第一版只列出失敗的 Fuzzing 紀錄。ClusterFuzzLite 預設不回報逾時，工作會顯示成功，但 log 裡仍有呼叫堆疊，所以改成讀取每一筆 Fuzzing 紀錄的 log。

**怎麼驗證**：單元測試確認個人資料、失敗的紀錄、log 裡有逾時報告的紀錄、重跑過的紀錄都會被列出。對這個 repo 實際執行一次，所有 commit、Issue 和 PR 都沒有個人資料，唯一列出的是一筆顯示成功、但 log 裡有逾時報告的 Fuzzing 紀錄，公開前會刪除。合併工具的修正用這個 PR 自己測試：它當時和 main 有衝突，工具立刻指出原因。
