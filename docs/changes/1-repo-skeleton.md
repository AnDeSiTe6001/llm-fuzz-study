---
issue: 1
title: 建立 repo 骨架、HTML 說明文件和兩道檢查關卡
date: 2026-12-17
---
**做了什麼**：建立 repo 結構和這份 HTML 說明文件。`tools/build_doc.py` 把 `docs/src`、`docs/changes` 組成單一檔案。新增兩道檢查：`check_doc.py` 要求每次更動都更新文件，`check_privacy.py` 擋下學號、email、本機路徑和 crash 檔。`make merge` 等 CI 全過才合併，拒絕來自 fork 的 PR；連線失敗會重試，不會誤報成 CI 失敗。

**為什麼**：每次更動都要留下可追溯的說明。靠人記得會漏，所以由 git hook 和 CI 檢查。repo 之後會公開，而 GitHub 會保留 PR 的歷史，個人資料必須在第一次推送之前就擋下。合併工具會在本機執行 PR 的文件產生器，所以不能處理外部送來的內容。

**怎麼驗證**：單元測試涵蓋缺少變更紀錄、HTML 過期、內容重建後完全相同，以及每一種要擋下的個人資料。
