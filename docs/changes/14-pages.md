---
issue: 14
title: 公開之後自動發布線上版說明文件
date: 2026-12-17
---
**做了什麼**：CI 多了一個 `pages` 工作。repo 公開之後，每次推送到 main 都會把含 commit 列表的說明文件發布到 GitHub Pages。私有期間不執行，說明文件仍然存成 artifact。

**為什麼**：公開之後，讀者不必下載 HTML 就能看。Free 方案的私有 repo 不能用 GitHub Pages，所以先用條件擋著，公開當天只要在設定裡開啟 Pages。

**怎麼驗證**：推送之後確認 GitHub 讀得懂這個設定檔，其他工作照常通過，`pages` 顯示為略過。實際發布要等公開之後才能確認。
