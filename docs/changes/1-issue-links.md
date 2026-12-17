---
issue: 1
title: 修正說明文件裡連錯的 Issue 連結
date: 2026-12-17
---
**做了什麼**：產生 HTML 時，已經是連結的文字不再自動加上 Issue 連結。

**為什麼**：文件裡的 `#12` 會自動連到這個 repo 的 Issue。「libarchive #3789」指的是 libarchive 的 Issue，卻也被連到這個 repo，點下去會找不到頁面。

**怎麼驗證**：新增一個單元測試，並確認重建後的頁面上，這個連結指向 libarchive。
