---
issue: 14
title: 補上第三方程式的來源和授權
date: 2026-12-17
---
**做了什麼**：新增 `THIRD_PARTY.md`，列出兩個 harness 和兩支建置腳本的來源與授權，並附上 cJSON 的 MIT 授權全文。

**為什麼**：cJSON 的 harness 是從上游複製的，MIT 授權規定複製時要附上授權聲明，但 repo 裡原本沒有。公開之前要補齊。

**怎麼驗證**：把兩個 harness 和上游逐行比對，內容完全相同：cJSON 對固定的 commit，libarchive 對 OSS-Fuzz 目前的版本。授權全文取自 cJSON 固定的 commit。
