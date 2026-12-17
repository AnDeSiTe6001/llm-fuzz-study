---
issue: 10
title: 每個相關的 PR 都跑 5 分鐘 fuzzing 和 crash 分類的迴歸測試
date: 2026-12-17
---
**做了什麼**：新增 `.github/workflows/fuzzing.yml`，包含兩項工作。

- **ClusterFuzzLite**：用 ASan 建置 cJSON 和 libarchive 的 fuzzer，跑 5 分鐘。起始語料庫是 10 組 LLM 種子的聯集，字典也是。
- **分類迴歸測試**：建置 Fuzzgoat，重跑 10 個固定輸入，分類結果必須和 `triage/ground_truth.json` 完全相同。

只有 fuzzer、harness、種子、分類程式或建置環境改動時才執行，節省 Actions 的時間。

**為什麼**：主實驗只跑一次，之後如果改壞了 harness 或種子，要有自動化的方法發現。ClusterFuzzLite 的建置環境用官方搭配的 `v1` 映像檔，和主實驗不同，但原始碼版本相同，由單元測試確認。`v1` 的 automake 太舊，編不出 libxml2，所以改用 CMake。

**怎麼驗證**：這個 PR 本身就會觸發兩項工作，結果在 PR 的檢查列表。單元測試確認兩個 Dockerfile 的原始碼版本和 `targets.toml` 一致。
