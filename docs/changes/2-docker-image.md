---
issue: 2
title: 建置兩個目標的映像檔，所有版本都固定
date: 2026-12-17
---
**做了什麼**：`docker/Dockerfile` 用 OSS-Fuzz 的基底映像檔和編譯腳本，替 cJSON、libarchive 各建置 ASan、UBSan、覆蓋率三個版本，再加一個沒有 sanitizer 的版本，用來判斷種子是否合法。基底映像檔、原始碼和 C3 語料庫都以 hash 固定，列在 `targets.toml`。執行映像檔不含專家種子和字典。

**為什麼**：OSS-Fuzz 的 `helper.py` 每次抓最新版，幾天後就重現不出同樣的結果；官方執行腳本還會自動載入專家字典和種子，C0 和 C1 就不再是乾淨的對照組。

**怎麼驗證**：兩個目標的 ASan 執行檔各啟動 300 次，沒有失敗，所以不需要調低系統的 ASLR。確認映像檔裡沒有種子語料庫、字典，也沒有缺少的函式庫。`cjson_check` 和 `bsdtar` 對合法與不合法的輸入判斷正確。C3 的兩個檔案符合紀錄的 SHA-256。單元測試確認 Dockerfile 和 `targets.toml` 的版本一致。
