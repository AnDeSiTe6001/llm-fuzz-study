# 重現步驟

需要 Docker、Git、GNU Make 和 Python 3.11 以上。映像檔約 2.5 GB。

```
git clone https://github.com/AnDeSiTe6001/llm-fuzz-study
cd llm-fuzz-study
make setup      # 建立虛擬環境、啟用 git hook
make test       # 單元測試
make image      # 建置兩個目標的 ASan 與覆蓋率版本，以及 Fuzzgoat
make ground-truth   # 用 Fuzzgoat 的已知答案驗證 crash 分類
```

## 固定的版本

| 項目 | 版本 |
|---|---|
| 編譯環境 | `base-builder`（Ubuntu 24.04、clang 22），以 sha256 固定 |
| 執行環境 | `base-runner`，以 sha256 固定 |
| cJSON | `6d9f2443` |
| libarchive | `aeee79dc` |
| libxml2 | `7560679d` |
| Fuzzgoat | `4a75a74f` |
| C3 語料庫 | OSS-Fuzz 公開備份 `2026-09-17.zip`，以 SHA-256 核對 |

完整的 hash 在 [targets.toml](repo:targets.toml)。cJSON、libarchive 和 libxml2 用的是 OSS-Fuzz 最近一次成功建置的版本。

## 和官方 OSS-Fuzz 流程的差別

- 使用同一個編譯腳本、同一個 harness，但**不打包專家種子和字典**。官方的執行腳本會自動載入它們，C0 和 C1 就不再是乾淨的對照組。
- 不安裝 `lrzip`、`lzop` 和 `zstd`。libarchive 找得到這些程式時會另外開程序呼叫它們。
