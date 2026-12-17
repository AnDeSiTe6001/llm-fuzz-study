# LLM-Assisted Fuzzing of Real-World C Parsers

軟體測試 2026 期末專案。量測 LLM 產生的種子和字典，能不能讓 coverage-guided fuzzing 更快達到更高的覆蓋率。目標是 cJSON 和 libarchive，對照組是最小種子和 OSS-Fuzz 的專家語料庫。

**完整說明在 [docs/index.html](docs/index.html)**：進度、重現步驟、實驗設計、結果和每次更動的紀錄。下載後用瀏覽器開啟即可。

## 開始使用

需要 Docker、Git、GNU Make 和 Python 3.11 以上。

```
make setup      # 建立虛擬環境、啟用 git hook
make test       # 單元測試
make image      # 建置 fuzzing 映像檔
make help       # 列出所有指令
```

## 資料夾

| 資料夾 | 內容 |
|---|---|
| `docs/` | HTML 說明文件、它的來源和變更紀錄 |
| `docker/`、`harness/` | 建置環境和 fuzzing harness |
| `llm/`、`seeds/` | 種子產生流程、提示詞、產生的種子和字典 |
| `experiment/` | 執行器、覆蓋率量測、統計 |
| `triage/`、`regression/` | crash 分類和迴歸測試 |
| `results/`、`report/` | 數據、圖表、期末報告 |

發現的漏洞先私下通報給維護者，修復公開之前不會出現在這個 repo。
