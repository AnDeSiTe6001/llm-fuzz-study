# LLM-Assisted Fuzzing of Real-World C Parsers

軟體測試 2026 期末專案。量測 LLM 產生的種子和字典，能不能讓 coverage-guided fuzzing 更快達到更高的覆蓋率。目標是 cJSON 和 libarchive，對照組是最小種子和 OSS-Fuzz 長年累積的語料庫。

- **完整說明**：<https://andesite6001.github.io/llm-fuzz-study/>，包含進度、實驗設計、結果和每次更動的紀錄。原始檔是 [docs/index.html](docs/index.html)，下載後也能直接用瀏覽器開啟。
- **英文報告**：[report/report.pdf](report/report.pdf)，原始檔是 [report/report.md](report/report.md)
- **投影片**：[report/slides.pdf](report/slides.pdf)，原始檔是 [report/slides.md](report/slides.md)。上台時用的版本另外在 PowerPoint 裡改過，和這份不完全相同

## How to run（如何執行）

### 1. 安裝

需要 x86-64 的電腦、Docker（在 29.9 版測過，執行前先啟動，並分配至少 8 個 CPU）、Python 3.11 以上、Git 和 GNU Make。映像檔約 2.6 GB，第一次建置需要網路。Windows 請在 Git Bash 裡執行；Git Bash 沒有附 make，可以用 `winget install ezwinports.make` 安裝。

```
git clone https://github.com/AnDeSiTe6001/llm-fuzz-study
cd llm-fuzz-study
make setup      # 建立虛擬環境、安裝測試工具、啟用 git hook，並把這個 clone 的 git email 設成作者的 noreply 地址
make image      # 建置 fuzzing 映像檔
```

要用自己的身分 commit，請再執行 `git config user.email <你的地址>`。

### 2. 確認能動

```
make test           # 單元測試
make ground-truth   # 用 Fuzzgoat 的 10 個已知答案檢查 crash 分類
make crash INPUT='[]'   # 兩個字元就讓 Fuzzgoat 當掉
make demo           # 不到 1 分鐘：fuzz 20 秒、分群、最小化、迴歸測試
```

### 3. 重現實驗

```
make seeds          # 安裝種子，下載 OSS-Fuzz 語料庫（22 MB）
make smoke          # 約 8 分鐘，需要 8 個 CPU：用每次 3 分鐘的小規模走完整個流程
```

主實驗約需 13 小時、8 個 CPU 核心和 15 GB 記憶體，步驟在[說明文件的「重現步驟」](docs/src/30-reproduce.md)。

`make help` 列出所有指令。

## 資料夾

| 資料夾 | 內容 |
|---|---|
| `docs/` | HTML 說明文件、它的來源和變更紀錄 |
| `docker/`、`harness/` | 建置環境和 fuzzing harness |
| `llm/`、`seeds/` | 種子產生流程、提示詞、產生的種子和字典 |
| `experiment/` | 執行器、覆蓋率量測、統計 |
| `triage/` | crash 分類、最小化和迴歸測試 |
| `results/`、`report/` | 數據、期末報告和投影片 |
| `tests/`、`tools/` | 單元測試，以及文件、檢查和合併的工具 |

發現的漏洞會私下通報給維護者。修復公開之前，這個 repo 只寫類別、CWE 和狀態，不放重現檔和細節。

這個 repo 以 [MIT 授權](LICENSE)釋出。取自其他專案的檔案維持原本的授權，列在 [THIRD_PARTY.md](THIRD_PARTY.md)。
