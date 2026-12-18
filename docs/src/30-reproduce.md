# 重現步驟

需要 x86-64 的電腦、Docker（至少分配 8 個 CPU）、Git、GNU Make 和 Python 3.11 以上。映像檔約 2.6 GB。

```
git clone https://github.com/AnDeSiTe6001/llm-fuzz-study
cd llm-fuzz-study
make setup      # 建立虛擬環境、啟用 git hook，並把這個 clone 的 git email 設成作者的 noreply 地址
make test       # 單元測試
make image      # 建置 cJSON、libarchive、libconfuse 的 ASan 與覆蓋率版本，以及 Fuzzgoat
make ground-truth   # 用 Fuzzgoat 的已知答案驗證 crash 分類
make seeds      # 把種子裝進 Docker volume，下載 OSS-Fuzz 語料庫（22 MB）
make smoke      # 每次 3 分鐘的小規模，走完 fuzzing、覆蓋率、統計和 HTML
```

重跑主實驗約需 13 小時，8 個 CPU 核心和 15 GB 記憶體：

```
python experiment/campaign.py start main experiment/campaign.json
python experiment/campaign.py show main                    # 看進度；中斷後再 start 會接著跑
python experiment/campaign.py check main                   # 全部完成後檢查：只有 C2 用到字典，同一組的種子完全相同
python experiment/campaign.py measure main results/main    # 重播，算出覆蓋率
python experiment/stats.py results/main                    # 執行檢定
make doc                                                   # 把結果放進這份文件
```

Stage C（libconfuse）約需 6 小時，分類 crash 的指令兩個實驗都適用，結果放在 `<資料夾>/<NAME>`：

```
python experiment/campaign.py start stage-c experiment/stage_c.json
python experiment/campaign.py measure stage-c results/stage-c
make crashes NAME=stage-c PRIVATE=<repo 以外的資料夾>
```

執行期間電腦不能睡眠：插著電、不闔上螢幕，並暫停 Windows Update。中斷了也不用處理，Docker 重新啟動之後容器會自己接續，中斷的 block 從頭重跑。

種子已經存在 repo 裡，不需要再呼叫模型。要重新產生就執行下面的指令，需要已登入的 `claude`；模型輸出每次不同，結果不會完全一樣。

```
python llm/generate.py --target cjson --target libarchive
docker build -f docker/Dockerfile --target run-ubsan -t llm-fuzz:ubsan .
IMAGE=llm-fuzz:ubsan python llm/generate.py --target libconfuse --groups 1-8    # 種子也要通過 UBSan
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
| libconfuse | `f8993307` |
| C3 語料庫 | OSS-Fuzz 公開備份 `2026-09-17.zip`，以 SHA-256 核對 |

完整的 hash 在 [targets.toml](repo:targets.toml)。cJSON、libarchive 和 libxml2 用的是 OSS-Fuzz 最近一次成功建置的版本。

## 和官方 OSS-Fuzz 流程的差別

- 使用同一個編譯腳本、同一個 harness，但**不打包專家種子和字典**。官方的執行腳本會自動載入它們，C0 和 C1 就不再是乾淨的對照組。
- 不安裝 `lrzip`、`lzop` 和 `zstd`。libarchive 找得到這些程式時會另外開程序呼叫它們。因此這幾種壓縮只測得到辨識，測不到解壓縮。
