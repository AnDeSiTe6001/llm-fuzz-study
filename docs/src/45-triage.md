# Crash 分類

Fuzzer 常常用很多不同的檔案觸發同一個 bug：Stage A 的 libFuzzer 跑 280 秒就存下 1,317 個 crash 檔，只對應 5 個 bug。分類流程要回答兩個問題：有幾個不同的 bug？每個 bug 該看哪個檔案？

## 分群鍵

每個 crash 重跑一次，取 sanitizer 的第一份報告，算出分群鍵：**目標、錯誤類型、讀或寫、最上面 3 個屬於目標原始碼的函式**。另外有一個細分鍵，再加上最上面那一行的位置。

- 回報「不重複的 crash 數」時用分群鍵。
- 挑選要人工檢查的檔案時用細分鍵，因為同一群裡仍可能藏著兩個 bug。
- 逾時和記憶體超量的停止位置是偶然的，分群鍵只有目標和錯誤類型。

## 用已知答案驗證

[Fuzzgoat](https://github.com/fuzzstati0n/fuzzgoat) 是刻意植入 4 個 bug 的 JSON parser，另外還有上游 json-parser 原有的 2 個 bug。我們替每個 bug 加上編譯開關，建出 8 個版本。**關掉哪個 bug 會讓 crash 消失或改變，答案就是那個 bug**。判定過程不看分群鍵，所以能拿來替分群鍵評分。

評分用兩兩配對：precision 是同一群的配對裡真的是同一個 bug 的比例，recall 是同一個 bug 的配對裡被分到同一群的比例。

| 固定輸入 | 真正的 bug | 第一份報告 |
|---|---|---|
| `[]` | 空陣列提早釋放 | heap-use-after-free，第 643 行 |
| `{"":0}` | 釋放物件時多讀一格 | heap-buffer-overflow，第 258 行 |
| `""` | 釋放空字串前移動指標 | bad-free，第 85 行 |
| `"A"` | 長度 1 的字串讀取空指標 | SEGV，第 298 行 |

`make ground-truth` 會重跑全部 10 個固定輸入，確認真正的 bug、分群鍵和行號都和 [ground_truth.json](repo:triage/ground_truth.json) 一致。

## 分類有多準

| 收集 crash 的方法 | 檔案數 | 出現的 bug | 分群鍵 precision / recall | 細分鍵 precision / recall |
|---|---:|---:|---:|---:|
| libFuzzer，280 秒 | 1,317 | 5 | 1.000 / 0.999 | 1.000 / 0.976 |
| AFL++，8 次各 280 秒 | 100 | 6 | 0.887 / 1.000 | 1.000 / 0.967 |

表格的資料在 [results/stage-a](repo:results/stage-a)：`python3 triage/score.py results/stage-a/libfuzzer.json` 會重算第一列；AFL++ 那次只留下每個 bug 的檔案數和當時印出的分數。

換成 AFL++ 之後，同一套分類仍然有效，所以結果不依賴 fuzzer。AFL++ 還找到 libFuzzer 那次沒碰到的第 6 個 bug。它和另一個上游 bug 都在 `json_parse_ex` 裡越界讀取，分群鍵把兩者併成一群，precision 因此降到 0.887；細分鍵多看行號，就沒有混淆。這是挑檔案要用細分鍵的原因。

`make afl-check` 會重跑 AFL++ 這一次，約 6 分鐘。fuzzing 有隨機性，每次的檔案數會不同。

## 最小化

[minimize.py](repo:triage/minimize.py) 先用 libFuzzer 快速縮小，再逐段刪除位元組，每一步都確認分群鍵不變。libFuzzer 只比較堆疊頂端三個函式的名稱，不看錯誤類型，可能縮成另一個 bug；重算之後發現變了，就丟掉它的結果，從原始檔重來。

## 主實驗的 crash

主實驗結束後，`make crashes PRIVATE=<repo 以外的資料夾>` 做兩件事：

1. 把每次執行存下的 crash 檔各重跑一次並分群。逾時和記憶體超量只算檔案數，因為它們沒有可靠的堆疊。
2. 用 UBSan 建置重播每次執行的所有輸入，包括種子，檢查整數溢位等未定義行為。OSS-Fuzz 的 UBSan 設定遇到第一個錯誤就停止，這裡改成繼續執行，後面的錯誤才不會被擋住。

每一群有一個代號，例如 `libarchive-1`。重現檔和呼叫堆疊只寫進那個私人資料夾，每次實驗一個子資料夾；放進 repo 的 `results/main/crashes.json` 只有代號和次數。

逾時和 slow-unit 檔另外在 ASan 建置上逐一重播，時限 5 分鐘：`libarchive_fuzzer -timeout=300 -rss_limit_mb=1536 -runs=1 <檔案>`。這一步沒有放進 `make crashes`。每個檔案的大小、耗時和結束碼放在 [results/main/long_replay.json](repo:results/main/long_replay.json)，不含檔名和內容。
