---
issue: 13
title: Stage A 和長時間重播的數字也放進 results/
date: 2026-12-18
---
**做了什麼**：報告裡還有三組數字在 repo 裡找不到資料，這次補上：

| 檔案 | 內容 | 用在 |
|---|---|---|
| `results/stage-a/libfuzzer.json` | Stage A 用 libFuzzer 存下的 1,317 個 crash 檔，每個檔案只留正確答案和兩種分群鍵 | 3.3 節的 precision、recall、檔案數；投影片的 demo 表格 |
| `results/stage-a/afl.json` | `make afl-check` 在 12/17 印出的結果：每個 bug 的檔案數和分數 | 3.3 節的 AFL++ 交叉確認；投影片的 demo 表格 |
| `results/main/long_replay.json` | 主實驗的 4 個 crash 檔和 15 個逾時、slow-unit 檔單獨重播的結果：大小、耗時、結束碼 | 3.8 節的 crash 和長時間逾時 |

三個檔案都不含檔名、輸入內容或呼叫堆疊。Fuzzgoat 的 bug 是刻意植入或早已修復的，libarchive 的長時間逾時是文件寫明的行為，不在通報範圍。

`tests/test_report_numbers.py` 加上 3 項：用 `triage/score.py` 從第一個檔案重算 precision 和 recall；從 AFL++ 每個 bug 的檔案數重算分群鍵的 precision；從重播結果確認 C3 的 8 個都在 4 分鐘內跑完、其餘 7 個超過 5 分鐘且都小於 4 KB。投影片 demo 頁的標題從「1,000 crash files」改成表格裡的 1,317。

**為什麼**：#13 的完成條件是報告的數字都能由 repo 的資料重新產生。主實驗的數字上一個 PR 已經涵蓋，這三組原本只存在私人資料夾或當時的終端機輸出。

**怎麼驗證**：

- `python3 triage/score.py results/stage-a/libfuzzer.json` 得到 1,317 個檔案、5 個 bug，分群鍵 1.000 / 0.999，細分鍵 1.000 / 0.976，和說明文件、報告相同。
- AFL++ 的 6 個 bug 共 100 個檔案。把兩個併在一起的 bug 放進同一群，算出 precision 0.887、recall 1.000，和當時印出的相同。細分鍵的 1.000 / 0.967 沒有每個檔案的資料可以重算，照原樣記錄。
- 長時間重播的 19 筆和 `results/main/trials.csv` 的 crash 檔數（4）、逾時檔數（12）一致。
- 故意改掉報告或投影片裡三組數字中的各一個，三次都讓測試失敗。
- 沒有涵蓋的：libarchive 逾時檔宣告的稀疏檔大小（10¹⁴ 到 10¹⁸ bytes）是當時解析檔頭得到的，沒有存成資料；重播指令寫在說明文件裡，沒有放進 Makefile。
