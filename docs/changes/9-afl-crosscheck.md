---
issue: 9
title: 改用 AFL++ 再確認一次 crash 分類
date: 2026-12-17
---
**做了什麼**：新增 `triage/afl_check.py` 和 `make afl-check`，用 AFL++ 重新 fuzz Fuzzgoat，再用同一套已知答案替分群評分。AFL++ 放在另一個 Docker 階段，不會進入主實驗的映像檔。

**為什麼**：之前的分數只來自 libFuzzer 找到的 crash，而且少了一個 bug，所以 1.000 的 precision 偏樂觀。換一個引擎，可以確認分類流程不依賴 fuzzer。

**怎麼驗證**：AFL++ 跑 8 次、每次 280 秒，存下 100 個 crash 檔，每個檔案都能判定是哪個 bug。8 次合計找到全部 6 個 bug，包括 libFuzzer 那次沒碰到的那一個。分群鍵把兩個上游 bug 併成一群，precision 是 0.887；細分鍵沒有混淆，precision 是 1.000。這證實了先前的判斷：回報數量可以用分群鍵，挑檔案檢查要用細分鍵。
