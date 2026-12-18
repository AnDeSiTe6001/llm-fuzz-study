---
issue: 11
title: Stage C 的結果：覆蓋率、分類和一個慢速解析發現
date: 2026-12-18
---
**做了什麼**：執行並量測 Stage C（libconfuse，C0×8、C2×8，每次 3 小時），把結果寫進說明文件和報告。主要結果：

- 覆蓋率：C2 一開始有 1,102 個 branch（種子），C0 只有 655，但跑完 3 小時兩者中位數相同（C0 1,299、C2 1,296）。和 cJSON 一樣，小目標在時間內幾乎跑滿，種子的領先不影響最終覆蓋率。只描述，不檢定。
- 分類：沒有 crash、沒有記憶體超量、UBSan 沒有發現。C0 完全沒有逾時；C2 有 27 個逾時和 16 個 slow-unit，分在同一群。
- 一個新發現：C2 的逾時檔都不是無窮迴圈，用 5 分鐘時限重播都在 76 秒內以結束碼 0 跑完。成因是某種小輸入讓解析時間接近二次成長（CWE-407），嚴重度低，只有 LLM 種子（C2）碰得到。這是尚未修復、也還沒通報的發現，依揭露政策，觸發輸入和量測只寫在 repo 以外的私人資料夾，公開檔案只寫類別和狀態。

報告補上 3.7 的結果、3.8 的新發現、3.9 的通報表、執行摘要、結論和附錄的時間軸與成本。投影片和講稿補上對應頁面。

**為什麼**：回答 RQ3——同一套流程用在不被 OSS-Fuzz 測過的 parser 上會找到什麼。

**怎麼驗證**：

- `campaign.py check stage-c` 回報 16 次執行的種子和字典都正確；trials.csv 的 16 列 seconds 都是 10800，lost_seeds 和 lost_inputs 都是 0。兩個 block 都第一次就完成。
- 覆蓋率數字直接對照 `results/stage-c/coverage.csv` 和 `trials.csv`。
- `make crashes NAME=stage-c` 的 UBSan 建置重播全部輸入，crash 群和 UBSan 群都是空的。看過私人資料夾的 `summary.json` 才複製成 `results/stage-c/crashes.json`，裡面只有件數。
- 慢速解析：用 coverage 建置取得每行執行次數，熱點在 lexer；另外用受控輸入量出解析時間隨大小接近二次成長。重現輸入、剖析熱點和數據表只留在私人資料夾的 `analysis.md`。
- 2026-12-18 查過 libconfuse/libconfuse 的 89 個 issue，沒有提到慢速解析、timeout 或演算法複雜度。
- Stage C 有資料後，`tools/build_doc.py` 的 `render` 讓 Stage C 的結果路徑跟著主實驗路徑的同層目錄走，測試才控制得到；兩個數圖表數的測試改回正常。`make doc` 後 219 個測試通過、4 個略過（需 Docker），HTML 重建一致。看過說明文件 Stage C 區段和報告 Stage C 段落的截圖。
