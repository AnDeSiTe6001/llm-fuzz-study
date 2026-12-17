---
issue: 7
title: 分析計畫與精確檢定
date: 2026-12-17
---
**做了什麼**：`experiment/analysis_plan.md` 在開跑前寫好納入規則、主要指標、三個比較和檢定方法。`experiment/stats.py` 用標準函式庫實作精確 Mann-Whitney、精確 Wilcoxon signed-rank、Holm 校正、A12 和 bootstrap 信賴區間。

**為什麼**：先寫好分析方法再看資料，才不會依結果挑選有利的指標。覆蓋率常有同分，SciPy 的 `mannwhitneyu` 這時會改用常態近似，樣本只有 10 個時並不可靠，所以自己列舉全部排列。

**怎麼驗證**：和 SciPy 的精確檢定比對 800 組沒有同分的隨機資料，Mann-Whitney、Wilcoxon 和 A12 的差異都在 1e-15 以內。有同分的情況，單元測試用暴力列舉所有分組方式核對。
