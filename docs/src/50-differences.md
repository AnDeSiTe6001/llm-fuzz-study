# 與提案的差異

| 提案 | 改成 | 原因 |
|---|---|---|
| 4 小時 × 5 次，算力不足減為 3 次 | 2 小時 × 10 次 | 5 次只驗得出幾乎完全分開的差異（A12 ≥ 0.96），10 次可到 0.82；3 次不可能顯著 |
| 兩個目標的時間相同 | cJSON 很快飽和時，縮為每次 30 分鐘 | 飽和之後繼續跑不會增加資訊，還會增加中斷風險 |
| 以覆蓋率 AUC 比較 | libarchive 用 AUC；cJSON 用達到門檻覆蓋率的時間 | cJSON 飽和之後，AUC 看不出早期的差異 |
| 每個 API 一個 harness | 每個目標沿用 OSS-Fuzz 原本的一個 harness | C3 語料庫只和那個 harness 對應 |
| libFuzzer 和 AFL++ | 主實驗只用 libFuzzer，AFL++ 只在 Stage A 交叉確認 | ClusterFuzzLite 只支援 libFuzzer，多一個引擎會讓算力加倍 |
| Claude API | `claude -p`（訂閱登入） | 成本改以 token 數乘上公開定價換算 |
| OSS-Fuzz 的 `helper.py`、本機 Linux | 自己的 Dockerfile、WSL2 | `helper.py` 每次抓最新版，而且會自動載入專家字典和種子 |
| 每個不重複的 crash 都進 CI | 尚未公開的 bug 不進 repo | 公開重現檔等於提前揭露漏洞 |
