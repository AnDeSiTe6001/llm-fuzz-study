# 隱私與漏洞揭露

- 在 cJSON、libarchive 和 Stage C 目標找到的新 crash，只存在 repo 以外的私人資料夾。Issue、PR 和這份文件只寫代號、類別、CWE 和狀態，例如「待私下通報」。
- CI 會 fuzz cJSON 和 libarchive，執行紀錄的 log 裡可能有完整的 crash 報告。repo 公開之前，先用 `make prepublish` 找出這些 log 並刪除，執行紀錄本身保留。12/22 公開前找到 8 筆，都是 libarchive 照文件說明替稀疏檔案補零造成的逾時，已經刪除 log。
- LLM 種子放進 repo 之前先逐一執行，會觸發 crash 的不採用。cJSON 和 libarchive 的種子當時只用 ASan 檢查，主實驗之後由 `make crashes` 用 UBSan 重播，沒有發現；libconfuse 的種子產生時兩種都檢查過。
- 通報走各專案指定的私下管道，由作者本人確認後送出。專案修復並公開之後，才加入迴歸測試。
- `tools/check_privacy.py` 在每次 commit 和每個 PR 檢查學號、email、本機路徑和 fuzzer 產生的 crash 檔。
- repo 在專案完成、檢查過歷史紀錄之後才公開。

本專案使用 Claude Code 協助撰寫程式和文件，commit 訊息都有標註。
