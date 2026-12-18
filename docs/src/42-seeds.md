# LLM 種子

## 怎麼產生

模型不直接輸出檔案，而是寫一支 Python 程式來產生檔案。二進位格式需要正確的長度和 checksum，用程式計算才可靠。

1. 提示詞含 harness 原始碼、[測試策略](#test-strategy)的類別表，以及每一類要幾個種子。完全不提 OSS-Fuzz 的語料庫。
2. 用 `claude -p` 呼叫 `claude-opus-5-5`，effort 設為 medium，不給工具、專案設定和記憶。每次都是全新的對話。
3. 在沒有網路、唯讀的容器裡執行模型寫的程式，最多 60 秒。
4. 在 ASan 建置上逐一執行產生的檔案。檔名要對應到類別、不超過 64 KiB、一秒內跑完，才會成為種子。可用的少於八成就退回重做，連同第一次最多三次。
5. 字典只保留 libFuzzer 讀得懂的 token，再用真正的 fuzzer 載入一次，核對數量。

cJSON 和 libarchive 各重複 10 次，得到 10 組獨立的種子和字典；libconfuse 只跑 8 次實驗，所以是 8 組。提示詞在 [llm/prompts](repo:llm/prompts)。[llm/runs](repo:llm/runs) 有每次呼叫的 token 用量，以及通過檢查的回應原文。

模型寫的程式如果產生會讓目標 crash 或卡住的檔案，就等於一份重現方法。這種回應和沒有檢查完的回應都只留在 repo 以外，等人確認。

cJSON 的 harness 規定前 4 個位元組是選項、最後一個位元組是 NUL。模型只寫 JSON 文字，其餘由程式加上，選項輪流使用 16 種組合。

## 產生結果

{{seeds}}

「parser 接受」的判定：cJSON 是 `cJSON_ParseWithOpts` 成功；libarchive 是用一般建置的 `bsdtar` 完整解出所有內容，沒有任何錯誤或警告；libconfuse 是用 harness 的 STRICT 旗標呼叫 `cfg_parse_fp` 成功。`boundary` 和 `oversized` 有一部分本來就合法；`semantic`、`malformed` 和 `truncated` 主要測錯誤處理，被拒絕是正常的。

`valid` 類沒有全部被接受，原因是：

- cJSON 的 13 個在根值之後還有註解，而我們加上的選項剛好要求後面不能有內容。關掉這個選項就全部接受，所以不是模型寫錯。
- libarchive 的 88 個原因不一。有些只是警告，例如 mtree 的 socket 類型；有些是 `bsdtar` 不支援的功能，例如多磁碟區的 cab；也有模型真的寫錯的，最多的是 rar 的 Huffman 表格（13 個）。
- libconfuse 的 13 個裡，有 8 個是每組都有的 `section.valid__keystrval-and-raw`。拆開第 3 組的這個檔來測：模型以為 raw section 裡什麼都能放，但 parser 不接受連續兩個值，例如 `blob { free text }`；`blob { x }` 就沒問題。其餘 5 個分屬註解、數值和函式呼叫，沒有逐一追查。

過程中有三件事影響了結果：

- 輸出上限原本是 64,000 token。libarchive 有 3 次呼叫超過，回應被切成兩段而退回，所以把上限提高到 128,000。其他在舊上限下完成的回應都沒有被切斷，予以保留。
- 第 8 組 libarchive 有一個種子會讓 libarchive 陷入無限迴圈，所以剔除。成因和已公開、尚未修復的 [libarchive #3789](https://github.com/libarchive/libarchive/issues/3789) 相同，不是新的漏洞。
- libconfuse 第 4 組的第一次回應被退回：模型寫的程式自己檢查到一個種子超過 64 KiB 而停止。重做一次就通過了。

成本依公開定價換算，實際使用的是訂閱額度。

## 背誦檢查

模型可能在訓練時看過公開的語料庫。我們把每個種子和 C3 的全部檔案比對：內容是否完全相同，以及 5 個位元組一段的片段有多少重疊（Jaccard 相似度）。小於 32 bytes 的種子本來就容易相同，另外統計。

{{similarity}}

libconfuse 不在 OSS-Fuzz，沒有語料庫可以比對。

cJSON 內容相同的 7 個都剛好 1,000 層：6 個是 1,000 個 `[` 加上 1,000 個 `]`，另一個（第 7 組）是 999 層陣列包住一個空物件。這是巢狀上限的邊界值，只有少數幾種簡短的寫法，所以相同可能是巧合。

這項檢查找得出照抄，但無法證明模型沒有受訓練資料影響。
