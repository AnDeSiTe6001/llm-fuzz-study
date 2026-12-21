---
issue: 14
title: 公開後：語料庫改從 v1.0 release 下載，README 加上線上版網址
date: 2026-12-22
---
**做了什麼**：

- repo 在 12/22 公開前檢查全部通過後設為公開。之後開啟兩項設定：
  - GitHub Pages，來源是 GitHub Actions。
  - main 的分支保護：必須經過 PR、`checks` 要通過，管理員也一樣，並禁止 force push 和刪除。單人專案無法核准自己的 PR，所以不要求核准。
- `targets.toml` 的 `corpus_url` 改成 v1.0 release 的附件，原本的 OSS-Fuzz 網址留在註解。檔案內容不變，`corpus_sha256` 沒有改。
- `THIRD_PARTY.md` 原本說語料庫不放在這個 repo，現在改成：語料庫來自 OSS-Fuzz，同一個檔案附在 v1.0 release。
- README 加上 GitHub Pages 的網址。

**為什麼**：OSS-Fuzz 的語料庫備份只保留約 100 天，2026-09-17 的備份在 12/26 前後會從原本的網址消失，之後就無法重現 C3。實驗凍結後不能換語料庫，所以只換下載位置，再用 SHA-256 確認是同一個檔案。

**怎麼驗證**：

- 不登入讀取：repo 網頁回 200，API 顯示公開，GitHub 也認出授權是 MIT。
- 用 `experiment/seeds.py` 同樣的 `urllib.request.urlretrieve`，從 release 網址下載兩個檔案，SHA-256 都和 `targets.toml` 相同。
- 停用 credential helper 後 clone，取得 `1def885`，以及 `campaign-frozen`、`v1.0` 兩個 tag。在這個 clone 照 README 執行 `make setup`、`make test`（246 passed、4 skipped）和 `make check`，都通過。需要 Docker 的 `make image` 和 `make smoke` 沒有在這裡重做。
- Pages API 回傳的網址就是 README 寫的網址，`github-pages` environment 也允許 main 部署。合併後 `pages` 工作的結果記在 #14。
- `make check` 通過，`make test` 246 passed、4 skipped。
