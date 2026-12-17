# make help 列出所有指令
ifeq ($(OS),Windows_NT)
BOOT ?= py -3
PY := .venv/Scripts/python.exe
else
BOOT ?= python3
PY := .venv/bin/python
endif
IMAGE ?= llm-fuzz:dev
INPUT ?= ""
NOREPLY := 134591080+AnDeSiTe6001@users.noreply.github.com

# Git Bash 會把容器裡的路徑改成 Windows 路徑，關掉這個轉換
export MSYS_NO_PATHCONV := 1

.PHONY: help setup doc check test image ground-truth afl-check seeds smoke crashes report submit crash demo merge prepublish

help: ## 列出所有指令
	@$(BOOT) -c "import re;[print(f'{m[1]:14}{m[2]}') for l in open('Makefile',encoding='utf-8') if (m:=re.match(r'([a-z-]+):.*## (.+)',l))]"

setup: ## 建立虛擬環境、啟用 git hook、改用 noreply email
	$(BOOT) -m venv .venv
	$(PY) -m pip install -q --disable-pip-version-check -r requirements-dev.txt
	git config core.hooksPath .githooks
	git config user.email "$(NOREPLY)"

doc: ## 重新產生 docs/index.html
	$(PY) tools/build_doc.py

check: ## 檢查程式風格、HTML 和個人資料
	$(PY) -m ruff check .
	$(PY) tools/build_doc.py --check
	$(PY) tools/check_privacy.py --all

test: ## 執行單元測試
	$(PY) -m pytest -q

image: ## 建置兩個目標的映像檔
	docker build -f docker/Dockerfile --target run -t $(IMAGE) .

ground-truth: ## 用 Fuzzgoat 的 10 個固定輸入驗證 crash 分類
	docker run --rm --network none $(IMAGE) python3 /opt/triage/label.py /fuzz/fuzzgoat \
		--check /opt/triage/ground_truth.json --jobs 4

afl-check: ## 改用 AFL++ fuzz Fuzzgoat，確認 crash 分類不依賴 libFuzzer，約 6 分鐘
	docker build -f docker/Dockerfile --target run-afl -t llm-fuzz:afl .
	docker run --rm --network none llm-fuzz:afl python3 /opt/triage/afl_check.py

seeds: ## 把種子裝進 Docker volume；C3 語料庫從 OSS-Fuzz 下載（22 MB）
	$(PY) experiment/campaign.py seeds

smoke: ## 用每次 3 分鐘的小規模走完整個流程，約 8 分鐘
	$(PY) experiment/smoke.py

NAME ?= main
crashes: ## 分類一次實驗的所有 crash，並用 UBSan 重播：make crashes PRIVATE=repo以外的資料夾 [NAME=main]
	$(if $(PRIVATE),,$(error 請指定 repo 以外的資料夾：make crashes PRIVATE=路徑))
	docker build -f docker/Dockerfile --target run-ubsan -t llm-fuzz:ubsan .
	docker run --rm --network none -e PYTHONPATH=/opt/experiment -v llm-fuzz-data:/data:ro \
		-v llm-fuzz-seeds:/seeds:ro -v "$(PRIVATE)/$(NAME):/private" \
		llm-fuzz:ubsan python3 /opt/triage/after_campaign.py /data/$(NAME) /private

report: ## 產生英文報告和投影片的 PDF
	$(PY) tools/build_report.py report
	$(PY) tools/build_report.py slides

submit: ## 產生要繳交的 PDF：封面有姓名和學號，檔名有組別，放在 out/
	$(PY) tools/build_report.py report --private
	$(PY) tools/build_report.py slides --private

crash: ## 觸發 Fuzzgoat 的一個 bug：make crash INPUT='[]'
	@printf '%s' '$(INPUT)' | docker run --rm -i --network none $(IMAGE) sh -c \
		'cat > /tmp/input; /fuzz/fuzzgoat/all_on/fuzzgoat_fuzzer /tmp/input 2>&1 | \
		sed -nE "s/(#[0-9]+) 0x[0-9a-f]+ in/\1/; /ERROR/,/LLVMFuzzerTestOneInput/p; /^(SUMMARY|Executed)/p"'

demo: ## 課堂展示：一個 crash 從發現、分群、最小化到迴歸測試，約 1 分鐘
	docker run --rm --network none $(IMAGE) python3 /opt/triage/demo.py

merge: ## 等 CI 全部通過後合併：make merge PR=3
	$(PY) tools/merge_pr.py $(PR)

prepublish: ## 公開 repo 之前，檢查歷史、Issue、PR 和 Actions 紀錄
	$(PY) tools/prepublish.py
