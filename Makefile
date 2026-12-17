# make help 列出所有指令
ifeq ($(OS),Windows_NT)
BOOT ?= py -3
PY := .venv/Scripts/python.exe
else
BOOT ?= python3
PY := .venv/bin/python
endif
IMAGE ?= llm-fuzz:dev
NOREPLY := 134591080+AnDeSiTe6001@users.noreply.github.com

.PHONY: help setup doc check test image merge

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

merge: ## 等 CI 全部通過後合併：make merge PR=3
	$(PY) tools/merge_pr.py $(PR)
