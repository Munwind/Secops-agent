ifeq ($(OS),Windows_NT)
PY ?= $(CURDIR)/backend/.venv/Scripts/python
else
PY ?= $(CURDIR)/backend/.venv/bin/python
endif
export PYTHONUTF8=1

.PHONY: install dev web test lint eval eval-advisory e2e schemas snapshots

install:            ## Cài backend (venv) + dashboard
	python -m venv backend/.venv && $(PY) -m pip install -r backend/requirements-dev.txt
	cd web && npm ci

dev:                ## Backend (phục vụ luôn dashboard đã build) ở http://127.0.0.1:8000
	cd backend && $(PY) -m uvicorn app.main:app --reload --port 8000

web:                ## Build dashboard tĩnh vào web/out
	cd web && npm run build

test:               ## Unit + contract + E2E API (LLM giả)
	cd backend && $(PY) -m pytest tests -q

lint:
	$(PY) -m ruff check backend/app backend/tests eval tests

eval:               ## Precision/recall "chỉ rule" vs "rule + agent" (đặt NVIDIA_API_KEY để chạy LLM thật)
	cd backend && $(PY) ../eval/run_eval.py

eval-advisory:      ## Trích xuất advisory văn bản (mục tiêu >= 13/15)
	cd backend && $(PY) ../eval/run_advisory_eval.py

e2e:                ## E2E trình duyệt (server phải đang chạy). WEB=https://... để chạy trên bản online
	$(PY) tests/e2e_browser.py --web $${WEB:-http://127.0.0.1:8000} $${API:+--api $$API}

schemas:            ## Xuất JSON Schema ra schemas/
	cd backend && $(PY) -m app.export_schemas

snapshots:          ## Tải lại snapshot CISA KEV + OSV vào backend/data
	cd backend && $(PY) -m scripts.build_snapshots
