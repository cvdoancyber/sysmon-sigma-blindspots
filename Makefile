PY ?= python3
WORKERS ?= 2
export PYTHONHASHSEED = 0

.PHONY: all fetch-data experiment report reproduce test lint

all: test

fetch-data:
	sh scripts/fetch_data.sh

# the whole study: 5 configurations x 2,254 rules, repair, replay of 124 datasets (about 30 minutes on 2 cores)
experiment: fetch-data
	PYTHONPATH=src $(PY) -m blindspots experiment --out results --workers $(WORKERS)

report:
	PYTHONPATH=src $(PY) -m blindspots report

reproduce: experiment report

test:
	PYTHONPATH=src $(PY) -m pytest -q

lint:
	ruff check src tests
