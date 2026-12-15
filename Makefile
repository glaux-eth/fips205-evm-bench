PYTHON ?= python3
FORGE ?= forge
FORGE_ARGS ?=
REGENERATE ?= auto
LOG_DIR := out/bench-logs

ifeq ($(REGENERATE),0)
CORPUS_MODE := --verify
else ifeq ($(REGENERATE),1)
CORPUS_MODE := --check
else
CORPUS_MODE := --check-if-available
endif

.PHONY: reproduce export-eip8538
reproduce:
	$(PYTHON) runner/generate_corpus.py $(CORPUS_MODE)
	$(FORGE) fmt --check
	mkdir -p $(LOG_DIR)
	$(FORGE) test --offline $(FORGE_ARGS) -vv > $(LOG_DIR)/prague.log || { cat $(LOG_DIR)/prague.log; exit 1; }
	tail -n 1 $(LOG_DIR)/prague.log
	$(PYTHON) scripts/check_parity.py --out out
	FOUNDRY_CONFIG=foundry.osaka.toml $(FORGE) test --offline $(FORGE_ARGS) -vv > $(LOG_DIR)/osaka.log || { cat $(LOG_DIR)/osaka.log; exit 1; }
	tail -n 1 $(LOG_DIR)/osaka.log
	$(PYTHON) scripts/check_parity.py --out out-osaka
	$(PYTHON) runner/run_matrix.py --prague-log $(LOG_DIR)/prague.log --osaka-log $(LOG_DIR)/osaka.log
	$(PYTHON) runner/measure.py --prague-log $(LOG_DIR)/prague.log --osaka-log $(LOG_DIR)/osaka.log
	$(PYTHON) python/export_eip8538_vectors.py
	$(PYTHON) -m unittest discover

export-eip8538:
	$(PYTHON) python/export_eip8538_vectors.py
