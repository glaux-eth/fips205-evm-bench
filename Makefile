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
	$(PYTHON) -m unittest discover -s runner
	$(PYTHON) -m unittest discover -s python
	$(PYTHON) python/export_eip8538_vectors.py --check
	$(FORGE) fmt --check
	mkdir -p $(LOG_DIR)
	$(FORGE) test --offline $(FORGE_ARGS) -vv > $(LOG_DIR)/prague.log || { cat $(LOG_DIR)/prague.log; exit 1; }
	tail -n 1 $(LOG_DIR)/prague.log
	FOUNDRY_CONFIG="$(CURDIR)/foundry.osaka.toml" $(FORGE) test --offline $(FORGE_ARGS) -vv > $(LOG_DIR)/osaka.log || { cat $(LOG_DIR)/osaka.log; exit 1; }
	tail -n 1 $(LOG_DIR)/osaka.log
	$(PYTHON) runner/run_matrix.py --prague-log $(LOG_DIR)/prague.log --osaka-log $(LOG_DIR)/osaka.log
	$(PYTHON) runner/measure.py --prague-log $(LOG_DIR)/prague.log --osaka-log $(LOG_DIR)/osaka.log

export-eip8538:
	$(PYTHON) python/export_eip8538_vectors.py
