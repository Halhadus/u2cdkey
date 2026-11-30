.PHONY: setup test test-full build
PYTHON ?= python3
setup:
	$(PYTHON) tools/setup_workspace.py
test:
	$(PYTHON) tools/ci.py
test-full:
	$(PYTHON) tools/ci.py --full
build:
	./u2cdkey build
