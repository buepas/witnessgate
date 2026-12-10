.PHONY: test replay-example paper lint

PYTHON ?= python3

test:
	$(PYTHON) -m unittest discover -s tests -v

replay-example:
	$(PYTHON) -m examples.replay_demo

paper:
	tectonic paper/ifipsec2027/main.tex

lint:
	ruff check angrllm tests examples scripts
