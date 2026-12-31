.PHONY: check venv lint test page example images
PY := .venv/bin/python

check: lint test page

venv:
	uv venv -q --allow-existing -p 3.13 .venv
	uv pip install -q -p $(PY) -r requirements-dev.txt

lint:
	@.venv/bin/ruff check -q . && .venv/bin/ruff format -q --check .

test:
	@$(PY) -B -m pytest -q -p no:cacheprovider tests

page:
	@TZ=America/Chicago node --test --test-reporter=dot webtest/*.test.mjs  # a zone that sets its clocks back

example:
	@$(PY) -B tests/example.py

images:
	@python3 -B docs/images/draw.py
	@node docs/images/shots.mjs
