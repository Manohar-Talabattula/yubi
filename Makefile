PYTHON ?= .venv/Scripts/python.exe
ifeq (, $(wildcard $(PYTHON)))
PYTHON = python
endif

.PHONY: run test benchmark serve docker-run clean

run:
	$(PYTHON) -m voice_audit.cli run

test:
	$(PYTHON) -m pytest

benchmark:
	$(PYTHON) -m voice_audit.cli benchmark --calls 100000

serve:
	$(PYTHON) -m voice_audit.cli serve --host 0.0.0.0 --port 8000

docker-run:
	docker build -t yubi-voice-audit .
	docker run --rm yubi-voice-audit

clean:
	rm -rf .pytest_cache artifacts/*.jsonl
