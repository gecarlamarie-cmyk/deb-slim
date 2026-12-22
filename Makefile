# =============================================================================
# deb-slim — Makefile racine (développement, tests, lint et build .deb)
# =============================================================================

.PHONY: run test lint build-deb clean

run:
	cd deb-slim && python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload

test:
	@if python3 -m pytest --version >/dev/null 2>&1; then \
		cd deb-slim && python3 -m pytest tests/ -v; \
	else \
		PYTHONPATH=deb-slim python3 -m unittest discover -s deb-slim/tests -v; \
	fi

lint:
	cd deb-slim && python3 -m ruff check . || true
	cd deb-slim && python3 -m mypy app deb_slim scanner || true

build-deb:
	cd deb-slim && bash packaging/build_deb.sh

clean:
	rm -rf deb-slim/dist deb-slim/build deb-slim/*.egg-info
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete 2>/dev/null || true
