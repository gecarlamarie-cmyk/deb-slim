# =============================================================================
# deb-slim — Makefile de développement, tests et packaging .deb
# =============================================================================

PYTHON ?= python3
PYTEST ?= pytest
APP_MODULE ?= app.main:app
HOST ?= 127.0.0.1
PORT ?= 8000
VERSION := $(shell $(PYTHON) -c "from deb_slim.version import VERSION; print(VERSION)")

.PHONY: help install run scan apply rules test build-deb clean

help:
	@echo "Cibles disponibles pour deb-slim ($(VERSION)) :"
	@echo "  make install    Installer les dépendances Python (requirements.txt)"
	@echo "  make run        Lancer le serveur web FastAPI sur http://$(HOST):$(PORT)"
	@echo "  make scan       Exécuter un scan disque en CLI"
	@echo "  make rules      Afficher les règles chargées et leurs badges de sécurité"
	@echo "  make apply      Lancer une simulation dry-run (ajouter CONFIRM=1 pour appliquer)"
	@echo "  make test       Exécuter la suite de tests pytest (fallback unittest)"
	@echo "  make build-deb  Construire le paquet dist/deb-slim_$(VERSION)_amd64.deb + SHA256"
	@echo "  make clean      Supprimer les artefacts de build temporaires"

install:
	$(PYTHON) -m pip install -r requirements.txt

run:
	$(PYTHON) -m uvicorn $(APP_MODULE) --host $(HOST) --port $(PORT)

scan:
	$(PYTHON) -m deb_slim.cli scan --path /home

rules:
	$(PYTHON) -m deb_slim.cli rules

apply:
	@if [ "$(CONFIRM)" = "1" ]; then \
		$(PYTHON) -m deb_slim.cli apply --execute; \
	else \
		$(PYTHON) -m deb_slim.cli apply --dry-run; \
	fi

test:
	@if command -v $(PYTEST) >/dev/null 2>&1; then \
		$(PYTEST) -v tests/; \
	else \
		$(PYTHON) -m unittest discover -s tests -v; \
	fi

build-deb:
	bash packaging/build_deb.sh

clean:
	rm -rf dist/ build/ .pytest_cache/
	find . -type d -name "__pycache__" -exec rm -rf {} +
