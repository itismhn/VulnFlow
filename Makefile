.PHONY: help install dev-db migrate api worker web test lint typecheck demo version-check release \
	docker-env docker-up docker-upgrade docker-down docker-ps docker-logs docker-admin docker-demo docker-backup docker-restore docker-bundle

BACKEND := backend
FRONTEND := frontend
PY := $(BACKEND)/.venv/bin
COMPOSE := docker compose -f deploy/docker-compose.yml --env-file .env
BUNDLE := dist/vulnflow-offline
PLATFORM ?= linux/amd64
RELEASE_PYTHON ?= python3
BUMP ?= patch
# Extra docker build flags, e.g. BUILD_FLAGS="--build-arg HTTPS_PROXY=http://proxy:3128"
BUILD_FLAGS ?=
IMAGES := vulnflow-api:latest vulnflow-web:latest postgres:17-alpine redis:7-alpine

help:  ## Show available commands
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

version-check:  ## Check that package versions and the changelog agree (Python 3.12+)
	$(RELEASE_PYTHON) scripts/release.py --check

release:  ## Prepare a release from Unreleased notes (BUMP=patch|minor|major)
	$(RELEASE_PYTHON) scripts/release.py $(BUMP)

install:  ## Install backend (uv) and frontend (pnpm) dependencies
	cd $(BACKEND) && uv sync
	cd $(FRONTEND) && pnpm install

dev-db:  ## Create local Postgres databases for development and tests
	createdb rm_dev || true
	createdb rm_test || true

migrate:  ## Apply database migrations and create the default admin on a fresh install
	cd $(BACKEND) && .venv/bin/alembic upgrade head && .venv/bin/python -m app.cli ensure-admin

api:  ## Run the API with auto-reload on :8000
	cd $(BACKEND) && .venv/bin/uvicorn app.main:app --reload --port 8000

worker:  ## Run the background worker (imports and reports)
	cd $(BACKEND) && .venv/bin/celery -A app.workers.celery_app worker --beat --schedule /tmp/rm-celerybeat-schedule --loglevel=info --pool threads --concurrency 4

web:  ## Run the web UI with hot reload on :5173
	cd $(FRONTEND) && pnpm dev

demo:  ## Load demo networks and four months of synthetic scans
	cd $(BACKEND) && .venv/bin/python -m app.cli seed-demo

test:  ## Run backend tests
	cd $(BACKEND) && .venv/bin/pytest

lint:  ## Lint backend and frontend
	cd $(BACKEND) && .venv/bin/ruff check app tests && .venv/bin/ruff format --check app tests
	cd $(FRONTEND) && pnpm lint

typecheck:  ## Type-check backend and frontend
	cd $(BACKEND) && .venv/bin/mypy app
	cd $(FRONTEND) && pnpm exec tsc --noEmit

docker-env:  ## Create .env with random secrets (for plain-http trial use)
	@test ! -f .env || { echo ".env already exists, not overwriting"; exit 1; }
	sed -e "s/^RM_SECRET_KEY=.*/RM_SECRET_KEY=$$(openssl rand -hex 48)/" \
		-e "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$$(openssl rand -hex 24)/" \
		-e "s/^RM_COOKIE_SECURE=.*/RM_COOKIE_SECURE=false/" \
		.env.example > .env
	@echo "Wrote .env. RM_COOKIE_SECURE=false: set it to true once you serve over HTTPS."

docker-up:  ## Build and start the production stack
	@started=$$(date -u +%Y-%m-%dT%H:%M:%SZ); \
	$(COMPOSE) up -d --build --wait || { \
		status=$$?; \
		$(COMPOSE) logs --no-color --since "$$started" --tail=60 migrate >&2; \
		exit $$status; \
	}

docker-upgrade:  ## Pull updates and restart Docker with the existing settings and data
	@test -f .env || { echo "Restore this installation's .env before upgrading." >&2; exit 1; }
	git pull --ff-only
	$(MAKE) docker-up

docker-down:  ## Stop the production stack (data volumes are kept)
	$(COMPOSE) down

docker-ps:  ## Show container status
	$(COMPOSE) ps

docker-logs:  ## Follow logs of all containers
	$(COMPOSE) logs -f --tail=100

docker-admin:  ## Create the first admin account in the Docker stack
	$(COMPOSE) exec api python -m app.cli create-admin

docker-demo:  ## Load demo data into the Docker stack
	$(COMPOSE) exec api python -m app.cli seed-demo

docker-backup:  ## Full backup (database, scans, reports) into the backups volume, with a copy in backups/
	@mkdir -p backups
	@name=$$($(COMPOSE) exec -T api python -m app.cli backup --print-name) \
		&& $(COMPOSE) cp api:/backups/$$name backups/$$name \
		&& ls -lh backups/$$name

docker-restore:  ## Replace ALL data with a backup: make docker-restore FILE=backups/vulnflow-....tar.gz
	@test -f "$(FILE)" || { echo "Usage: make docker-restore FILE=backups/<archive>.tar.gz"; exit 1; }
	$(COMPOSE) cp $(FILE) api:/backups/
	@# docker cp writes the file as root; the app user must be able to read it
	$(COMPOSE) exec -T -u root api chown app /backups/$(notdir $(FILE))
	$(COMPOSE) stop web api worker
	$(COMPOSE) run --rm --no-deps api python -m app.cli restore $(notdir $(FILE))
	$(COMPOSE) up -d

docker-bundle:  ## Build images for a host without internet into dist/vulnflow-offline.zip (PLATFORM=linux/amd64)
	rm -rf $(BUNDLE) dist/vulnflow-offline.zip && mkdir -p $(BUNDLE)/deploy
	docker build --platform $(PLATFORM) $(BUILD_FLAGS) -t vulnflow-api:latest $(BACKEND)
	docker build --platform $(PLATFORM) $(BUILD_FLAGS) -t vulnflow-web:latest $(FRONTEND)
	docker pull --platform $(PLATFORM) postgres:17-alpine
	docker pull --platform $(PLATFORM) redis:7-alpine
	docker save --platform $(PLATFORM) -o $(BUNDLE)/vulnflow-images.tar $(IMAGES)
	@# The offline host has no source tree, so it runs the prebuilt images only
	grep -v '^ *build: ' deploy/docker-compose.yml > $(BUNDLE)/deploy/docker-compose.yml
	cp .env.example README.md docs/offline-install.md $(BUNDLE)/
	cd dist && zip -qr vulnflow-offline.zip vulnflow-offline
	@ls -lh dist/vulnflow-offline.zip
