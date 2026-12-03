.PHONY: help install format format-check lint typecheck test ci-local build clean

.DEFAULT_GOAL := help

PKG := genefoundry_core

help: ## Display available targets
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z0-9_-]+:.*?##/ { printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

install: ## Install package and dev dependencies via uv
	uv sync --group dev

format: ## Format code with ruff
	uv run ruff format $(PKG) tests

format-check: ## Check formatting without modifying files
	uv run ruff format --check $(PKG) tests

lint: ## Lint with ruff
	uv run ruff check $(PKG) tests

typecheck: ## Run strict mypy on package
	uv run mypy $(PKG)

test: ## Run pytest suite
	uv run pytest

ci-local: format-check lint typecheck test ## Run full local CI gate

build: ## Build wheel and sdist
	uv build

clean: ## Remove build and cache artifacts
	rm -rf dist build .pytest_cache .mypy_cache .ruff_cache *.egg-info
