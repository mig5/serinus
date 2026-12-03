GO ?= go
GOFLAGS ?= -trimpath
SERINUS := $(GO) run ./core/cmd/serinus

.PHONY: all build test test-go test-web fmt vet e2e

all: test build

build:
	CGO_ENABLED=0 $(GO) build $(GOFLAGS) -o bin/serinus ./core/cmd/serinus

test: test-go test-web

test-go:
	$(GO) test ./core/...

test-web:
	cd web && poetry install --with dev --no-interaction && poetry run pytest -q tests

fmt:
	gofmt -w core
	cd web && poetry run python -m compileall -q serinus_web

vet:
	$(GO) vet ./core/...

e2e:
	./scripts/e2e.sh

site:
	hugo --minify -s site --destination public

site-serve:
	hugo server -s site
