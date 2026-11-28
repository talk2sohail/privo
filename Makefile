# Privo build targets. Requires Go 1.27+ (go.mod pins the toolchain).
# The version is the semantic version in internal/buildinfo/VERSION (docs/site/development/versioning.md).
VERSION := $(shell tr -d '[:space:]' < internal/buildinfo/VERSION)
LDFLAGS := -s -w
IMAGE   ?= privo:$(VERSION)

.PHONY: all build test vet lint vuln acceptance image clean ui ui-test ui-check ui-audit design-sync design-check docs docs-serve docs-requirements e2e-install e2e-check e2e-doctor e2e-auth e2e-smoke e2e-release e2e-explore e2e-cleanup

all: vet lint test build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/privo ./cmd/privo

test:
	go test -race -count=1 ./...

vet:
	go vet ./...

lint:
	golangci-lint run

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

# Black-box tests against the built binary (test/acceptance).
acceptance:
	go test -tags acceptance -count=1 -timeout 5m ./test/acceptance/...

image:
	docker build -t $(IMAGE) .

# The admin app (web/, ADR 0019). Needs Node 22. Its build in web/dist is
# committed, so `build` and `image` never need Node; run `make ui` after
# changing anything in web/ and commit web/dist with it.
ui:
	cd web && npm ci && npm run build

ui-test:
	cd web && npm ci && npm run typecheck && npm test

# CI: the tests pass and the committed build is exactly what the source builds.
ui-check: ui-test
	cd web && npm run build
	git diff --exit-code -- web/dist
	test -z "$$(git status --porcelain -- web/dist)"

# CI (F14 R-05): production dependencies have no known vulnerability and
# every package's registry signature checks. Install scripts never run
# (web/.npmrc).
ui-audit:
	cd web && npm audit --omit=dev && npm audit signatures

# Shared design tokens, brand mark, and self-hosted Geist fonts (docs/design-system.md).
# Synced into site/public/ (standalone Dockerfile) and internal/web/assets/ (go:embed + Vite).
design-sync:
	mkdir -p site/public/fonts internal/web/assets/fonts
	cp design/tokens.css site/public/tokens.css
	cp design/tokens.css internal/web/assets/tokens.css
	cp design/brand/favicon.svg site/public/favicon.svg
	cp design/brand/favicon.svg internal/web/assets/favicon.svg
	cp design/fonts/*.woff2 site/public/fonts/
	cp design/fonts/*.woff2 internal/web/assets/fonts/

design-check:
	cmp -s design/tokens.css site/public/tokens.css
	cmp -s design/tokens.css internal/web/assets/tokens.css
	cmp -s design/brand/favicon.svg site/public/favicon.svg
	cmp -s design/brand/favicon.svg internal/web/assets/favicon.svg
	@for f in design/fonts/*.woff2; do \
	  b=$$(basename "$$f"); \
	  cmp -s "$$f" "site/public/fonts/$$b" || exit 1; \
	  cmp -s "$$f" "internal/web/assets/fonts/$$b" || exit 1; \
	done

# The documentation site (mkdocs.yml, pages in docs/site/; docs/documentation-site.md).
# Needs Python 3.12. Installs only the pinned, hashed requirements, and only
# wheels, so no package runs code at install time. The site goes to build/site.
PYTHON    ?= python3
DOCS_VENV := build/docs-venv
# python:3.12-slim on 2026-11-22, used only to regenerate docs/requirements.txt.
DOCS_PY_IMAGE := python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b

$(DOCS_VENV)/.installed: docs/requirements.txt
	rm -rf $(DOCS_VENV)
	$(PYTHON) -m venv $(DOCS_VENV)
	$(DOCS_VENV)/bin/pip install --quiet --disable-pip-version-check --require-hashes --only-binary=:all: -r docs/requirements.txt
	touch $@

docs: $(DOCS_VENV)/.installed
	$(DOCS_VENV)/bin/mkdocs build --strict

docs-serve: $(DOCS_VENV)/.installed
	$(DOCS_VENV)/bin/mkdocs serve --strict --dev-addr 127.0.0.1:8000

# After editing docs/requirements.in: pin every dependency with its hashes.
# Commit the two files on their own.
docs-requirements:
	docker run --rm -v "$(CURDIR)/docs:/docs" -w /docs $(DOCS_PY_IMAGE) sh -c \
	  'pip install --quiet --root-user-action=ignore pip-tools && pip-compile --quiet --generate-hashes --allow-unsafe --strip-extras --no-emit-index-url --output-file requirements.txt requirements.in'

# E2E AI client wrapper verification harness (e2e/). Targets deployed staging/prod Privo.
TARGET  ?= staging
PERSONA ?= owner

e2e-install:
	cd e2e && npm install && npx playwright install chromium

e2e-check:
	cd e2e && npm run typecheck && npm test

e2e-doctor:
	cd e2e && npm run probe -- doctor --target $(TARGET)

e2e-auth:
	cd e2e && npm run probe -- auth --target $(TARGET) --persona $(PERSONA)

e2e-smoke:
	cd e2e && npm run probe -- run --target $(TARGET) --suite smoke

e2e-release:
	cd e2e && npm run probe -- run --target $(TARGET) --suite release

e2e-explore:
	cd e2e && npm run probe -- run --target $(TARGET) --suite explore

e2e-cleanup:
	cd e2e && npm run probe -- cleanup --target $(TARGET)

clean:
	rm -rf bin build
