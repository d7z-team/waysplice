GOLANGCI_LINT_PACKAGE ?= github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
NFPM_PACKAGE ?= github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.0
VERSION ?= 0.0.0
RELEASE ?= 1

.PHONY: check fmt lint test race chaos vet tidy build cli-assets package

check: vet test

fmt:
	go run $(GOLANGCI_LINT_PACKAGE) fmt ./...
	cd yamux && go run $(GOLANGCI_LINT_PACKAGE) fmt ./...

lint:
	go run $(GOLANGCI_LINT_PACKAGE) run ./...
	cd yamux && go run $(GOLANGCI_LINT_PACKAGE) run ./...

test:
	go test ./...
	cd yamux && go test ./...

race:
	go test -race ./...
	cd yamux && go test -race ./...

chaos:
	go test -race -count=1 -timeout=5m -run '^TestChaos' . ./internal/pkihttp ./pki/issuer ./service
	go test -race -count=1 -timeout=5m -run '^TestChaos' ./e2e -args -extended
	go test -race -count=1 -timeout=5m ./e2e -args -extended -portshare
	@set -eu; \
	replay=$$(mktemp -d); \
	trap 'rm -rf "$$replay"' EXIT; \
	go test -c -o "$$replay/mesh.test" ./e2e; \
	for seed in 1 2 3 4 5 6 7 8 9 10; do \
		"$$replay/mesh.test" -test.v -test.run '^TestSeededChaos$$' -test.timeout 3m -extended -seed "$$seed"; \
	done

vet:
	go vet ./...
	cd yamux && go vet ./...

tidy:
	go mod tidy
	cd yamux && go mod tidy

build:
	go build -o build/waysplice ./cmd/waysplice

cli-assets:
	GOOS=$$(go env GOHOSTOS) GOARCH=$$(go env GOHOSTARCH) go run ./cmd/internal/gendocs build/cli "$(VERSION)"

package: export PKG_VERSION = $(VERSION)
package: export PKG_RELEASE = $(RELEASE)
package:
	mkdir -p build
	@set -eu; \
	stage=$$(mktemp -d build/.packages.XXXXXXXX); \
	trap 'rm -rf "$$stage"' EXIT; \
	mkdir "$$stage/packages"; \
	host_os=$$(go env GOHOSTOS); \
	host_arch=$$(go env GOHOSTARCH); \
	GOOS=$$host_os GOARCH=$$host_arch go run ./cmd/internal/gendocs "$$stage/cli" "$$PKG_VERSION"; \
	for arch in amd64 arm64; do \
		binary="$$stage/waysplice-$$arch"; \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -trimpath \
			-ldflags "-s -w -X main.buildVersion=$$PKG_VERSION -X gopkg.d7z.net/waysplice/service/localapi.defaultSocketPath=/run/waysplice/waysplice.sock" \
			-o "$$binary" ./cmd/waysplice; \
		for format in apk deb rpm archlinux; do \
			zsh_dir=/usr/share/zsh/site-functions; \
			if [ "$$format" = deb ]; then zsh_dir=/usr/share/zsh/vendor-completions; fi; \
			GOOS=$$host_os GOARCH=$$host_arch PKG_ARCH=$$arch PKG_BINARY="$$binary" PKG_ASSETS="$$stage/cli" PKG_ZSH_DIR="$$zsh_dir" go run $(NFPM_PACKAGE) package \
				--config packaging/nfpm.yaml --packager "$$format" --target "$$stage/packages/"; \
		done; \
	done; \
	(cd "$$stage/packages" && sha256sum waysplice* > SHA256SUMS); \
	rm -rf build/packages; \
	mv "$$stage/packages" build/packages
