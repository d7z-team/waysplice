GOLANGCI_LINT_PACKAGE ?= github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
NFPM_PACKAGE ?= github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.0
VERSION ?= 0.0.0
RELEASE ?= 1

.PHONY: check fmt lint test race chaos vet tidy build cli-assets package proto

check: vet test

proto:
	@set -eu; \
	bin=$$(mktemp -d); \
	trap 'rm -rf "$$bin"' EXIT; \
	module=github.com/aperturerobotics/protobuf-go-lite; \
	version=$$(go list -m -f '{{.Version}}' "$$module"); \
	GOBIN="$$bin" go install "$$module/cmd/protoc-gen-go-lite@$$version"; \
	protoc --plugin="$$bin/protoc-gen-go-lite" --go-lite_out=. \
		--go-lite_opt=paths=source_relative,features=marshal+unmarshal+unmarshal_unsafe+size \
		internal/protocol/mesh.proto

fmt:
	go run $(GOLANGCI_LINT_PACKAGE) fmt ./...
	cd yamux && go run $(GOLANGCI_LINT_PACKAGE) fmt ./...
	cd client && go run $(GOLANGCI_LINT_PACKAGE) fmt ./...

lint:
	go run $(GOLANGCI_LINT_PACKAGE) run ./...
	cd yamux && go run $(GOLANGCI_LINT_PACKAGE) run ./...
	cd client && go run $(GOLANGCI_LINT_PACKAGE) run --build-tags ci ./...

test:
	go test ./...
	cd yamux && go test ./...
	cd client && go test -tags ci ./...

race:
	go test -race ./...
	cd yamux && go test -race ./...
	cd client && go test -tags ci -race ./...

chaos:
	cd yamux && go test -race -count=1 -run '^TestChaos' ./...
	cd client && go test -tags ci -race -count=1 -run '^TestChaos' ./internal/platform ./internal/issuer ./internal/ui
	go test -race -count=1 -timeout=5m -run '^TestChaos' . ./internal/revocation ./portmap ./service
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
	cd client && go vet -tags ci ./...

tidy:
	go mod tidy
	cd yamux && go mod tidy
	cd client && go mod tidy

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

.PHONY: logos client-linux client-windows client-macos client-android

logos:
	rsvg-convert -w 512 -h 512 logos/waysplice.svg -o logos/waysplice.png
	printf '.background { display: none; }\n' | rsvg-convert -s /dev/stdin -w 512 -h 512 logos/waysplice.svg -o logos/waysplice-transparent.png

client-linux:
	cd client && go build -o ../build/client/linux/waysplice-client .
	cd client && go build -o ../build/client/linux/waysplice-vpn ./cmd/waysplice-vpn
	tar -czf build/client/linux-$$(go env GOARCH).tar.gz -C build/client/linux waysplice-client waysplice-vpn \
		-C "$(CURDIR)/logos" waysplice.svg -C "$(CURDIR)/client/assets" waysplice.desktop

client-windows:
	bash client/windows.sh

client-macos:
	VERSION="$(VERSION)" bash client/macos.sh

client-android:
	bash client/android/build.sh
