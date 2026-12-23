# make node                         all protocols for this machine
# make node PROTOCOLS=anytls        AnyTLS only
# make node-linux PROTOCOLS=anytls,vless   linux amd64 + arm64 into bin/
comma := ,
PROTOCOLS ?= anytls,vless,ss
# VLESS Vision needs sing-vmess built with_utls to recognize Reality connections.
TAGS := $(PROTOCOLS)$(if $(findstring vless,$(PROTOCOLS)),$(comma)with_utls)
SUFFIX := $(subst $(comma),-,$(PROTOCOLS))
# The version is the commit; without git (or -buildvcs) keel-node falls back
# to the commit Go embeds, else "dev".
VERSION ?= $(shell git describe --always --dirty --exclude '*' 2>/dev/null)
GOFLAGS_BUILD := -trimpath -ldflags "-s -w -buildid= $(if $(VERSION),-X main.version=$(VERSION))" -tags "$(TAGS)"

.PHONY: node node-linux release master test compat limits

node:
	CGO_ENABLED=0 go build $(GOFLAGS_BUILD) -o bin/keel-node-$(SUFFIX) ./cmd/keel-node

node-linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOFLAGS_BUILD) -o bin/keel-node-$(SUFFIX)-linux-amd64 ./cmd/keel-node
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build $(GOFLAGS_BUILD) -o bin/keel-node-$(SUFFIX)-linux-arm64 ./cmd/keel-node

# The signed node binaries for the master's dist directory, from the last
# commit: make release KEY=~/.config/keel/release.key (keel-release keygen
# makes a key; its public half goes into releaseKey in cmd/keel-node/update.go).
# The version is the commit Go embeds, which keel-release reads back.
KEY ?= $(HOME)/.config/keel/release.key
release:
	rm -rf bin/release && mkdir -p bin/release
	git clone -q . bin/release/src
	for arch in amd64 arm64; do \
		(cd bin/release/src && CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -trimpath -ldflags "-s -w -buildid=" -tags "$(TAGS)" \
			-o ../keel-node-linux-$$arch ./cmd/keel-node) || exit 1; \
	done
	rm -rf bin/release/src
	go run ./cmd/keel-release sign -key $(KEY) bin/release

master:
	cd master && cargo build --release

test:
	cd master && cargo test
	go test -race -tags anytls,vless,with_utls,ss ./...

# Client compatibility and limit tests; BIN must point at xray-*/mihomo/sing-box.
compat:
	test/compat/run.sh
limits:
	test/compat/limits.sh
