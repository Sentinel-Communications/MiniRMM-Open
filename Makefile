# MiniRMM build. Static binaries, no CGO.
# Releases are semver, from the VERSION file. Agents update only to a
# higher version, so bump it for every release you hand out.
VERSION ?= $(shell cat VERSION)
# The release public keys built into agents, server and installers. Agents
# refuse any update not signed by one of them. RELEASE_PUB names one or
# more key files (each holds one or more keys, one per line); their keys
# are joined with commas. Use your own:
#   go run ./cmd/minirmm-release keygen -key ~/release.key -pub deploy/release.pub
RELEASE_PUB ?= deploy/release.pub
PUBKEY  := $(shell cat $(RELEASE_PUB) 2>/dev/null | tr -d ' \r\t' | grep -v '^$$' | paste -sd, -)
# make dist RELEASE_KEY=path signs the agents (manifest + signature).
# SIGNED=1 without RELEASE_KEY builds a release that is signed later with
# `make sign` (CI builds without the key, then signs in a separate step):
# the installers then require a signature.
RELEASE_KEY ?=
SIGNED ?= $(RELEASE_KEY)
LDFLAGS := -s -w -X main.version=$(VERSION) -X github.com/sentinel-communications/minirmm-open/internal/release.PublicKey=$(PUBKEY)
# SOURCE_URL points the dashboard's "source code" link at a fork's own
# repository (the AGPL asks you to offer users the source of what you run).
SOURCE_URL ?=
ifneq ($(SOURCE_URL),)
LDFLAGS += -X github.com/sentinel-communications/minirmm-open/internal/server/httpd.SourceURL=$(SOURCE_URL)
endif
GOFLAGS := -trimpath
DIST    := dist

export CGO_ENABLED=0

.PHONY: all server agents test test-32bit test-tenant vet vet-windows dist sign clean export-public licenses

all: server agents

server:
	GOOS=linux GOARCH=amd64 go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/minirmm-server-linux-amd64 ./cmd/minirmm-server
	GOOS=linux GOARCH=arm64 go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/minirmm-server-linux-arm64 ./cmd/minirmm-server

agents:
	GOOS=linux GOARCH=amd64 go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/minirmm-agent-linux-amd64 ./cmd/minirmm-agent
	GOOS=linux GOARCH=arm64 go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/minirmm-agent-linux-arm64 ./cmd/minirmm-agent
	GOOS=windows GOARCH=amd64 go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/minirmm-agent-windows-amd64.exe ./cmd/minirmm-agent
	GOOS=windows GOARCH=386 go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/minirmm-agent-windows-386.exe ./cmd/minirmm-agent

# dist also copies the installer and writes checksums, ready for
# deploy/install-server.sh to put in the server's download directory.
dist: all
ifneq ($(SIGNED),)
	@test -n "$(PUBKEY)" || { echo "no release key in $(RELEASE_PUB)" >&2; exit 1; }
	sed 's|^RELEASE_PUB=""$$|RELEASE_PUB="$(PUBKEY)"|' deploy/install.sh > $(DIST)/install.sh
	grep -q '^RELEASE_PUB="..*"$$' $(DIST)/install.sh
	sed "s|^\$$ReleasePub = ''$$|\$$ReleasePub = '$(PUBKEY)'|" deploy/install.ps1 > $(DIST)/install.ps1
	grep -q "^\$$ReleasePub = '..*'$$" $(DIST)/install.ps1
	for f in install-server.sh proxmox-lxc.sh; do \
		sed 's|^RELEASE_PUB=""$$|RELEASE_PUB="$(PUBKEY)"|' deploy/$$f > $(DIST)/$$f && grep -q '^RELEASE_PUB="..*"$$' $(DIST)/$$f || exit 1; \
	done
else
	cp deploy/install.sh $(DIST)/install.sh
	cp deploy/install.ps1 $(DIST)/install.ps1
	cp deploy/install-server.sh deploy/proxmox-lxc.sh $(DIST)/
endif
	rm -f $(DIST)/*.manifest.json $(DIST)/*.sig
	cp LICENSE THIRD_PARTY_LICENSES $(DIST)/
	cd $(DIST) && sha256sum minirmm-server-linux-amd64 minirmm-server-linux-arm64 minirmm-agent-linux-amd64 minirmm-agent-linux-arm64 minirmm-agent-windows-amd64.exe minirmm-agent-windows-386.exe install.sh install.ps1 install-server.sh proxmox-lxc.sh > SHA256SUMS
ifneq ($(RELEASE_KEY),)
	$(MAKE) --no-print-directory sign
endif

# sign signs the agents already in DIST (manifest + signature) and
# SHA256SUMS itself (SHA256SUMS.sig, checked by the server installers).
# Signing doesn't change any file SHA256SUMS lists.
sign:
	@test -n "$(RELEASE_KEY)" || { echo "sign: set RELEASE_KEY" >&2; exit 1; }
	cd $(DIST) && sha256sum -c --quiet SHA256SUMS
	go run ./cmd/minirmm-release sign -key $(RELEASE_KEY) -version $(VERSION) -platform linux/amd64 $(DIST)/minirmm-agent-linux-amd64
	go run ./cmd/minirmm-release sign -key $(RELEASE_KEY) -version $(VERSION) -platform linux/arm64 $(DIST)/minirmm-agent-linux-arm64
	go run ./cmd/minirmm-release sign -key $(RELEASE_KEY) -version $(VERSION) -platform windows/amd64 $(DIST)/minirmm-agent-windows-amd64.exe
	go run ./cmd/minirmm-release sign -key $(RELEASE_KEY) -version $(VERSION) -platform windows/386 $(DIST)/minirmm-agent-windows-386.exe
	go run ./cmd/minirmm-release sign-sums -key $(RELEASE_KEY) $(DIST)/SHA256SUMS

# export-public writes the tree for the public repo to EXPORT_DIR, which
# must not exist yet (nothing is ever deleted here). Files marked
# export-ignore in .gitattributes (private notes) are left out. It fails if
# any term in PRIVATE_TERMS (one per line, kept outside the repo) or a key
# or database file is found; the half-checked tree is then left for review.
# EXPORT_REF is a commit or tag.
EXPORT_REF ?= HEAD
EXPORT_DIR ?= dist/public-$(VERSION)
PRIVATE_TERMS ?= $(HOME)/.config/minirmm/private-terms.txt
export-public:
	@test -s "$(PRIVATE_TERMS)" || { echo "$(PRIVATE_TERMS) missing: can't check for private details" >&2; exit 1; }
	@test ! -e "$(EXPORT_DIR)" || { echo "$(EXPORT_DIR) already exists: remove it or set EXPORT_DIR" >&2; exit 1; }
	mkdir -p "$(EXPORT_DIR)"
	git archive --format=tar "$(EXPORT_REF)" | tar -x -C "$(EXPORT_DIR)"
	@if grep -r -I -l -i -F -f "$(PRIVATE_TERMS)" "$(EXPORT_DIR)"; then echo "NOT READY: the files above hold private details" >&2; exit 1; fi
	@if find "$(EXPORT_DIR)" -type f \( -name '*.key' -o -name '*.pem' -o -name '*.age' -o -name '*.db' -o -name '*.db-*' -o -name 'private-terms*' \) | grep .; then echo "NOT READY: key or database files" >&2; exit 1; fi
	@echo "public tree in $(EXPORT_DIR) ($$(find "$(EXPORT_DIR)" -type f | wc -l) files); no private details found"

# The Windows agent code can't run here: it is at least compiled and vetted.
# licenses rewrites THIRD_PARTY_LICENSES from the modules the binaries link.
licenses:
	sh tools/licenses.sh > THIRD_PARTY_LICENSES.new
	mv -f THIRD_PARTY_LICENSES.new THIRD_PARTY_LICENSES

test: vet-windows
	go test ./...

# The pages again, as somebody limited to the only tenant sees them: what a
# page needs and wouldn't get then shows up here.
test-tenant:
	MINIRMM_TEST_LIMITED=1 go test -count=1 ./internal/server/httpd

# The agent's code as a 32-bit program (numbers that don't fit an int there).
test-32bit:
	CGO_ENABLED=0 GOARCH=386 go test -count=1 ./cmd/minirmm-agent ./internal/agent/... ./internal/api/... ./internal/release/...

vet: vet-windows
	go vet ./...

vet-windows:
	GOOS=windows GOARCH=amd64 go vet ./cmd/minirmm-agent ./internal/agent/... ./internal/installtest
	GOOS=windows GOARCH=386 go vet ./cmd/minirmm-agent ./internal/agent/... ./internal/installtest

clean:
	rm -rf dist
