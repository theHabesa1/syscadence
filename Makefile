# Short names for what CI does. Everything is plain Go, so on a machine without
# make the commands below can be typed by hand.

GO      ?= go
VERSION ?= devel
IMAGE   ?= syscadence:$(VERSION)

.DEFAULT_GOAL := help
.PHONY: help build bpf test race vet fmt fmt-check validate compile eval check correlator vuln image clean

help: ## Show this list
	@awk -F ':.*## ' '/^[a-z-]+:.*## / {printf "  %-12s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

build: ## Build the program into dist/
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o dist/ ./cmd/syscadence

bpf: ## Build the kernel programs (Linux, clang 18). Do this before "build" to get the ebpf source
	$(MAKE) -C bpf

test: ## Run all tests
	$(GO) test ./...

race: ## Run all tests with the race detector
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

fmt: ## Format all Go files
	gofmt -w .

fmt-check:
	@test -z "$$(gofmt -l .)" || { echo "run make fmt:"; gofmt -l .; exit 1; }

validate: ## Run the self-tests of the rule files
	$(GO) run ./cmd/syscadence validate

compile: ## Write the SIEM rules in compiled/ and docs/coverage.md again
	$(GO) run ./cmd/syscadence compile --target all --out compiled --coverage docs/coverage.md

eval: ## Measure hits and false alarms on the test corpus
	$(GO) run ./cmd/syscadence eval

check: fmt-check vet test validate ## What to run before a pull request

correlator: ## Test the AWS correlator, which is a module of its own
	cd deploy/aws/correlator && $(GO) vet ./... && $(GO) test ./...

vuln: ## Look for known vulnerabilities in what the program uses
	$(GO) run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

image: ## Build the container image
	docker build -f deploy/docker/Dockerfile --build-arg VERSION=$(VERSION) -t $(IMAGE) .

clean:
	rm -rf dist build
