GO ?= go
GOFMT ?= $(shell $(GO) env GOROOT)/bin/gofmt
BINARY ?= RecResolve

.PHONY: all build test test-race vet fmt fmt-check check clean

all: build

build:
	$(GO) build -o $(BINARY) .

test:
	$(GO) test ./...

test-race:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

fmt:
	$(GO) fmt ./...

fmt-check:
	@files="$$($(GOFMT) -l .)"; \
	if [ -n "$$files" ]; then \
		echo "gofmt is required for:"; \
		echo "$$files"; \
		exit 1; \
	fi

check: fmt-check vet test

clean:
	rm -f $(BINARY)
