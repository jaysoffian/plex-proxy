GO ?= go
ARCH ?= amd64

.PHONY: all build linux check
all: build

build:
	CGO_ENABLED=0 $(GO) build -trimpath -o plexproxy .

linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) $(GO) build -trimpath -ldflags='-s -w' -o plexproxy-linux-$(ARCH) .

check:
	@test -z "$$(gofmt -l *.go)" || { echo 'Run gofmt on Go sources'; exit 1; }
	$(GO) vet .
	$(GO) test .
	sh -n plexproxy.initd
