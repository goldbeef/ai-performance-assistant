BIN     := bin/perfdiag
VERSION ?= $(shell date +%Y%m%d)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build linux test vet clean

build:
	go build -ldflags '$(LDFLAGS)' -o $(BIN) ./cmd/perfdiag

# eBPF only runs on Linux: cross-compile, then copy to a Linux VM or cloud host
linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags '$(LDFLAGS)' -o bin/perfdiag-linux-amd64 ./cmd/perfdiag
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags '$(LDFLAGS)' -o bin/perfdiag-linux-arm64 ./cmd/perfdiag

test:
	go test -race ./...

vet:
	go vet ./...

clean:
	rm -rf bin
