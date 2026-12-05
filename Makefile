.PHONY: build test lint vuln scan docker ci

build:
	go build -trimpath -o portcullis ./cmd/portcullis

test:
	go test -race -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

lint:
	golangci-lint run

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

scan: build
	./portcullis scan --fail-on low examples/hardened
	./portcullis scan --fail-on none examples/homelab

docker:
	docker build -t portcullis:dev .

ci: lint test vuln scan
