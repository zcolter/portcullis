.PHONY: build test lint vuln scan docker ci

build:
	go build -trimpath -o labguard ./cmd/labguard

test:
	go test -race -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

lint:
	golangci-lint run

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

scan: build
	./labguard scan --fail-on low examples/hardened
	./labguard scan --fail-on none examples/homelab

docker:
	docker build -t labguard:dev .

ci: lint test vuln scan
