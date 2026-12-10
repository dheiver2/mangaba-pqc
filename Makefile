GOFIPS140 ?= v1.26.0
.PHONY: build test race fips fuzz vuln bench docker
build:
	CGO_ENABLED=0 GOFIPS140=$(GOFIPS140) go build -trimpath -o bin/mpqc ./cmd/mpqc
test:
	go test ./...
race:
	go test -race ./...
fips:
	GOFIPS140=$(GOFIPS140) GODEBUG=fips140=on go test ./...
fuzz:
	go test -run '^$$' -fuzz '^FuzzOpen$$' -fuzztime 60s ./pkg/envelope
	go test -run '^$$' -fuzz '^FuzzVerify$$' -fuzztime 60s ./pkg/sign
	go test -run '^$$' -fuzz '^FuzzUnpack$$' -fuzztime 60s ./pkg/wire
	go test -run '^$$' -fuzz '^FuzzCanonical$$' -fuzztime 60s ./pkg/wire
vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...
bench:
	go test -run '^$$' -bench . -benchtime 2s ./pkg/envelope ./pkg/sign ./pkg/solutions/finance
docker:
	docker build -t mangaba-pqc .
