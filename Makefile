OSES := darwin linux windows

.PHONY: build vet test cover lint tidy

build:
	CGO_ENABLED=0 go build ./...

vet:
	@for os in $(OSES); do GOOS=$$os go vet ./... || exit 1; done

test:
	go test -count=1 -race ./...

cover:
	go test -cover ./...

lint:
	golangci-lint run ./...

tidy:
	go mod tidy
