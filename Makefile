# Runnel-Plugin "ldap". Ziele: make build | test | lint | fuzz | dist | cover | vulncheck | runnel-test
GOLANGCI_LINT_VERSION   := v2.15.0
GOVULNCHECK_VERSION     := v1.9.0
GOVULNCHECK             := bin/tools/$(GOVULNCHECK_VERSION)/govulncheck
CYCLONEDX_GOMOD_VERSION := v1.12.0
CYCLONEDX_GOMOD         := bin/tools/$(CYCLONEDX_GOMOD_VERSION)/cyclonedx-gomod
# Ohne passendes golangci-lint im PATH: make lint GOLANGCI_LINT=bin/tools/golangci-lint
GOLANGCI_LINT ?= golangci-lint
FUZZTIME      ?= 30s
# Runnel für die Tests gegen den Host, z. B. RUNNEL_BIN=../runnel/bin/runnel
RUNNEL_BIN    ?=

.PHONY: build test lint fmt fuzz bench dist notices cover vulncheck runnel-test clean

## build: Plugin für dieses System nach bin/ bauen
build:
	CGO_ENABLED=0 go build -trimpath -o bin/ldap$(shell go env GOEXE) .

## test: alle Tests mit Race-Detector (Tests mit LDAP-Server nur mit slapd, gegen Runnel nur mit RUNNEL_BIN)
test:
	RUNNEL_BIN=$(RUNNEL_BIN) go test -race ./...

## lint: golangci-lint für Linux- und Windows-Code
lint:
	$(GOLANGCI_LINT) run ./...
	GOOS=windows $(GOLANGCI_LINT) run ./...

## fmt: Quelltext formatieren
fmt:
	$(GOLANGCI_LINT) fmt ./...

## fuzz: Filter mit Platzhaltern, Werte für Filter und Zeitangaben mit zufälligen Eingaben
fuzz:
	go test -run '^$$' -fuzz FuzzFillFilter -fuzztime $(FUZZTIME) .
	go test -run '^$$' -fuzz FuzzParseTime -fuzztime $(FUZZTIME) .
	go test -run '^$$' -fuzz FuzzFilterValue -fuzztime $(FUZZTIME) .

## bench: Umwandeln von Einträgen in Datensätze, Nachschlagen aus dem Cache
bench:
	go test -run '^$$' -bench . -benchmem .

## dist: Release-Archive mit Lizenzhinweisen, SBOMs (CycloneDX) und SHA256SUMS nach dist/
dist: $(CYCLONEDX_GOMOD)
	CYCLONEDX_GOMOD=$(CURDIR)/$(CYCLONEDX_GOMOD) scripts/dist.sh

## notices: Lizenzhinweise der eingebauten Abhängigkeiten ausgeben
notices:
	@scripts/third-party-notices.sh

## cover: Testabdeckung, auch über Paketgrenzen (bin/cover.out, bin/cover.html) (Tests mit LDAP-Server nur mit slapd)
cover:
	mkdir -p bin
	go test -coverpkg=./... -coverprofile=bin/cover.out ./...
	go tool cover -html=bin/cover.out -o bin/cover.html
	go tool cover -func=bin/cover.out | tail -1

## vulncheck: bekannte Schwachstellen in Abhängigkeiten und der Go-Standardbibliothek (wie die CI)
vulncheck: $(GOVULNCHECK)
	$(GOVULNCHECK) ./...

## runnel-test: nur die Tests gegen Runnel (RUNNEL_BIN nötig)
runnel-test:
	@test -n "$(RUNNEL_BIN)" || (echo "set RUNNEL_BIN to the runnel program" && exit 2)
	RUNNEL_BIN=$(abspath $(RUNNEL_BIN)) go test -count=1 -run WithRunnel ./...

clean:
	rm -rf bin dist

bin/tools/golangci-lint:
	GOBIN=$(CURDIR)/bin/tools go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)

$(CYCLONEDX_GOMOD):
	GOBIN=$(CURDIR)/$(dir $@) go install github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@$(CYCLONEDX_GOMOD_VERSION)

$(GOVULNCHECK):
	GOBIN=$(CURDIR)/$(dir $@) go install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)
