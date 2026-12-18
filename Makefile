SHELL := /bin/sh

BIN_DIR ?= $(HOME)/.local/bin
CONFIG_DIR ?= $(HOME)/.config/ephem
KEYS_DIR ?= $(CONFIG_DIR)/keys
CA_KEY ?= $(KEYS_DIR)/user_ca
AUDIT_LOG ?= $(CONFIG_DIR)/audit.log
ADDR ?= 127.0.0.1:8080
TOKEN ?= change-me-local
PRINCIPALS ?= $(USER),ubuntu

.PHONY: help build install ca run verify clean

help:
	@echo "make build    - зібрати бінарники в ./bin"
	@echo "make install  - поставити ephemd і ephemctl у $(BIN_DIR)"
	@echo "make ca       - згенерувати пару ключів CA у $(KEYS_DIR)"
	@echo "make run      - запустити ephemd з локальними налаштуваннями"
	@echo "make verify   - перевірити цілісність $(AUDIT_LOG)"
	@echo "make clean    - прибрати ./bin та тимчасові файли"

build:
	mkdir -p bin
	go build -trimpath -o bin/ephemd ./cmd/ephemd
	go build -trimpath -o bin/ephemctl ./cmd/ephemctl

install: build
	mkdir -p "$(BIN_DIR)"
	install -m 0755 bin/ephemd "$(BIN_DIR)/ephemd"
	install -m 0755 bin/ephemctl "$(BIN_DIR)/ephemctl"

ca:
	mkdir -p "$(KEYS_DIR)"
	chmod 700 "$(CONFIG_DIR)" "$(KEYS_DIR)"
	@if [ ! -f "$(CA_KEY)" ]; then \
		ssh-keygen -t ed25519 -f "$(CA_KEY)" -N "" -C "ephem-ca"; \
		chmod 600 "$(CA_KEY)"; \
	else \
		echo "CA ключ уже існує: $(CA_KEY)"; \
	fi

run:
	EPHEM_ADDR="$(ADDR)" \
	EPHEM_CA_KEY="$(CA_KEY)" \
	EPHEM_AUDIT_LOG="$(AUDIT_LOG)" \
	EPHEM_TOKEN="$(TOKEN)" \
	EPHEM_ALLOWED_PRINCIPALS="$(PRINCIPALS)" \
	ephemd

verify:
	ephemctl audit-verify --file "$(AUDIT_LOG)"

clean:
	rm -rf bin .dev-keys audit.log
