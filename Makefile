VENV ?= /home/kiralycraft/Downloads/hf_model/venv
PYTHON := $(VENV)/bin/python
PIP := $(PYTHON) -m pip
PYTHON_BOOTSTRAP ?= python3

PREFIX ?= /usr/local
APP_NAME := linuxsign
INSTALL_ROOT := $(PREFIX)/lib/$(APP_NAME)
INSTALL_APP := $(INSTALL_ROOT)/app
INSTALL_VENV := $(INSTALL_ROOT)/venv
INSTALL_BUILD := $(INSTALL_ROOT)/build
INSTALL_PKCS11 := $(INSTALL_BUILD)/rocei_pkcs11.so
INSTALL_AUTH_PKCS11 := $(INSTALL_BUILD)/rocei_auth_pkcs11.so
INSTALL_BIN := $(PREFIX)/bin
SYSTEMD_UNIT_DIR ?= /etc/systemd/system
SYSTEMD ?= 1

PKCS11_SRC := third_party/rocei_cli/rocei_pkcs11
PKCS11_BUILD := build/rocei_pkcs11.so
PKCS11_AUTH_BUILD := build/rocei_auth_pkcs11.so
APP_FILES := sign_pdf.py mai_login.py linuxsign_core.py linuxsign_web.py requirements.txt README.md THIRD_PARTY_NOTICES.md

.PHONY: setup deps pkcs11 preflight install uninstall clean check-root

setup: deps pkcs11

deps:
	$(PIP) install -r requirements.txt

pkcs11:
	$(PYTHON_BOOTSTRAP) scripts/build_rocei_pkcs11.py --src "$(PKCS11_SRC)" --workdir build/rocei_pkcs11_sign_src --output "$(PKCS11_BUILD)" --variant sign
	$(PYTHON_BOOTSTRAP) scripts/build_rocei_pkcs11.py --src "$(PKCS11_SRC)" --workdir build/rocei_pkcs11_auth_src --output "$(PKCS11_AUTH_BUILD)" --variant auth

preflight: pkcs11
	$(PYTHON) sign_pdf.py --preflight --pkcs11-lib $(PKCS11_BUILD)

check-root:
	@if [ -z "$(DESTDIR)" ] && [ "$$(id -u)" -ne 0 ]; then \
		echo "make install/uninstall requires root unless DESTDIR is set"; \
		exit 1; \
	fi

install: check-root pkcs11
	rm -rf "$(DESTDIR)$(INSTALL_APP)"
	install -d "$(DESTDIR)$(INSTALL_APP)" "$(DESTDIR)$(INSTALL_BUILD)" "$(DESTDIR)$(INSTALL_BIN)" "$(DESTDIR)$(SYSTEMD_UNIT_DIR)"
	cp -a $(APP_FILES) "$(DESTDIR)$(INSTALL_APP)/"
	cp -a third_party web_assets "$(DESTDIR)$(INSTALL_APP)/"
	rm -f "$(DESTDIR)$(INSTALL_APP)/third_party/rocei_cli/.git"
	rm -f "$(DESTDIR)$(INSTALL_APP)/third_party/rocei_cli/rocei_pkcs11/rocei_pkcs11.so"
	install -m 0755 "$(PKCS11_BUILD)" "$(DESTDIR)$(INSTALL_PKCS11)"
	install -m 0755 "$(PKCS11_AUTH_BUILD)" "$(DESTDIR)$(INSTALL_AUTH_PKCS11)"
	$(PYTHON_BOOTSTRAP) -m venv "$(DESTDIR)$(INSTALL_VENV)"
	"$(DESTDIR)$(INSTALL_VENV)/bin/python" -m pip install -r "$(DESTDIR)$(INSTALL_APP)/requirements.txt"
	sed 's#@PREFIX@#$(PREFIX)#g' scripts/linuxsign-sign.in > "$(DESTDIR)$(INSTALL_BIN)/linuxsign-sign"
	sed 's#@PREFIX@#$(PREFIX)#g' scripts/linuxsign-web.in > "$(DESTDIR)$(INSTALL_BIN)/linuxsign-web"
	sed 's#@PREFIX@#$(PREFIX)#g' scripts/linuxsign-mai-login.in > "$(DESTDIR)$(INSTALL_BIN)/linuxsign-mai-login"
	chmod 0755 "$(DESTDIR)$(INSTALL_BIN)/linuxsign-sign" "$(DESTDIR)$(INSTALL_BIN)/linuxsign-web" "$(DESTDIR)$(INSTALL_BIN)/linuxsign-mai-login"
	sed 's#@PREFIX@#$(PREFIX)#g' systemd/linuxsign-web.service.in > "$(DESTDIR)$(SYSTEMD_UNIT_DIR)/linuxsign-web.service"
	chmod 0644 "$(DESTDIR)$(SYSTEMD_UNIT_DIR)/linuxsign-web.service"
	@if [ "$(SYSTEMD)" = "1" ] && [ -z "$(DESTDIR)" ]; then \
		systemctl daemon-reload; \
		systemctl enable --now pcscd.socket; \
		systemctl enable --now linuxsign-web.service; \
	fi

uninstall: check-root
	@if [ "$(SYSTEMD)" = "1" ] && [ -z "$(DESTDIR)" ]; then \
		systemctl disable --now linuxsign-web.service 2>/dev/null || true; \
	fi
	rm -f "$(DESTDIR)$(INSTALL_BIN)/linuxsign-sign" "$(DESTDIR)$(INSTALL_BIN)/linuxsign-web" "$(DESTDIR)$(INSTALL_BIN)/linuxsign-mai-login"
	rm -f "$(DESTDIR)$(SYSTEMD_UNIT_DIR)/linuxsign-web.service"
	rm -f "$(DESTDIR)$(PREFIX)/lib/systemd/user/linuxsign-web-user.service"
	rm -rf "$(DESTDIR)$(INSTALL_ROOT)"
	@if [ "$(SYSTEMD)" = "1" ] && [ -z "$(DESTDIR)" ]; then \
		systemctl daemon-reload; \
	fi

clean:
	$(MAKE) -C $(PKCS11_SRC) clean
	rm -rf build __pycache__
