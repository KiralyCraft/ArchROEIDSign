VENV ?= /home/kiralycraft/Downloads/hf_model/venv
PYTHON := $(VENV)/bin/python
PIP := $(PYTHON) -m pip
PKCS11_SRC := third_party/rocei_pkcs11
PKCS11_BUILD := build/rocei_pkcs11.so

.PHONY: setup deps pkcs11 preflight clean

setup: deps pkcs11

deps:
	$(PIP) install -r requirements.txt

pkcs11:
	$(MAKE) -C $(PKCS11_SRC)
	mkdir -p build
	cp $(PKCS11_SRC)/rocei_pkcs11.so $(PKCS11_BUILD)

preflight: pkcs11
	$(PYTHON) sign_pdf.py --preflight --pkcs11-lib $(PKCS11_BUILD)

clean:
	$(MAKE) -C $(PKCS11_SRC) clean
	rm -rf build __pycache__
