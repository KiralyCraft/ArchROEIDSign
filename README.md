# Romanian CEI PDF Signer

Small local CLI for signing PDFs with a Romanian electronic identity card through PC/SC and a PKCS#11 module.

## Setup

```bash
git submodule update --init --recursive
make setup
```

This uses `/home/kiralycraft/Downloads/hf_model/venv` by default. Override it with `VENV=/path/to/venv`.

`pcscd` must be running and the CEI card must be inserted.

The PKCS#11 source is tracked as the `third_party/rocei_cli` Git submodule, pinned to upstream tag `v1.0.1`. `make pkcs11` builds two local shared objects from that source:

- `build/rocei_pkcs11.so` for advanced PDF signing
- `build/rocei_auth_pkcs11.so` for Chromium/MAI authentication

The shared objects are generated artifacts and are not committed.

## Install

```bash
sudo make install
```

This installs the app into `/usr/local/lib/linuxsign`, creates a dedicated venv in `/usr/local/lib/linuxsign/venv`, installs wrappers in `/usr/local/bin`, installs `linuxsign-web.service`, starts/enables `pcscd.socket`, and starts/enables the web service.

To test the install layout without touching the system:

```bash
make install DESTDIR=/tmp/linuxsign-root SYSTEMD=0
```

To remove the installed app:

```bash
sudo make uninstall
```

## Usage

```bash
./sign_pdf.py input.pdf
```

The default output is `signed_<input-name>.pdf`.

By default, the first page gets a visible bottom-right stamp:

```text
Digitally signed by
<name from the CEI signing certificate>
<local date and time>
```

Useful options:

```bash
./sign_pdf.py --preflight
./sign_pdf.py input.pdf -o output.pdf
./sign_pdf.py input.pdf --place
./sign_pdf.py input.pdf --no-visible
```

`--place` opens a local browser page where you draw the visible banner rectangle. After drawing it, you can move or resize the rectangle before pressing `Use Box`; the terminal then continues to the CEI signing PIN prompt.

The app prompts for the CEI signing PIN. It does not store PINs.

## Web Service

After installation, systemd starts a localhost-only web signer at:

```text
http://127.0.0.1:8765/
```

The web UI shows `pcscd`, reader, card, and signing-certificate status. It lets you select a PDF, draw/move/resize the visible banner rectangle, enter the CEI signing PIN, and download the signed PDF. The PIN is used only for the signing request and is not stored.

The installed web service is system-wide and runs as a restricted systemd service. It starts with:

```bash
sudo systemctl status linuxsign-web.service
```

Manual commands:

```bash
linuxsign-web --open
linuxsign-sign input.pdf --place
linuxsign-mai-login --status
linuxsign-mai-login --register-chromium
linuxsign-mai-login --open
```

Chromium login registration is still per desktop profile because Chromium reads `~/.pki/nssdb` from the logged-in user. Run `linuxsign-mai-login --register-chromium` as the desktop user that will open MAI Hub; the system service deliberately does not modify a user's browser profile.

## MAI Hub Login

CEI login at `hub.mai.gov.ro` uses the card's authentication certificate and the 4-digit authentication PIN. LinuxSign builds an open-source authentication PKCS#11 module and can register it in Chromium's NSS database:

```bash
make pkcs11
./mai_login.py --status
./mai_login.py --register-chromium
./mai_login.py --open
```

Registration uses the default Chromium NSS database at `~/.pki/nssdb` and the module name `LinuxSign RO CEI Auth`. The app does not collect or store the authentication PIN; Chromium/NSS prompts for it when MAI requests the client certificate.

## Notes

The signature uses the CEI advanced electronic signature certificate exposed by the bundled open-source PKCS#11 module. This is not a qualified signature unless the certificate on the card itself is qualified.
