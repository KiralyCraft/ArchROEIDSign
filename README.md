# Romanian CEI PDF Signer

Small local CLI for signing PDFs with a Romanian electronic identity card through PC/SC and a PKCS#11 module.

## Setup

```bash
make setup
```

This uses `/home/kiralycraft/Downloads/hf_model/venv` by default. Override it with `VENV=/path/to/venv`.

`pcscd` must be running and the CEI card must be inserted.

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

## Notes

The signature uses the CEI advanced electronic signature certificate exposed by the bundled open-source PKCS#11 module. This is not a qualified signature unless the certificate on the card itself is qualified.
