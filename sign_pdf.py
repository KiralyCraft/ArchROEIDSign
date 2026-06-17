#!/home/kiralycraft/Downloads/hf_model/venv/bin/python
from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import socket
import sys
import threading
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from io import BytesIO
from pathlib import Path
from typing import Iterable


DEFAULT_PKCS11_LIB = Path(__file__).resolve().parent / "build" / "rocei_pkcs11.so"
DEFAULT_CERT_LABEL = "Certificate ECC Advanced Signature"
DEFAULT_KEY_LABEL = "Private Key ECC Advanced Signature"
DEFAULT_FIELD_NAME = "Signature1"


class AppError(RuntimeError):
    pass


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Sign a PDF with the Romanian CEI card through the open-source RO CEI PKCS#11 module.",
    )
    parser.add_argument("input", nargs="?", type=Path, help="PDF to sign")
    parser.add_argument("-o", "--output", type=Path, help="Signed output PDF")
    parser.add_argument(
        "--pkcs11-lib",
        type=Path,
        default=Path(os.environ.get("ROCEI_PKCS11_LIB", DEFAULT_PKCS11_LIB)),
        help=f"PKCS#11 module path (default: {DEFAULT_PKCS11_LIB})",
    )
    parser.add_argument("--slot", type=int, default=0, help="Token slot index among present tokens")
    parser.add_argument("--cert-label", default=DEFAULT_CERT_LABEL, help="Certificate object label")
    parser.add_argument("--key-label", default=DEFAULT_KEY_LABEL, help="Private key object label")
    parser.add_argument("--field-name", default=DEFAULT_FIELD_NAME, help="PDF signature field name")
    parser.add_argument("--reason", default="", help="Signature reason metadata")
    parser.add_argument("--location", default="", help="Signature location metadata")
    parser.add_argument("--contact", default="", help="Signature contact metadata")
    parser.add_argument("--place", action="store_true", help="Open a browser UI to draw/move/resize the visible stamp box")
    parser.add_argument("--no-visible", action="store_true", help="Create an invisible PDF signature")
    parser.add_argument("--force", action="store_true", help="Overwrite output if it already exists")
    parser.add_argument(
        "--preflight",
        action="store_true",
        help="Check that the PKCS#11 module, card token, and signing certificate are visible",
    )
    parser.add_argument(
        "--verbose-cert",
        action="store_true",
        help="Print full certificate subject and serial during --preflight",
    )
    return parser.parse_args()


def fail(message: str) -> None:
    raise AppError(message)


def require_pkcs11_lib(path: Path) -> Path:
    resolved = path.expanduser().resolve()
    if not resolved.exists():
        fail(
            f"PKCS#11 library not found: {resolved}\n"
            "Run `make pkcs11`, or pass --pkcs11-lib /path/to/rocei_pkcs11.so."
        )
    if not resolved.is_file():
        fail(f"PKCS#11 library is not a file: {resolved}")
    return resolved


def load_pkcs11_library(path: Path):
    try:
        import pkcs11
    except ImportError as exc:
        fail(
            "Missing Python dependency `python-pkcs11`.\n"
            "Run `make deps` with the target venv, then retry."
        )
        raise AssertionError from exc

    try:
        return pkcs11.lib(str(path))
    except Exception as exc:
        fail(f"Could not load PKCS#11 library {path}: {exc}")
        raise AssertionError from exc


def get_present_slots(lib) -> list:
    try:
        slots = list(lib.get_slots(token_present=True))
    except Exception as exc:
        fail(
            f"Could not enumerate PKCS#11 token slots: {exc}\n"
            "Check that pcscd is running, the reader is connected, and the card is inserted."
        )
        raise AssertionError from exc

    if not slots:
        fail("No token slots found. Check that pcscd is running and the CEI card is inserted.")
    return slots


def choose_slot(slots: list, slot_index: int):
    if slot_index < 0 or slot_index >= len(slots):
        fail(f"Slot index {slot_index} is invalid; {len(slots)} token slot(s) are present.")
    return slots[slot_index]


def token_description(token) -> str:
    parts = []
    for attr in ("label", "manufacturer_id", "model", "serial"):
        value = getattr(token, attr, None)
        if value:
            if isinstance(value, bytes):
                value = value.decode("utf-8", "replace")
            parts.append(f"{attr}={str(value).strip()}")
    return ", ".join(parts) if parts else repr(token)


def open_public_session(token):
    try:
        return token.open()
    except Exception as exc:
        fail(f"Could not open a public card session: {exc}")
        raise AssertionError from exc


def iter_certificates(session) -> Iterable[tuple[str, bytes | None]]:
    try:
        from pkcs11 import Attribute, ObjectClass
    except ImportError as exc:
        fail("Missing Python dependency `python-pkcs11`.")
        raise AssertionError from exc

    for obj in session.get_objects({Attribute.CLASS: ObjectClass.CERTIFICATE}):
        label = "<unlabelled>"
        value = None
        try:
            raw_label = obj[Attribute.LABEL]
            label = raw_label.decode("utf-8", "replace") if isinstance(raw_label, bytes) else str(raw_label)
        except Exception:
            pass
        try:
            value = bytes(obj[Attribute.VALUE])
        except Exception:
            pass
        yield label, value


def describe_certificate(cert_der: bytes, *, verbose: bool) -> list[str]:
    try:
        from cryptography import x509
        from cryptography.hazmat.backends import default_backend
    except ImportError:
        return [f"certificate_bytes={len(cert_der)}"]

    try:
        cert = x509.load_der_x509_certificate(cert_der, default_backend())
    except Exception as exc:
        return [f"certificate_bytes={len(cert_der)}", f"parse_error={exc}"]

    lines = [
        f"issuer={cert.issuer.rfc4514_string()}",
        f"not_before={cert.not_valid_before_utc.isoformat()}",
        f"not_after={cert.not_valid_after_utc.isoformat()}",
        f"sha256={hashlib.sha256(cert_der).hexdigest()}",
    ]
    if verbose:
        lines.insert(0, f"subject={cert.subject.rfc4514_string()}")
        lines.insert(2, f"serial=0x{cert.serial_number:x}")
    return lines


def certificate_by_label(session, cert_label: str) -> bytes:
    for label, cert_der in iter_certificates(session):
        if label == cert_label and cert_der:
            return cert_der
    fail(f"Signing certificate was not found on the card: {cert_label!r}")
    raise AssertionError("unreachable")


def signing_name_from_certificate(cert_der: bytes) -> str:
    try:
        from cryptography import x509
        from cryptography.hazmat.backends import default_backend
        from cryptography.x509.oid import NameOID
    except ImportError as exc:
        fail(f"Could not parse signer name; missing cryptography dependency: {exc}")
        raise AssertionError from exc

    try:
        cert = x509.load_der_x509_certificate(cert_der, default_backend())
    except Exception as exc:
        fail(f"Could not parse signing certificate from card: {exc}")
        raise AssertionError from exc

    def first_value(oid) -> str | None:
        attrs = cert.subject.get_attributes_for_oid(oid)
        if not attrs:
            return None
        value = attrs[0].value.strip()
        return value or None

    given_name = first_value(NameOID.GIVEN_NAME)
    surname = first_value(NameOID.SURNAME)
    if given_name and surname:
        return f"{given_name} {surname}"

    common_name = first_value(NameOID.COMMON_NAME)
    if common_name:
        return common_name.replace(" (Semnare)", "").strip()

    fail("Could not derive a signer name from the signing certificate.")
    raise AssertionError("unreachable")


def signature_stamp_text(signer_name: str) -> str:
    signed_at = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    return f"Digitally signed by\n{signer_name}\n{signed_at}"


PLACEMENT_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Place Signature Banner</title>
<style>
* { box-sizing: border-box; }
body { margin: 0; background: #e7e7e7; color: #1f2933; font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
header { height: 52px; display: flex; align-items: center; gap: 10px; padding: 0 14px; background: #20242b; color: #fff; position: sticky; top: 0; z-index: 2; }
button { border: 0; border-radius: 6px; background: #3a414d; color: #fff; padding: 7px 12px; font: inherit; cursor: pointer; }
button:hover { background: #4b5563; }
button:disabled { opacity: .45; cursor: default; }
#accept { background: #0b6fc6; }
#accept:hover { background: #095da6; }
#status { color: #cbd5e1; font-size: 13px; flex: 1; }
#pageInfo { min-width: 120px; text-align: center; font-size: 13px; color: #d7dee8; }
main { padding: 22px; display: flex; justify-content: center; }
#stage { position: relative; background: white; box-shadow: 0 3px 24px rgba(0,0,0,.22); line-height: 0; }
#pdf { display: block; }
#overlay { position: absolute; inset: 0; z-index: 3; cursor: crosshair; touch-action: none; }
#box { position: absolute; display: none; z-index: 2; pointer-events: none; border: 2px solid #0b6fc6; background: rgba(11,111,198,.12); line-height: 1.2; color: #0b3f6f; font-size: 11px; font-weight: 600; padding: 6px; min-width: 44px; min-height: 24px; }
#box::after { content: ""; position: absolute; width: 13px; height: 13px; right: -7px; bottom: -7px; border: 2px solid #fff; background: #0b6fc6; box-shadow: 0 0 0 1px #0b6fc6; cursor: nwse-resize; }
#box span { pointer-events: none; display: block; white-space: nowrap; }
</style>
</head>
<body>
<header>
  <button id="prev" type="button">Previous</button>
  <div id="pageInfo">Page 1</div>
  <button id="next" type="button">Next</button>
  <div id="status">Draw a rectangle, then move or resize it.</div>
  <button id="accept" type="button" disabled>Use Box</button>
</header>
<main>
  <div id="stage">
    <canvas id="pdf"></canvas>
    <div id="overlay"></div>
    <div id="box"><span>Digitally signed by</span><span>Name from card</span><span>Current date/time</span></div>
  </div>
</main>
<script src="https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.min.js"></script>
<script>
pdfjsLib.GlobalWorkerOptions.workerSrc = "https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.worker.min.js";
const SCALE = 1.55;
const MIN_W = 90;
const MIN_H = 36;
let pdfDoc, pageNum = 1, viewport;
let mode = null, start = null, box = null;
const canvas = document.getElementById("pdf");
const ctx = canvas.getContext("2d");
const overlay = document.getElementById("overlay");
const boxEl = document.getElementById("box");
const statusEl = document.getElementById("status");
const pageInfo = document.getElementById("pageInfo");
const prevBtn = document.getElementById("prev");
const nextBtn = document.getElementById("next");
const acceptBtn = document.getElementById("accept");

function clamp(v, min, max) { return Math.max(min, Math.min(max, v)); }
function pointerPos(ev) {
  const rect = overlay.getBoundingClientRect();
  return { x: clamp(ev.clientX - rect.left, 0, rect.width), y: clamp(ev.clientY - rect.top, 0, rect.height) };
}
function setBox(x, y, w, h) {
  w = Math.max(MIN_W, w); h = Math.max(MIN_H, h);
  x = clamp(x, 0, canvas.width - w); y = clamp(y, 0, canvas.height - h);
  box = { x, y, w, h };
  boxEl.style.display = "block";
  boxEl.style.left = x + "px"; boxEl.style.top = y + "px";
  boxEl.style.width = w + "px"; boxEl.style.height = h + "px";
  acceptBtn.disabled = false;
}
function clearBox() {
  box = null;
  boxEl.style.display = "none";
  acceptBtn.disabled = true;
}
async function renderPage(n) {
  pageNum = n;
  const page = await pdfDoc.getPage(n);
  viewport = page.getViewport({ scale: SCALE });
  canvas.width = Math.floor(viewport.width);
  canvas.height = Math.floor(viewport.height);
  overlay.style.width = canvas.width + "px";
  overlay.style.height = canvas.height + "px";
  await page.render({ canvasContext: ctx, viewport }).promise;
  pageInfo.textContent = `Page ${pageNum} of ${pdfDoc.numPages}`;
  prevBtn.disabled = pageNum === 1;
  nextBtn.disabled = pageNum === pdfDoc.numPages;
  clearBox();
}
overlay.addEventListener("pointerdown", ev => {
  ev.preventDefault();
  overlay.setPointerCapture(ev.pointerId);
  const p = pointerPos(ev);
  if (box && p.x >= box.x && p.x <= box.x + box.w && p.y >= box.y && p.y <= box.y + box.h) {
    const resize = p.x >= box.x + box.w - 18 && p.y >= box.y + box.h - 18;
    mode = resize ? "resize" : "move";
    start = { p, box: { ...box } };
  } else {
    mode = "draw";
    start = { p };
    setBox(p.x, p.y, MIN_W, MIN_H);
  }
});
overlay.addEventListener("pointermove", ev => {
  const p = pointerPos(ev);
  if (!mode || !start) {
    if (box && p.x >= box.x && p.x <= box.x + box.w && p.y >= box.y && p.y <= box.y + box.h) {
      overlay.style.cursor = p.x >= box.x + box.w - 18 && p.y >= box.y + box.h - 18 ? "nwse-resize" : "move";
    } else {
      overlay.style.cursor = "crosshair";
    }
    return;
  }
  ev.preventDefault();
  if (mode === "draw") {
    const x = Math.min(start.p.x, p.x);
    const y = Math.min(start.p.y, p.y);
    setBox(x, y, Math.abs(p.x - start.p.x), Math.abs(p.y - start.p.y));
  } else if (mode === "move") {
    setBox(start.box.x + p.x - start.p.x, start.box.y + p.y - start.p.y, start.box.w, start.box.h);
  } else if (mode === "resize") {
    setBox(start.box.x, start.box.y, start.box.w + p.x - start.p.x, start.box.h + p.y - start.p.y);
  }
});
overlay.addEventListener("pointerup", ev => {
  mode = null; start = null;
  try { overlay.releasePointerCapture(ev.pointerId); } catch (_) {}
});
prevBtn.onclick = () => { if (pageNum > 1) renderPage(pageNum - 1); };
nextBtn.onclick = () => { if (pageNum < pdfDoc.numPages) renderPage(pageNum + 1); };
acceptBtn.onclick = async () => {
  if (!box) return;
  const x1 = box.x / SCALE;
  const x2 = (box.x + box.w) / SCALE;
  const y1 = (canvas.height - box.y - box.h) / SCALE;
  const y2 = (canvas.height - box.y) / SCALE;
  acceptBtn.disabled = true;
  statusEl.textContent = "Sending placement...";
  await fetch("/place", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ page: pageNum - 1, box: [x1, y1, x2, y2] })
  });
  statusEl.textContent = "Placement saved. Return to the terminal.";
};
pdfjsLib.getDocument("/pdf").promise.then(doc => {
  pdfDoc = doc;
  renderPage(1);
}).catch(err => {
  statusEl.textContent = "Could not load PDF: " + err;
});
</script>
</body>
</html>
"""


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def pick_signature_box(pdf_path: Path) -> tuple[int, tuple[float, float, float, float]]:
    pdf_bytes = pdf_path.read_bytes()
    result: dict[str, object] = {}
    done = threading.Event()
    port = free_port()

    class PlacementHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            if self.path == "/":
                self.send_bytes(200, "text/html; charset=utf-8", PLACEMENT_HTML.encode("utf-8"))
            elif self.path == "/pdf":
                self.send_bytes(200, "application/pdf", pdf_bytes)
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self):
            if self.path != "/place":
                self.send_response(404)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            try:
                payload = json.loads(self.rfile.read(length))
                page = int(payload["page"])
                box = tuple(float(v) for v in payload["box"])
                if len(box) != 4 or box[2] <= box[0] or box[3] <= box[1]:
                    raise ValueError("invalid box")
            except Exception:
                self.send_bytes(400, "application/json", b'{"ok":false}')
                return
            result["page"] = page
            result["box"] = box
            self.send_bytes(200, "application/json", b'{"ok":true}')
            done.set()

        def send_bytes(self, status: int, content_type: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = HTTPServer(("127.0.0.1", port), PlacementHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{port}/"
    print(f"Opening placement UI at {url}", file=sys.stderr)
    webbrowser.open(url)
    try:
        done.wait()
    except KeyboardInterrupt:
        fail("Placement was cancelled.")
    finally:
        server.shutdown()
        server.server_close()

    return int(result["page"]), result["box"]  # type: ignore[return-value]


def preflight(pkcs11_lib: Path, slot_index: int, cert_label: str, *, verbose_cert: bool) -> None:
    lib = load_pkcs11_library(pkcs11_lib)
    slots = get_present_slots(lib)
    slot = choose_slot(slots, slot_index)

    try:
        token = slot.get_token()
    except Exception as exc:
        fail(f"Could not access token in slot {slot_index}: {exc}")

    print(f"PKCS#11 library: {pkcs11_lib}")
    print(f"Present token slots: {len(slots)}")
    print(f"Selected token: {token_description(token)}")

    session = open_public_session(token)
    try:
        certs = list(iter_certificates(session))
    finally:
        session.close()

    if not certs:
        fail("No certificate objects were visible on the card.")

    print("Visible certificates:")
    matched = False
    for label, cert_der in certs:
        marker = "*" if label == cert_label else "-"
        print(f"  {marker} {label}")
        if cert_der and label == cert_label:
            matched = True
            for line in describe_certificate(cert_der, verbose=verbose_cert):
                print(f"      {line}")

    if not matched:
        fail(f"Expected signing certificate label was not found: {cert_label!r}")


def require_input_pdf(path: Path | None) -> Path:
    if path is None:
        fail("Input PDF is required unless --preflight is used.")

    resolved = path.expanduser().resolve()
    if not resolved.exists():
        fail(f"Input PDF not found: {resolved}")
    if not resolved.is_file():
        fail(f"Input path is not a file: {resolved}")
    if resolved.suffix.lower() != ".pdf":
        fail(f"Input file must have a .pdf extension: {resolved}")

    with resolved.open("rb") as handle:
        header = handle.read(5)
    if header != b"%PDF-":
        fail(f"Input file does not look like a PDF: {resolved}")
    return resolved


def output_path_for(input_pdf: Path, requested: Path | None, force: bool) -> Path:
    output = requested.expanduser().resolve() if requested else input_pdf.with_name(f"signed_{input_pdf.name}")
    if output == input_pdf:
        fail("Output path must be different from the input PDF.")
    if output.exists() and not force:
        fail(f"Output already exists: {output}\nPass --force to overwrite it.")
    output.parent.mkdir(parents=True, exist_ok=True)
    return output


def get_signing_pin() -> str:
    pin = os.environ.get("ROCEI_SIGN_PIN")
    if pin is None:
        pin = getpass.getpass("CEI signing PIN: ")
    if not pin:
        fail("Signing PIN is required.")
    return pin


def default_signature_box(reader, page_index: int) -> tuple[float, float, float, float]:
    page_obj = reader.root["/Pages"]["/Kids"][page_index]
    media_box = page_obj.get("/MediaBox", [0, 0, 612, 792])
    left = float(media_box[0])
    bottom = float(media_box[1])
    right = float(media_box[2])

    width = max(0.0, right - left)
    box_width = min(260.0, max(190.0, width - 40.0))
    box_height = 68.0
    x2 = right - 20.0
    x1 = x2 - box_width
    y1 = bottom + 20.0
    y2 = y1 + box_height
    return x1, y1, x2, y2


def sign_pdf(args: argparse.Namespace, pkcs11_lib: Path) -> Path:
    try:
        import pkcs11
        from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
        from pyhanko.pdf_utils.reader import PdfFileReader
        from pyhanko.pdf_utils.text import TextBoxStyle
        from pyhanko.sign import PdfSignatureMetadata
        from pyhanko.sign.fields import SigFieldSpec, append_signature_field
        from pyhanko.sign.pkcs11 import PKCS11Signer
        from pyhanko.sign.signers.pdf_signer import PdfSigner
        from pyhanko.stamp import TextStampStyle
    except ImportError as exc:
        fail(f"Missing Python signing dependency: {exc}\nRun `make deps`, then retry.")
        raise AssertionError from exc

    input_pdf = require_input_pdf(args.input)
    output_pdf = output_path_for(input_pdf, args.output, args.force)

    if args.no_visible and args.place:
        fail("--place cannot be used with --no-visible.")

    pdf_data = input_pdf.read_bytes()
    reader = PdfFileReader(BytesIO(pdf_data), strict=False)
    writer = IncrementalPdfFileWriter.from_reader(reader)

    sig_page = 0
    sig_box = None
    if not args.no_visible:
        if args.place:
            sig_page, sig_box = pick_signature_box(input_pdf)
        else:
            sig_box = default_signature_box(reader, sig_page)

    lib = load_pkcs11_library(pkcs11_lib)
    slots = get_present_slots(lib)
    slot = choose_slot(slots, args.slot)
    token = slot.get_token()
    pin = get_signing_pin()

    try:
        session = token.open(user_pin=pin)
    except pkcs11.exceptions.PinIncorrect:
        fail("The signing PIN was rejected by the card.")
    except pkcs11.exceptions.PinLocked:
        fail("The signing PIN is locked on the card.")
    except Exception as exc:
        fail(f"Could not open a logged-in signing session: {exc}")

    try:
        cert_der = certificate_by_label(session, args.cert_label)
        signer_name = signing_name_from_certificate(cert_der)
        signer = PKCS11Signer(
            pkcs11_session=session,
            cert_label=args.cert_label,
            key_label=args.key_label,
        )

        if not args.no_visible:
            append_signature_field(
                writer,
                SigFieldSpec(
                    sig_field_name=args.field_name,
                    on_page=sig_page,
                    box=sig_box,
                ),
            )

        metadata = PdfSignatureMetadata(
            field_name=args.field_name,
            reason=args.reason or None,
            location=args.location or None,
            contact_info=args.contact or None,
        )

        stamp_style = None
        if not args.no_visible:
            stamp_style = TextStampStyle(
                stamp_text=signature_stamp_text(signer_name),
                text_box_style=TextBoxStyle(font_size=9),
                border_width=1,
            )

        output_buffer = BytesIO()
        PdfSigner(metadata, signer=signer, stamp_style=stamp_style).sign_pdf(writer, output=output_buffer)
        output_pdf.write_bytes(output_buffer.getvalue())
        return output_pdf
    except pkcs11.exceptions.PinIncorrect:
        fail("The signing PIN was rejected by the card.")
    except pkcs11.exceptions.PinLocked:
        fail("The signing PIN is locked on the card.")
    except Exception as exc:
        fail(f"Signing failed: {exc}")
    finally:
        session.close()

    raise AssertionError("unreachable")


def main() -> int:
    args = parse_args()
    try:
        pkcs11_lib = require_pkcs11_lib(args.pkcs11_lib)
        if args.preflight:
            preflight(pkcs11_lib, args.slot, args.cert_label, verbose_cert=args.verbose_cert)
            return 0

        output = sign_pdf(args, pkcs11_lib)
        print(f"Signed PDF written to: {output}")
        return 0
    except AppError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
