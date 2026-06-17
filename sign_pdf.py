#!/home/kiralycraft/Downloads/hf_model/venv/bin/python
from __future__ import annotations

import argparse
import getpass
import json
import os
import socket
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from linuxsign_core import (
    APP_ROOT,
    DEFAULT_CERT_LABEL,
    DEFAULT_FIELD_NAME,
    DEFAULT_KEY_LABEL,
    DEFAULT_PKCS11_LIB,
    AppError,
    SignatureOptions,
    describe_certificate,
    get_present_slots,
    iter_certificates,
    load_pkcs11_library,
    open_public_session,
    output_path_for,
    require_input_pdf,
    require_pkcs11_lib,
    sign_pdf_file,
    token_description_text,
)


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
<script src="/assets/pdf.min.js"></script>
<script>
pdfjsLib.GlobalWorkerOptions.workerSrc = "/assets/pdf.worker.min.js";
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
    parser.add_argument("--preflight", action="store_true", help="Check that card/token/certificate are visible")
    parser.add_argument("--verbose-cert", action="store_true", help="Print full certificate subject and serial during --preflight")
    return parser.parse_args()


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
            elif self.path == "/assets/pdf.min.js":
                self.send_file(APP_ROOT / "web_assets" / "pdf.min.js", "application/javascript")
            elif self.path == "/assets/pdf.worker.min.js":
                self.send_file(APP_ROOT / "web_assets" / "pdf.worker.min.js", "application/javascript")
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

        def send_file(self, path: Path, content_type: str) -> None:
            try:
                body = path.read_bytes()
            except OSError:
                self.send_response(404)
                self.end_headers()
                return
            self.send_bytes(200, content_type, body)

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
        raise AppError("Placement was cancelled.")
    finally:
        server.shutdown()
        server.server_close()

    return int(result["page"]), result["box"]  # type: ignore[return-value]


def preflight(pkcs11_lib: Path, slot_index: int, cert_label: str, *, verbose_cert: bool) -> None:
    lib = load_pkcs11_library(pkcs11_lib)
    slots = get_present_slots(lib)
    if slot_index < 0 or slot_index >= len(slots):
        raise AppError(f"Slot index {slot_index} is invalid; {len(slots)} token slot(s) are present.")
    token = slots[slot_index].get_token()

    print(f"PKCS#11 library: {pkcs11_lib}")
    print(f"Present token slots: {len(slots)}")
    print(f"Selected token: {token_description_text(token)}")

    session = open_public_session(token)
    try:
        certs = list(iter_certificates(session))
    finally:
        session.close()

    if not certs:
        raise AppError("No certificate objects were visible on the card.")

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
        raise AppError(f"Expected signing certificate label was not found: {cert_label!r}")


def signing_pin() -> str:
    pin = getpass.getpass("CEI signing PIN: ")
    if not pin:
        raise AppError("Signing PIN is required.")
    return pin


def main() -> int:
    args = parse_args()
    try:
        pkcs11_lib = require_pkcs11_lib(args.pkcs11_lib)
        if args.preflight:
            preflight(pkcs11_lib, args.slot, args.cert_label, verbose_cert=args.verbose_cert)
            return 0

        input_pdf = require_input_pdf(args.input)
        output_pdf = output_path_for(input_pdf, args.output, args.force)
        if args.no_visible and args.place:
            raise AppError("--place cannot be used with --no-visible.")

        page = 0
        box = None
        if args.place:
            page, box = pick_signature_box(input_pdf)

        options = SignatureOptions(
            pkcs11_lib=pkcs11_lib,
            slot=args.slot,
            cert_label=args.cert_label,
            key_label=args.key_label,
            field_name=args.field_name,
            reason=args.reason,
            location=args.location,
            contact=args.contact,
            visible=not args.no_visible,
            page=page,
            box=box,
        )
        sign_pdf_file(input_pdf, output_pdf, signing_pin(), options)
        print(f"Signed PDF written to: {output_pdf}")
        return 0
    except AppError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
