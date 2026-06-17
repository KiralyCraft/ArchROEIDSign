#!/home/kiralycraft/Downloads/hf_model/venv/bin/python
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import threading
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from linuxsign_core import (
    APP_ROOT,
    DEFAULT_AUTH_PKCS11_LIB,
    DEFAULT_CERT_LABEL,
    DEFAULT_FIELD_NAME,
    DEFAULT_KEY_LABEL,
    DEFAULT_NSS_MODULE_NAME,
    DEFAULT_PKCS11_LIB,
    MAX_PDF_BYTES,
    AppError,
    SignatureOptions,
    auth_status_report,
    default_nssdb_path,
    launch_mai_login,
    register_chromium_nss_module,
    require_pkcs11_lib,
    sign_pdf_bytes,
    status_report,
    unregister_chromium_nss_module,
)


WEB_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LinuxSign CEI</title>
<style>
* { box-sizing: border-box; }
body { margin: 0; min-height: 100vh; background: #edf0f3; color: #1d2630; font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
header { height: 58px; display: flex; align-items: center; gap: 18px; padding: 0 18px; background: #20242b; color: #fff; }
h1 { font-size: 17px; margin: 0; font-weight: 650; }
button, input, select { font: inherit; }
button { border: 0; border-radius: 6px; background: #354052; color: #fff; padding: 8px 12px; cursor: pointer; }
button:hover { background: #455469; }
button:disabled { opacity: .45; cursor: default; }
.primary { background: #0b6fc6; }
.primary:hover { background: #095da6; }
.secondary { background: #eef2f7; color: #223044; border: 1px solid #cbd3df; }
.secondary:hover { background: #e1e7f0; }
.danger { color: #8f1d1d; }
.status-row { display: flex; gap: 8px; margin-left: auto; flex-wrap: wrap; justify-content: flex-end; }
.pill { border-radius: 999px; padding: 4px 10px; font-size: 12px; background: #596273; color: #fff; white-space: nowrap; }
.pill.ok { background: #16784f; }
.pill.bad { background: #9c2d2d; }
.layout { display: grid; grid-template-columns: minmax(310px, 380px) minmax(0, 1fr); min-height: calc(100vh - 58px); }
aside { background: #fff; border-right: 1px solid #d8dee7; padding: 16px; display: flex; flex-direction: column; gap: 14px; }
main { padding: 18px; overflow: auto; }
.panel { border: 1px solid #d8dee7; border-radius: 8px; padding: 12px; background: #fff; }
.panel h2 { margin: 0 0 10px; font-size: 14px; }
.field { display: flex; flex-direction: column; gap: 5px; margin-bottom: 10px; }
.field label { font-size: 12px; font-weight: 600; color: #4a5565; }
.field input { border: 1px solid #cbd3df; border-radius: 6px; padding: 8px; width: 100%; }
.row { display: flex; gap: 8px; align-items: center; }
.row > * { flex: 1; }
.meta { color: #596273; font-size: 12px; line-height: 1.45; overflow-wrap: anywhere; }
#message { min-height: 20px; font-size: 13px; }
#viewer { display: flex; justify-content: center; align-items: flex-start; min-height: 640px; }
#stage { position: relative; background: #fff; box-shadow: 0 3px 24px rgba(0,0,0,.2); line-height: 0; }
#pdf { display: block; }
#overlay { position: absolute; inset: 0; z-index: 3; cursor: crosshair; touch-action: none; }
#box { position: absolute; display: none; z-index: 2; pointer-events: none; border: 2px solid #0b6fc6; background: rgba(11,111,198,.12); line-height: 1.2; color: #0b3f6f; font-size: 11px; font-weight: 600; padding: 6px; min-width: 44px; min-height: 24px; }
#box::after { content: ""; position: absolute; width: 13px; height: 13px; right: -7px; bottom: -7px; border: 2px solid #fff; background: #0b6fc6; box-shadow: 0 0 0 1px #0b6fc6; }
#box span { pointer-events: none; display: block; white-space: nowrap; }
@media (max-width: 900px) {
  header { height: auto; min-height: 58px; align-items: flex-start; flex-direction: column; padding: 12px; }
  .status-row { margin-left: 0; justify-content: flex-start; }
  .layout { grid-template-columns: 1fr; }
  aside { border-right: 0; border-bottom: 1px solid #d8dee7; }
}
</style>
</head>
<body>
<header>
  <h1>LinuxSign CEI</h1>
  <div class="status-row">
    <span id="pcscdStatus" class="pill">pcscd</span>
    <span id="readerStatus" class="pill">Reader</span>
    <span id="cardStatus" class="pill">Card</span>
    <span id="certStatus" class="pill">Certificate</span>
  </div>
</header>
<div class="layout">
  <aside>
    <section class="panel">
      <h2>Document</h2>
      <div class="field">
        <label for="pdfFile">PDF file</label>
        <input id="pdfFile" type="file" accept="application/pdf,.pdf">
      </div>
      <div class="row">
        <button id="prev" type="button">Previous</button>
        <button id="next" type="button">Next</button>
      </div>
      <p id="pageInfo" class="meta">No PDF loaded.</p>
    </section>
    <section class="panel">
      <h2>Signature</h2>
      <div class="field">
        <label for="pin">Signing PIN</label>
        <input id="pin" type="password" inputmode="numeric" autocomplete="off">
      </div>
      <div class="field">
        <label for="reason">Reason</label>
        <input id="reason" type="text">
      </div>
      <div class="field">
        <label for="location">Location</label>
        <input id="location" type="text">
      </div>
      <div class="field">
        <label for="contact">Contact</label>
        <input id="contact" type="text">
      </div>
      <button id="sign" class="primary" type="button" disabled>Sign PDF</button>
      <p id="message"></p>
    </section>
    <section class="panel">
      <h2>Status</h2>
      <p id="detailStatus" class="meta">Checking reader status...</p>
    </section>
    <section class="panel">
      <h2>MAI Hub Login</h2>
      <p id="maiStatus" class="meta">Checking Chromium login status...</p>
      <div class="row">
        <button id="registerMai" class="secondary" type="button">Register</button>
        <button id="openMai" class="primary" type="button">Open Login</button>
      </div>
      <button id="unregisterMai" class="secondary" type="button">Unregister</button>
      <p id="maiMessage"></p>
    </section>
  </aside>
  <main>
    <div id="viewer">
      <div id="stage">
        <canvas id="pdf"></canvas>
        <div id="overlay"></div>
        <div id="box"><span>Digitally signed by</span><span>Name from card</span><span>Current date/time</span></div>
      </div>
    </div>
  </main>
</div>
<script src="/assets/pdf.min.js"></script>
<script>
pdfjsLib.GlobalWorkerOptions.workerSrc = "/assets/pdf.worker.min.js";
const SCALE = 1.45;
const MIN_W = 90;
const MIN_H = 36;
let pdfDoc = null, pageNum = 1, viewport = null, pdfBytes = null, fileName = "document.pdf";
let mode = null, start = null, box = null;
let statusPolling = false, statusPaused = false;
const canvas = document.getElementById("pdf");
const ctx = canvas.getContext("2d");
const overlay = document.getElementById("overlay");
const boxEl = document.getElementById("box");
const fileInput = document.getElementById("pdfFile");
const prevBtn = document.getElementById("prev");
const nextBtn = document.getElementById("next");
const signBtn = document.getElementById("sign");
const pageInfo = document.getElementById("pageInfo");
const message = document.getElementById("message");
const detailStatus = document.getElementById("detailStatus");
const maiStatus = document.getElementById("maiStatus");
const maiMessage = document.getElementById("maiMessage");
const registerMaiBtn = document.getElementById("registerMai");
const unregisterMaiBtn = document.getElementById("unregisterMai");
const openMaiBtn = document.getElementById("openMai");

function setPill(id, ok, text) {
  const el = document.getElementById(id);
  el.textContent = text;
  el.className = ok ? "pill ok" : "pill bad";
}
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
  refreshSignState();
}
function clearBox() {
  box = null;
  boxEl.style.display = "none";
  refreshSignState();
}
function refreshSignState() {
  signBtn.disabled = !(pdfBytes && box);
}
async function renderPage(n) {
  if (!pdfDoc) return;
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
function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}
function base64ToBytes(value) {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}
function downloadBytes(bytes, name) {
  const blob = new Blob([bytes], { type: "application/pdf" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}
fileInput.onchange = async () => {
  const file = fileInput.files[0];
  if (!file) return;
  fileName = file.name || "document.pdf";
  pdfBytes = new Uint8Array(await file.arrayBuffer());
  pdfDoc = await pdfjsLib.getDocument({ data: pdfBytes }).promise;
  message.textContent = "";
  await renderPage(1);
};
overlay.addEventListener("pointerdown", ev => {
  if (!pdfDoc) return;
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
nextBtn.onclick = () => { if (pdfDoc && pageNum < pdfDoc.numPages) renderPage(pageNum + 1); };
signBtn.onclick = async () => {
  if (!pdfBytes || !box) return;
  const pin = document.getElementById("pin").value;
  if (!pin) {
    message.textContent = "Signing PIN is required.";
    message.className = "danger";
    return;
  }
  const pdfBox = [
    box.x / SCALE,
    (canvas.height - box.y - box.h) / SCALE,
    (box.x + box.w) / SCALE,
    (canvas.height - box.y) / SCALE
  ];
  signBtn.disabled = true;
  message.textContent = "Signing...";
  message.className = "";
  try {
    const response = await fetch("/api/sign", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        filename: fileName,
        pdf_base64: arrayBufferToBase64(pdfBytes.buffer),
        pin,
        page: pageNum - 1,
        box: pdfBox,
        reason: document.getElementById("reason").value,
        location: document.getElementById("location").value,
        contact: document.getElementById("contact").value
      })
    });
    const payload = await response.json();
    if (!response.ok || !payload.ok) throw new Error(payload.error || "Signing failed.");
    downloadBytes(base64ToBytes(payload.pdf_base64), payload.filename);
    document.getElementById("pin").value = "";
    message.textContent = "Signed PDF downloaded.";
  } catch (err) {
    message.textContent = err.message;
    message.className = "danger";
  } finally {
    refreshSignState();
  }
};
async function pollStatus() {
  try {
    const response = await fetch("/api/status");
    const status = await response.json();
    setPill("pcscdStatus", status.pcscd_socket, status.pcscd_socket ? "pcscd ready" : "pcscd unavailable");
    setPill("readerStatus", status.readers && status.readers.length > 0, status.readers && status.readers.length > 0 ? "Reader present" : "No reader");
    setPill("cardStatus", status.token_present, status.token_present ? "Card present" : "No card");
    setPill("certStatus", status.certificate_present, status.certificate_present ? "Cert ready" : "No cert");
    const lines = [];
    if (status.readers && status.readers.length) lines.push(`Reader: ${status.readers[0]}`);
    if (status.token && status.token.label) lines.push(`Token: ${status.token.label}`);
    if (status.certificate && status.certificate.issuer) lines.push(`Issuer: ${status.certificate.issuer}`);
    if (status.certificate && status.certificate.not_after) lines.push(`Certificate expires: ${status.certificate.not_after}`);
    if (status.errors && status.errors.length) lines.push(`Error: ${status.errors.join("; ")}`);
    if (status.reader_error) lines.push(`Reader error: ${status.reader_error}`);
    detailStatus.textContent = lines.join("\\n") || "No reader/card details available.";
  } catch (err) {
    setPill("pcscdStatus", false, "Service error");
    detailStatus.textContent = err.message;
  }
}
function setMaiButtons(status) {
  const ready = status && status.nss && status.card;
  registerMaiBtn.disabled = !(ready && status.nss.writable && status.tools.modutil && status.tools.certutil);
  unregisterMaiBtn.disabled = !(ready && status.nss.module_registered && status.tools.modutil);
  openMaiBtn.disabled = !(ready && status.nss.module_registered && status.nss.open_supported && status.browser.path);
}
async function pollMaiStatus() {
  try {
    const response = await fetch("/api/mai/status");
    const status = await response.json();
    const lines = [];
    if (status.browser && status.browser.path) lines.push(`Browser: ${status.browser.path}`);
    else lines.push("Browser: not found");
    if (status.nss) lines.push(`NSS module: ${status.nss.module_registered ? "registered" : "not registered"}`);
    if (status.card && status.card.token && status.card.token.label) lines.push(`Token: ${status.card.token.label}`);
    if (status.card) lines.push(`Authentication certificate: ${status.card.certificate_present ? "present" : "not detected"}`);
    if (status.card && status.card.errors && status.card.errors.length) lines.push(`Error: ${status.card.errors.join("; ")}`);
    if (status.nss && status.nss.modutil_error && !status.nss.module_registered) lines.push(`NSS: ${status.nss.modutil_error}`);
    maiStatus.textContent = lines.join("\\n");
    setMaiButtons(status);
  } catch (err) {
    maiStatus.textContent = err.message;
    registerMaiBtn.disabled = true;
    unregisterMaiBtn.disabled = true;
    openMaiBtn.disabled = true;
  }
}
async function maiAction(path, label) {
  statusPaused = true;
  maiMessage.textContent = label + "...";
  maiMessage.className = "";
  registerMaiBtn.disabled = true;
  unregisterMaiBtn.disabled = true;
  openMaiBtn.disabled = true;
  try {
    const response = await fetch(path, { method: "POST" });
    const payload = await response.json();
    if (!response.ok || !payload.ok) throw new Error(payload.error || "Action failed.");
    maiMessage.textContent = payload.message || "Done.";
  } catch (err) {
    maiMessage.textContent = err.message;
    maiMessage.className = "danger";
  } finally {
    statusPaused = false;
    pollAllStatus();
  }
}
registerMaiBtn.onclick = () => maiAction("/api/mai/register-chromium", "Registering");
unregisterMaiBtn.onclick = () => maiAction("/api/mai/unregister-chromium", "Unregistering");
openMaiBtn.onclick = () => maiAction("/api/mai/open", "Opening");
async function pollAllStatus() {
  if (statusPolling || statusPaused) return;
  statusPolling = true;
  try {
    await pollStatus();
    await pollMaiStatus();
  } finally {
    statusPolling = false;
  }
}
pollAllStatus();
setInterval(pollAllStatus, 3000);
prevBtn.disabled = true;
nextBtn.disabled = true;
</script>
</body>
</html>
"""


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run the LinuxSign CEI local web service.")
    parser.add_argument("--host", default=os.environ.get("LINUXSIGN_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("LINUXSIGN_PORT", "8765")))
    parser.add_argument("--pkcs11-lib", type=Path, default=Path(os.environ.get("ROCEI_PKCS11_LIB", DEFAULT_PKCS11_LIB)))
    parser.add_argument("--auth-pkcs11-lib", type=Path, default=Path(os.environ.get("ROCEI_AUTH_PKCS11_LIB", DEFAULT_AUTH_PKCS11_LIB)))
    parser.add_argument("--slot", type=int, default=int(os.environ.get("LINUXSIGN_SLOT", "0")))
    parser.add_argument("--cert-label", default=os.environ.get("LINUXSIGN_CERT_LABEL", DEFAULT_CERT_LABEL))
    parser.add_argument("--key-label", default=os.environ.get("LINUXSIGN_KEY_LABEL", DEFAULT_KEY_LABEL))
    parser.add_argument("--nssdb", type=Path, default=default_nssdb_path())
    parser.add_argument("--nss-module-name", default=os.environ.get("LINUXSIGN_NSS_MODULE_NAME", DEFAULT_NSS_MODULE_NAME))
    parser.add_argument("--browser", default=os.environ.get("LINUXSIGN_BROWSER", "chromium"))
    parser.add_argument("--open", action="store_true", help="Open the web UI in the default browser")
    return parser.parse_args()


def safe_filename(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")
    if not cleaned:
        cleaned = "document.pdf"
    if not cleaned.lower().endswith(".pdf"):
        cleaned += ".pdf"
    stem = cleaned[:-4]
    return f"{stem}_signed.pdf"


def decode_pdf_base64(value: str) -> bytes:
    try:
        pdf_data = base64.b64decode(value.encode("ascii"), validate=True)
    except Exception as exc:
        raise AppError(f"Invalid PDF payload: {exc}") from exc
    if len(pdf_data) > MAX_PDF_BYTES:
        raise AppError(f"PDF is too large; maximum accepted size is {MAX_PDF_BYTES // (1024 * 1024)} MB.")
    return pdf_data


class LinuxSignServer(ThreadingHTTPServer):
    def __init__(
        self,
        server_address,
        handler_class,
        *,
        pkcs11_lib: Path,
        auth_pkcs11_lib: Path,
        slot: int,
        cert_label: str,
        key_label: str,
        nssdb: Path,
        nss_module_name: str,
        browser: str,
    ):
        super().__init__(server_address, handler_class)
        self.pkcs11_lib = pkcs11_lib
        self.auth_pkcs11_lib = auth_pkcs11_lib
        self.slot = slot
        self.cert_label = cert_label
        self.key_label = key_label
        self.nssdb = nssdb
        self.nss_module_name = nss_module_name
        self.browser = browser
        self.card_lock = threading.Lock()


class LinuxSignHandler(BaseHTTPRequestHandler):
    server: LinuxSignServer

    def log_message(self, fmt, *args):
        return

    def do_GET(self):
        if self.path == "/":
            self.send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", WEB_HTML.encode("utf-8"))
        elif self.path == "/api/status":
            with self.server.card_lock:
                payload = status_report(self.server.pkcs11_lib, cert_label=self.server.cert_label, slot_index=self.server.slot)
            self.send_json(HTTPStatus.OK, payload)
        elif self.path == "/api/mai/status":
            with self.server.card_lock:
                payload = auth_status_report(
                    self.server.auth_pkcs11_lib,
                    nssdb=self.server.nssdb,
                    module_name=self.server.nss_module_name,
                    browser=self.server.browser,
                    slot_index=self.server.slot,
                )
            self.send_json(HTTPStatus.OK, payload)
        elif self.path == "/favicon.ico":
            self.send_response(HTTPStatus.NO_CONTENT)
            self.send_header("Cache-Control", "max-age=86400")
            self.end_headers()
        elif self.path == "/assets/pdf.min.js":
            self.send_file(APP_ROOT / "web_assets" / "pdf.min.js", "application/javascript")
        elif self.path == "/assets/pdf.worker.min.js":
            self.send_file(APP_ROOT / "web_assets" / "pdf.worker.min.js", "application/javascript")
        else:
            self.send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found."})

    def do_POST(self):
        if self.path == "/api/sign":
            self.handle_sign()
        elif self.path.startswith("/api/mai/"):
            self.handle_mai_action()
        else:
            self.send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found."})

    def handle_mai_action(self) -> None:
        try:
            with self.server.card_lock:
                if self.path == "/api/mai/register-chromium":
                    payload = register_chromium_nss_module(
                        self.server.auth_pkcs11_lib,
                        nssdb=self.server.nssdb,
                        module_name=self.server.nss_module_name,
                    )
                elif self.path == "/api/mai/unregister-chromium":
                    payload = unregister_chromium_nss_module(
                        nssdb=self.server.nssdb,
                        module_name=self.server.nss_module_name,
                    )
                elif self.path == "/api/mai/open":
                    payload = launch_mai_login(
                        browser=self.server.browser,
                        nssdb=self.server.nssdb,
                        module_name=self.server.nss_module_name,
                    )
                    payload["message"] = "MAI CEI login opened in Chromium."
                else:
                    self.send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found."})
                    return
            self.send_json(HTTPStatus.OK, payload)
        except AppError as exc:
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
        except Exception as exc:
            self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": f"Unexpected server error: {exc}"})

    def handle_sign(self) -> None:
        if self.path != "/api/sign":
            self.send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found."})
            return

        try:
            payload = self.read_json()
            pdf_data = decode_pdf_base64(str(payload.get("pdf_base64", "")))
            pin = str(payload.get("pin", ""))
            page = int(payload.get("page", 0))
            raw_box = payload.get("box")
            if not isinstance(raw_box, list) or len(raw_box) != 4:
                raise AppError("Signature box is required.")
            box = tuple(float(v) for v in raw_box)
            if box[2] <= box[0] or box[3] <= box[1]:
                raise AppError("Signature box is invalid.")
            options = SignatureOptions(
                pkcs11_lib=self.server.pkcs11_lib,
                slot=self.server.slot,
                cert_label=self.server.cert_label,
                key_label=self.server.key_label,
                field_name=DEFAULT_FIELD_NAME,
                reason=str(payload.get("reason", "")),
                location=str(payload.get("location", "")),
                contact=str(payload.get("contact", "")),
                visible=True,
                page=page,
                box=box,
            )
            with self.server.card_lock:
                signed = sign_pdf_bytes(pdf_data, pin, options)
            filename = safe_filename(str(payload.get("filename", "document.pdf")))
            self.send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "filename": filename,
                    "pdf_base64": base64.b64encode(signed).decode("ascii"),
                },
            )
        except AppError as exc:
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
        except Exception as exc:
            self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": f"Unexpected server error: {exc}"})

    def read_json(self) -> dict:
        content_type = self.headers.get("Content-Type", "")
        if "application/json" not in content_type:
            raise AppError("Expected application/json.")
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            raise AppError("Empty request body.")
        if length > MAX_PDF_BYTES * 2:
            raise AppError("Request body is too large.")
        try:
            return json.loads(self.rfile.read(length))
        except json.JSONDecodeError as exc:
            raise AppError(f"Invalid JSON: {exc}") from exc

    def send_file(self, path: Path, content_type: str) -> None:
        try:
            body = path.read_bytes()
        except OSError:
            self.send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Asset not found."})
            return
        self.send_bytes(HTTPStatus.OK, content_type, body)

    def send_json(self, status: HTTPStatus, payload: dict) -> None:
        self.send_bytes(status, "application/json", json.dumps(payload).encode("utf-8"))

    def send_bytes(self, status: HTTPStatus, content_type: str, body: bytes) -> None:
        self.send_response(int(status))
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


def main() -> int:
    args = parse_args()
    try:
        pkcs11_lib = require_pkcs11_lib(args.pkcs11_lib)
        auth_pkcs11_lib = require_pkcs11_lib(args.auth_pkcs11_lib)
    except AppError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    server = LinuxSignServer(
        (args.host, args.port),
        LinuxSignHandler,
        pkcs11_lib=pkcs11_lib,
        auth_pkcs11_lib=auth_pkcs11_lib,
        slot=args.slot,
        cert_label=args.cert_label,
        key_label=args.key_label,
        nssdb=args.nssdb,
        nss_module_name=args.nss_module_name,
        browser=args.browser,
    )
    url = f"http://{args.host}:{args.port}/"
    print(f"LinuxSign web service listening on {url}")
    if args.open:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopping LinuxSign web service.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
