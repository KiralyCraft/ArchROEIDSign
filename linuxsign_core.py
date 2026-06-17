from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import os
from dataclasses import dataclass
from datetime import datetime
from io import BytesIO
from pathlib import Path
from typing import Iterable


APP_ROOT = Path(__file__).resolve().parent
SOURCE_PKCS11_LIB = APP_ROOT / "build" / "rocei_pkcs11.so"
INSTALLED_PKCS11_LIB = APP_ROOT.parent / "build" / "rocei_pkcs11.so"
DEFAULT_PKCS11_LIB = SOURCE_PKCS11_LIB if SOURCE_PKCS11_LIB.exists() else INSTALLED_PKCS11_LIB
DEFAULT_CERT_LABEL = "Certificate ECC Advanced Signature"
DEFAULT_KEY_LABEL = "Private Key ECC Advanced Signature"
DEFAULT_FIELD_NAME = "Signature1"
MAX_PDF_BYTES = 80 * 1024 * 1024


class AppError(RuntimeError):
    pass


@dataclass(frozen=True)
class SignatureOptions:
    pkcs11_lib: Path = DEFAULT_PKCS11_LIB
    slot: int = 0
    cert_label: str = DEFAULT_CERT_LABEL
    key_label: str = DEFAULT_KEY_LABEL
    field_name: str = DEFAULT_FIELD_NAME
    reason: str = ""
    location: str = ""
    contact: str = ""
    visible: bool = True
    page: int = 0
    box: tuple[float, float, float, float] | None = None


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
        fail("Missing Python dependency `python-pkcs11`.")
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


def token_description(token) -> dict[str, str]:
    result: dict[str, str] = {}
    for attr in ("label", "manufacturer_id", "model", "serial"):
        value = getattr(token, attr, None)
        if value:
            if isinstance(value, bytes):
                value = value.decode("utf-8", "replace")
            result[attr] = str(value).strip()
    return result


def token_description_text(token) -> str:
    desc = token_description(token)
    return ", ".join(f"{key}={value}" for key, value in desc.items()) if desc else repr(token)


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


def describe_certificate(cert_der: bytes, *, verbose: bool = False) -> list[str]:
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


def certificate_metadata(cert_der: bytes, *, verbose: bool = False) -> dict[str, str]:
    try:
        from cryptography import x509
        from cryptography.hazmat.backends import default_backend
    except ImportError:
        return {"sha256": hashlib.sha256(cert_der).hexdigest(), "bytes": str(len(cert_der))}

    try:
        cert = x509.load_der_x509_certificate(cert_der, default_backend())
    except Exception as exc:
        return {"sha256": hashlib.sha256(cert_der).hexdigest(), "parse_error": str(exc)}

    result = {
        "issuer": cert.issuer.rfc4514_string(),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "sha256": hashlib.sha256(cert_der).hexdigest(),
    }
    if verbose:
        result["subject"] = cert.subject.rfc4514_string()
        result["serial"] = f"0x{cert.serial_number:x}"
    return result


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


def pcsc_readers() -> tuple[list[str], str | None]:
    libname = ctypes.util.find_library("pcsclite") or "libpcsclite.so.1"
    try:
        lib = ctypes.CDLL(libname)
    except OSError as exc:
        return [], f"Could not load PC/SC library: {exc}"

    ctx = ctypes.c_void_p()
    rv = lib.SCardEstablishContext(2, None, None, ctypes.byref(ctx))
    if ctypes.c_int32(rv).value != 0:
        return [], f"SCardEstablishContext failed: 0x{rv & 0xffffffff:08x}"

    try:
        needed = ctypes.c_uint32(0)
        rv = lib.SCardListReaders(ctx, None, None, ctypes.byref(needed))
        if ctypes.c_int32(rv).value != 0:
            return [], f"SCardListReaders failed: 0x{rv & 0xffffffff:08x}"
        buf = ctypes.create_string_buffer(needed.value)
        rv = lib.SCardListReaders(ctx, None, buf, ctypes.byref(needed))
        if ctypes.c_int32(rv).value != 0:
            return [], f"SCardListReaders failed: 0x{rv & 0xffffffff:08x}"
        raw = buf.raw[: needed.value]
        return [r.decode("utf-8", "replace") for r in raw.split(b"\0") if r], None
    finally:
        lib.SCardReleaseContext(ctx)


def status_report(pkcs11_lib: Path, *, cert_label: str = DEFAULT_CERT_LABEL, slot_index: int = 0) -> dict:
    pkcs11_path = pkcs11_lib.expanduser().resolve()
    readers, reader_error = pcsc_readers()
    status = {
        "pcscd_socket": Path("/run/pcscd/pcscd.comm").exists(),
        "readers": readers,
        "reader_error": reader_error,
        "pkcs11_library": str(pkcs11_path),
        "pkcs11_library_present": pkcs11_path.exists(),
        "token_present": False,
        "token": None,
        "certificate_present": False,
        "certificate": None,
        "errors": [],
    }
    if not pkcs11_path.exists():
        status["errors"].append("PKCS#11 library is missing.")
        return status

    try:
        lib = load_pkcs11_library(pkcs11_path)
        slots = list(lib.get_slots(token_present=True))
        status["token_slots"] = len(slots)
        if not slots:
            return status
        slot = choose_slot(slots, slot_index)
        token = slot.get_token()
        status["token_present"] = True
        status["token"] = token_description(token)
        session = open_public_session(token)
        try:
            for label, cert_der in iter_certificates(session):
                if label == cert_label and cert_der:
                    status["certificate_present"] = True
                    status["certificate"] = certificate_metadata(cert_der)
                    break
        finally:
            session.close()
    except AppError as exc:
        status["errors"].append(str(exc))
    except Exception as exc:
        status["errors"].append(f"Unexpected status error: {exc}")
    return status


def require_pdf_bytes(pdf_data: bytes) -> bytes:
    if not pdf_data:
        fail("PDF data is empty.")
    if len(pdf_data) > MAX_PDF_BYTES:
        fail(f"PDF is too large; maximum accepted size is {MAX_PDF_BYTES // (1024 * 1024)} MB.")
    if not pdf_data.startswith(b"%PDF-"):
        fail("Input data does not look like a PDF.")
    return pdf_data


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


def sign_pdf_bytes(pdf_data: bytes, pin: str, options: SignatureOptions) -> bytes:
    if not pin:
        fail("Signing PIN is required.")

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
        fail(f"Missing Python signing dependency: {exc}")
        raise AssertionError from exc

    require_pdf_bytes(pdf_data)
    pkcs11_lib = require_pkcs11_lib(options.pkcs11_lib)
    reader = PdfFileReader(BytesIO(pdf_data), strict=False)
    writer = IncrementalPdfFileWriter.from_reader(reader)

    sig_box = options.box
    if options.visible and sig_box is None:
        sig_box = default_signature_box(reader, options.page)

    lib = load_pkcs11_library(pkcs11_lib)
    slots = get_present_slots(lib)
    slot = choose_slot(slots, options.slot)
    token = slot.get_token()

    try:
        session = token.open(user_pin=pin)
    except pkcs11.exceptions.PinIncorrect:
        fail("The signing PIN was rejected by the card.")
    except pkcs11.exceptions.PinLocked:
        fail("The signing PIN is locked on the card.")
    except Exception as exc:
        fail(f"Could not open a logged-in signing session: {exc}")

    try:
        cert_der = certificate_by_label(session, options.cert_label)
        signer_name = signing_name_from_certificate(cert_der)
        signer = PKCS11Signer(
            pkcs11_session=session,
            cert_label=options.cert_label,
            key_label=options.key_label,
        )

        if options.visible:
            append_signature_field(
                writer,
                SigFieldSpec(
                    sig_field_name=options.field_name,
                    on_page=options.page,
                    box=sig_box,
                ),
            )

        metadata = PdfSignatureMetadata(
            field_name=options.field_name,
            reason=options.reason or None,
            location=options.location or None,
            contact_info=options.contact or None,
        )

        stamp_style = None
        if options.visible:
            stamp_style = TextStampStyle(
                stamp_text=signature_stamp_text(signer_name),
                text_box_style=TextBoxStyle(font_size=9),
                border_width=1,
            )

        output = BytesIO()
        PdfSigner(metadata, signer=signer, stamp_style=stamp_style).sign_pdf(writer, output=output)
        return output.getvalue()
    except pkcs11.exceptions.PinIncorrect:
        fail("The signing PIN was rejected by the card.")
    except pkcs11.exceptions.PinLocked:
        fail("The signing PIN is locked on the card.")
    except AppError:
        raise
    except Exception as exc:
        fail(f"Signing failed: {exc}")
    finally:
        session.close()

    raise AssertionError("unreachable")


def sign_pdf_file(input_pdf: Path, output_pdf: Path, pin: str, options: SignatureOptions) -> Path:
    signed = sign_pdf_bytes(input_pdf.read_bytes(), pin, options)
    output_pdf.write_bytes(signed)
    return output_pdf
