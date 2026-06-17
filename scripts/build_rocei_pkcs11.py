#!/usr/bin/env python3
from __future__ import annotations

import argparse
import shutil
import subprocess
from pathlib import Path


COMMON_REPLACEMENTS = (
    (
        """static void clear_pin_cache(rocei_session_t *s) {
    memset(s->pin_padded, 0, sizeof(s->pin_padded));
    s->pin_cached = 0;
    s->pin_app = ROCEI_APP_NONE;
    s->pin_ref = 0;
}
""",
        """static void clear_pin_cache(rocei_session_t *s) {
    memset(s->pin_padded, 0, sizeof(s->pin_padded));
    s->pin_cached = 0;
    s->pin_app = ROCEI_APP_NONE;
    s->pin_ref = 0;
}

static void copy_login_state(rocei_session_t *dst, const rocei_session_t *src) {
    dst->logged_in = src->logged_in;
    dst->pin_cached = src->pin_cached;
    dst->pin_app = src->pin_app;
    dst->pin_ref = src->pin_ref;
    memcpy(dst->pin_padded, src->pin_padded, sizeof(dst->pin_padded));
}

static void inherit_slot_login_state(rocei_session_t *dst) {
    for (size_t i = 0; i < ROCEI_MAX_SESSIONS; i++) {
        rocei_session_t *src = &g_sessions[i];
        if (src != dst && src->in_use && src->slot_id == dst->slot_id && src->logged_in) {
            copy_login_state(dst, src);
            return;
        }
    }
}

static void propagate_slot_login_state(rocei_session_t *src) {
    for (size_t i = 0; i < ROCEI_MAX_SESSIONS; i++) {
        rocei_session_t *dst = &g_sessions[i];
        if (dst->in_use && dst->slot_id == src->slot_id)
            copy_login_state(dst, src);
    }
}

static void clear_slot_login_state(CK_SLOT_ID slot_id) {
    for (size_t i = 0; i < ROCEI_MAX_SESSIONS; i++) {
        rocei_session_t *s = &g_sessions[i];
        if (s->in_use && s->slot_id == slot_id) {
            s->logged_in = 0;
            clear_pin_cache(s);
        }
    }
}
""",
    ),
    (
        """    ckr = load_certificate(slot);
    if (ckr != CKR_OK) {
        slot->cert_attempted = 0;
        slot->selected_app = ROCEI_APP_NONE;
    }
    *phSession = slot->handle;
""",
        """    ckr = load_certificate(slot);
    if (ckr != CKR_OK) {
        slot->cert_attempted = 0;
        slot->selected_app = ROCEI_APP_NONE;
    }
    inherit_slot_login_state(slot);
    *phSession = slot->handle;
""",
    ),
    (
        """    CK_RV ckr = verify_pin(s, pPin, ulPinLen);
    if (ckr == CKR_OK) s->logged_in = 1;
    pthread_mutex_unlock(&g_lock);
    return ckr;
}
""",
        """    CK_RV ckr = verify_pin(s, pPin, ulPinLen);
    if (ckr == CKR_OK) {
        s->logged_in = 1;
        propagate_slot_login_state(s);
    }
    pthread_mutex_unlock(&g_lock);
    return ckr;
}
""",
    ),
    (
        """    s->logged_in = 0;
    clear_pin_cache(s);
    pthread_mutex_unlock(&g_lock);
    return CKR_OK;
}
""",
        """    clear_slot_login_state(s->slot_id);
    pthread_mutex_unlock(&g_lock);
    return CKR_OK;
}
""",
    ),
)


AUTH_REPLACEMENTS = (
    (
        """static const uint8_t ROCEI_OBJECT_ID[] = {
    0x52,0x4F,0x43,0x45,0x49,0x2D,0x53,0x49,0x47,0x4E
};""",
        """static const uint8_t ROCEI_OBJECT_ID[] = {
    0x52,0x4F,0x43,0x45,0x49,0x2D,0x41,0x55,0x54,0x48
};""",
    ),
    ('static const char CERT_LABEL[] = "Certificate ECC Advanced Signature";',
     'static const char CERT_LABEL[] = "Certificate ECC Authentication";'),
    ('static const char PRIV_LABEL[] = "Private Key ECC Advanced Signature";',
     'static const char PRIV_LABEL[] = "Private Key ECC Authentication";'),
    ('static const char PUB_LABEL[]  = "Public Key ECC Advanced Signature";',
     'static const char PUB_LABEL[]  = "Public Key ECC Authentication";'),
    ('uint16_t cert_fid = read_env_u16("ROCEI_CERT_FID", 0xCE8E);',
     'uint16_t cert_fid = read_env_u16("ROCEI_CERT_FID", 0xCE81);'),
    ('uint8_t key_ref = read_env_u8("ROCEI_KEY_REF", 0x8E);',
     'uint8_t key_ref = read_env_u8("ROCEI_KEY_REF", 0x81);'),
    # Romanian CEI exposes the browser authentication user PIN on the PKI applet at ref 0x03.
    ('uint8_t pin_ref = read_env_u8("ROCEI_PIN_REF", use_qscd ? 0x8C : 0x05);',
     'uint8_t pin_ref = read_env_u8("ROCEI_PIN_REF", use_qscd ? 0x8C : 0x03);'),
    ('copy_padded(pInfo->libraryDescription, sizeof(pInfo->libraryDescription), "Romanian eID PKCS11");',
     'copy_padded(pInfo->libraryDescription, sizeof(pInfo->libraryDescription), "Romanian eID Auth PKCS11");'),
    ('copy_padded(pInfo->label, sizeof(pInfo->label), "Romanian eID");',
     'copy_padded(pInfo->label, sizeof(pInfo->label), "Romanian eID Authentication");'),
)


def copy_source(src: Path, workdir: Path) -> None:
    if workdir.exists():
        shutil.rmtree(workdir)
    shutil.copytree(
        src,
        workdir,
        ignore=shutil.ignore_patterns("*.so", "*.dylib", "*.dll", "p11_smoke", "*.dSYM"),
    )


def patch_auth_variant(workdir: Path) -> None:
    patch_source(workdir, COMMON_REPLACEMENTS, "common PKCS#11 session patch")
    patch_source(workdir, AUTH_REPLACEMENTS, "auth variant")


def patch_source(workdir: Path, replacements: tuple[tuple[str, str], ...], description: str) -> None:
    source = workdir / "src" / "rocei_pkcs11.c"
    text = source.read_text()
    for old, new in replacements:
        if old not in text:
            raise RuntimeError(f"expected source fragment not found while patching {description}: {old!r}")
        text = text.replace(old, new, 1)
    source.write_text(text)


def build_variant(src: Path, workdir: Path, output: Path, variant: str) -> None:
    copy_source(src, workdir)
    if variant == "auth":
        patch_auth_variant(workdir)
    else:
        patch_source(workdir, COMMON_REPLACEMENTS, "common PKCS#11 session patch")

    subprocess.run(["make", "-C", str(workdir)], check=True)
    built = workdir / "rocei_pkcs11.so"
    if not built.exists():
        raise RuntimeError(f"build did not produce {built}")

    output.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(built, output)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build a RO CEI PKCS#11 module variant.")
    parser.add_argument("--src", type=Path, required=True)
    parser.add_argument("--workdir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--variant", choices=("sign", "auth"), required=True)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    build_variant(args.src.resolve(), args.workdir.resolve(), args.output.resolve(), args.variant)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
