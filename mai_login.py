#!/home/kiralycraft/Downloads/hf_model/venv/bin/python
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from linuxsign_core import (
    DEFAULT_AUTH_PKCS11_LIB,
    DEFAULT_NSS_MODULE_NAME,
    AppError,
    auth_status_report,
    default_nssdb_path,
    launch_mai_login,
    register_chromium_nss_module,
    unregister_chromium_nss_module,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Prepare Chromium for MAI HUB CEI login.")
    parser.add_argument(
        "--auth-pkcs11-lib",
        type=Path,
        default=Path(os.environ.get("ROCEI_AUTH_PKCS11_LIB", DEFAULT_AUTH_PKCS11_LIB)),
        help=f"CEI authentication PKCS#11 module path (default: {DEFAULT_AUTH_PKCS11_LIB})",
    )
    parser.add_argument("--nssdb", type=Path, default=default_nssdb_path(), help="Chromium NSS DB path")
    parser.add_argument("--module-name", default=DEFAULT_NSS_MODULE_NAME, help="NSS module name")
    parser.add_argument("--browser", default=os.environ.get("LINUXSIGN_BROWSER", "chromium"), help="Browser command")
    parser.add_argument("--status", action="store_true", help="Print MAI login readiness status")
    parser.add_argument("--register-chromium", action="store_true", help="Register the CEI auth module in Chromium's NSS DB")
    parser.add_argument("--unregister-chromium", action="store_true", help="Remove the CEI auth module from Chromium's NSS DB")
    parser.add_argument("--open", action="store_true", help="Open MAI CEI login in Chromium")
    parser.add_argument("--json", action="store_true", help="Print JSON output")
    return parser.parse_args()


def print_status(payload: dict, *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2))
        return

    card = payload["card"]
    nss = payload["nss"]
    browser = payload["browser"]
    print(f"Browser: {browser.get('path') or 'not found'}")
    print(f"NSS DB: {nss['db']}")
    print(f"NSS module: {'registered' if nss['module_registered'] else 'not registered'}")
    print(f"Auth PKCS#11: {card['pkcs11_library']}")
    print(f"Reader: {card['readers'][0] if card.get('readers') else 'not detected'}")
    print(f"Card: {'present' if card.get('token_present') else 'not detected'}")
    print(f"Authentication certificate: {'present' if card.get('certificate_present') else 'not detected'}")
    errors = list(card.get("errors") or [])
    if nss.get("modutil_error") and not nss.get("module_registered"):
        errors.append(nss["modutil_error"])
    for error in errors:
        print(f"Error: {error}")


def main() -> int:
    args = parse_args()
    try:
        actions = [args.register_chromium, args.unregister_chromium, args.open, args.status]
        if not any(actions):
            args.status = True

        results: list[dict] = []
        if args.register_chromium:
            results.append(register_chromium_nss_module(args.auth_pkcs11_lib, nssdb=args.nssdb, module_name=args.module_name))
        if args.unregister_chromium:
            results.append(unregister_chromium_nss_module(nssdb=args.nssdb, module_name=args.module_name))
        if args.open:
            results.append(launch_mai_login(browser=args.browser, nssdb=args.nssdb, module_name=args.module_name))

        status = auth_status_report(
            args.auth_pkcs11_lib,
            nssdb=args.nssdb,
            module_name=args.module_name,
            browser=args.browser,
        )
        if results:
            status["actions"] = results
        print_status(status, as_json=args.json)
        return 0
    except AppError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
