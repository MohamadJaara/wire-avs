#!/usr/bin/env python3

"""Namespace WebRTC's BoringSSL symbols in an Apple static archive."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


PREFIX_DEFINE = re.compile(
    r"^#define\s+([A-Za-z_][A-Za-z0-9_]*)\s+BORINGSSL_ADD_PREFIX",
    re.MULTILINE,
)
CRITICAL_SYMBOLS = {
    "EVP_DigestInit_ex",
    "HMAC_Init_ex",
    "PKCS5_PBKDF2_HMAC",
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--symbols-header", required=True, type=Path)
    parser.add_argument("--extra-symbols", required=True, type=Path)
    parser.add_argument("--prefix", default="wire_avs")
    return parser.parse_args()


def find_llvm_objcopy() -> str:
    configured = os.environ.get("LLVM_OBJCOPY")
    candidates = [
        configured,
        shutil.which("llvm-objcopy"),
        "/opt/homebrew/opt/llvm/bin/llvm-objcopy",
        "/usr/local/opt/llvm/bin/llvm-objcopy",
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return candidate
    raise RuntimeError(
        "llvm-objcopy is required to namespace BoringSSL symbols. "
        "Install Homebrew llvm or set LLVM_OBJCOPY."
    )


def read_symbols(header: Path, extras: Path) -> set[str]:
    symbols = set(PREFIX_DEFINE.findall(header.read_text()))
    for line in extras.read_text().splitlines():
        symbol = line.partition("#")[0].strip()
        if symbol:
            symbols.add(symbol)
    missing = CRITICAL_SYMBOLS - symbols
    if missing:
        raise RuntimeError(
            "BoringSSL symbol input is missing required entries: "
            + ", ".join(sorted(missing))
        )
    return symbols


def defined_symbols(archive: Path) -> set[str]:
    result = subprocess.run(
        ["/usr/bin/nm", "-gjU", archive],
        check=True,
        capture_output=True,
        text=True,
    )
    return {line.removeprefix("_") for line in result.stdout.splitlines()}


def main() -> None:
    args = parse_args()
    symbols = read_symbols(args.symbols_header, args.extra_symbols)
    source_definitions = defined_symbols(args.input)
    symbols_to_prefix = symbols & source_definitions

    missing_critical = CRITICAL_SYMBOLS - symbols_to_prefix
    if missing_critical:
        raise RuntimeError(
            "Input archive does not define expected BoringSSL symbols: "
            + ", ".join(sorted(missing_critical))
        )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix="avs-boringssl-prefix-",
        dir=args.output.parent,
    ) as temporary_directory:
        temporary_archive = Path(temporary_directory) / args.output.name
        symbol_map = Path(temporary_directory) / "symbols.map"
        shutil.copy2(args.input, temporary_archive)
        symbol_map.write_text(
            "".join(
                f"_{symbol} _{args.prefix}_{symbol}\n"
                for symbol in sorted(symbols_to_prefix)
            )
        )

        subprocess.run(
            [
                find_llvm_objcopy(),
                f"--redefine-syms={symbol_map}",
                temporary_archive,
            ],
            check=True,
        )
        subprocess.run(["/usr/bin/ranlib", temporary_archive], check=True)

        rewritten_definitions = defined_symbols(temporary_archive)
        remaining = symbols_to_prefix & rewritten_definitions
        if remaining:
            raise RuntimeError(
                "Archive still exposes unprefixed BoringSSL symbols: "
                + ", ".join(sorted(remaining)[:10])
            )

        missing_prefixed = {
            f"{args.prefix}_{symbol}" for symbol in CRITICAL_SYMBOLS
        } - rewritten_definitions
        if missing_prefixed:
            raise RuntimeError(
                "Archive is missing expected prefixed BoringSSL symbols: "
                + ", ".join(sorted(missing_prefixed))
            )

        os.replace(temporary_archive, args.output)

    print(
        f"Prefixed {len(symbols_to_prefix)} BoringSSL symbols "
        f"in {args.output}"
    )


if __name__ == "__main__":
    main()
