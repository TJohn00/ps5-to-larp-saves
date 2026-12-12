#!/usr/bin/env python3
"""Convert decrypted PS5 ASAV v1 save containers (GarlicTransfer) to LARP ASAV v2 layout.

Zero required external dependencies (Python 3.9+ stdlib only). If the optional
``cryptography`` package is installed, AES-256-CTR round-trip verification uses it
for faster execution.
"""

from __future__ import annotations

import argparse
import os
import re
import struct
import sys
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional

# Target container layout identifiers
TITLE_ID = "7952987A"
USER_ID = "0009000000000001"
SCID = "00000000-0000-0000-0000-00007952987a"

# ASAV container constants
HDR_SIZE = 0x170
TAG_SIZE = 32
OFF_VERSION = 0x04
OFF_CHECKSUM = 0x160
JOAAT_SEED = 0x4BF672ED
ASAV_FLAG_CRYPT = 0x80
ASAV_FLAG_INTEGRITY = 0x100
SLOT_FLAGS = ASAV_FLAG_CRYPT | ASAV_FLAG_INTEGRITY


@dataclass(frozen=True)
class ContainerParams:
    key: bytes
    counter: bytes
    inner_state: tuple[int, ...]
    outer_state: tuple[int, ...]


# ---------------------------------------------------------------------------
# User-supplied parameter file loader (read-only text parse, never executed)
# ---------------------------------------------------------------------------

def parse_params(text: str) -> ContainerParams:
    def _hex(name: str, expected_len: int) -> bytes:
        m = re.search(rf'{name}\s*=\s*bytes\.fromhex\(\s*"([0-9a-fA-F]+)"\s*\)', text)
        if not m:
            raise ValueError(f"Could not find {name} in parameter file")
        val = bytes.fromhex(m.group(1))
        if len(val) != expected_len:
            raise ValueError(f"{name} has unexpected length {len(val)} (expected {expected_len})")
        return val

    def _words(name: str) -> tuple[int, ...]:
        m = re.search(rf"{name}\s*=\s*\(([^)]+)\)", text, re.S)
        if not m:
            raise ValueError(f"Could not find {name} in parameter file")
        words = [int(w.strip(), 16) for w in m.group(1).split(",") if w.strip()]
        if len(words) != 8:
            raise ValueError(f"{name} has {len(words)} words (expected 8)")
        return tuple(words)

    return ContainerParams(
        key=_hex("SAVE_KEY", 32),
        counter=_hex("INITIAL_COUNTER", 16),
        inner_state=_words("INNER_STATE"),
        outer_state=_words("OUTER_STATE"),
    )


def load_params(params_file: Optional[Path] = None) -> ContainerParams:
    path = params_file
    if path is None:
        env_path = os.environ.get("ASAV_PARAMS_FILE")
        if env_path:
            path = Path(env_path)
    if path is None or not path.is_file():
        raise FileNotFoundError(
            "A local parameter file is required. Pass --params-file PATH or set ASAV_PARAMS_FILE."
        )
    return parse_params(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Pure-Python SHA-256 midstate resume (for the 32-byte ASAV integrity trailer)
# ---------------------------------------------------------------------------

_SHA256_K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)


def _sha256_compress(state: list[int], block: bytes) -> None:
    w = list(struct.unpack(">16I", block))
    for i in range(16, 64):
        w15 = w[i - 15]
        w2 = w[i - 2]
        s0 = ((w15 >> 7) | (w15 << 25)) ^ ((w15 >> 18) | (w15 << 14)) ^ (w15 >> 3)
        s1 = ((w2 >> 17) | (w2 << 15)) ^ ((w2 >> 19) | (w2 << 13)) ^ (w2 >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF)

    a, b, c, d, e, f, g, h = state
    for i in range(64):
        s1 = ((e >> 6) | (e << 26)) ^ ((e >> 11) | (e << 21)) ^ ((e >> 25) | (e << 7))
        ch = (e & f) ^ ((~e & 0xFFFFFFFF) & g)
        t1 = (h + s1 + ch + _SHA256_K[i] + w[i]) & 0xFFFFFFFF
        s0 = ((a >> 2) | (a << 30)) ^ ((a >> 13) | (a << 19)) ^ ((a >> 22) | (a << 10))
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (s0 + maj) & 0xFFFFFFFF
        h = g
        g = f
        f = e
        e = (d + t1) & 0xFFFFFFFF
        d = c
        c = b
        b = a
        a = (t1 + t2) & 0xFFFFFFFF

    state[0] = (state[0] + a) & 0xFFFFFFFF
    state[1] = (state[1] + b) & 0xFFFFFFFF
    state[2] = (state[2] + c) & 0xFFFFFFFF
    state[3] = (state[3] + d) & 0xFFFFFFFF
    state[4] = (state[4] + e) & 0xFFFFFFFF
    state[5] = (state[5] + f) & 0xFFFFFFFF
    state[6] = (state[6] + g) & 0xFFFFFFFF
    state[7] = (state[7] + h) & 0xFFFFFFFF


def sha256_resume(initial_state: Iterable[int], message: bytes, prior_bytes: int = 64) -> bytes:
    """Resume SHA-256 from a precomputed 8-word midstate after ``prior_bytes``."""
    state = list(initial_state)
    total_bits = (prior_bytes + len(message)) * 8
    pad_len = (56 - (len(message) + 1) % 64) % 64
    padded = message + b"\x80" + (b"\x00" * pad_len) + struct.pack(">Q", total_bits)
    mv = memoryview(padded)
    for off in range(0, len(padded), 64):
        _sha256_compress(state, mv[off : off + 64])
    return struct.pack(">8I", *state)


def compute_integrity_tag(params: ContainerParams, covered: bytes) -> bytes:
    inner = sha256_resume(params.inner_state, covered, prior_bytes=64)
    return sha256_resume(params.outer_state, inner, prior_bytes=64)


# ---------------------------------------------------------------------------
# AES-256-CTR (uses cryptography if available, else pure-Python fallback)
# ---------------------------------------------------------------------------

def _aes_ctr_transform(params: ContainerParams, data: bytes) -> bytes:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        c = Cipher(algorithms.AES(params.key), modes.CTR(params.counter)).encryptor()
        return c.update(data) + c.finalize()
    except ImportError:
        return _aes_ctr_pure_python(params.key, params.counter, data)


_AES_SBOX = bytes([
    0x63,0x7C,0x77,0x7B,0xF2,0x6B,0x6F,0xC5,0x30,0x01,0x67,0x2B,0xFE,0xD7,0xAB,0x76,
    0xCA,0x82,0xC9,0x7D,0xFA,0x59,0x47,0xF0,0xAD,0xD4,0xA2,0xAF,0x9C,0xA4,0x72,0xC0,
    0xB7,0xFD,0x93,0x26,0x36,0x3F,0xF7,0xCC,0x34,0xA5,0xE5,0xF1,0x71,0xD8,0x31,0x15,
    0x04,0xC7,0x23,0xC3,0x18,0x96,0x05,0x9A,0x07,0x12,0x80,0xE2,0xEB,0x27,0xB2,0x75,
    0x09,0x83,0x2C,0x1A,0x1B,0x6E,0x5A,0xA0,0x52,0x3B,0xD6,0xB3,0x29,0xE3,0x2F,0x84,
    0x53,0xD1,0x00,0xED,0x20,0xFC,0xB1,0x5B,0x6A,0xCB,0xBE,0x39,0x4A,0x4C,0x58,0xCF,
    0xD0,0xEF,0xAA,0xFB,0x43,0x4D,0x33,0x85,0x45,0xF9,0x02,0x7F,0x50,0x3C,0x9F,0xA8,
    0x51,0xA3,0x40,0x8F,0x92,0x9D,0x38,0xF5,0xBC,0xB6,0xDA,0x21,0x10,0xFF,0xF3,0xD2,
    0xCD,0x0C,0x13,0xEC,0x5F,0x97,0x44,0x17,0xC4,0xA7,0x7E,0x3D,0x64,0x5D,0x19,0x73,
    0x60,0x81,0x4F,0xDC,0x22,0x2A,0x90,0x88,0x46,0xEE,0xB8,0x14,0xDE,0x5E,0x0B,0xDB,
    0xE0,0x32,0x3A,0x0A,0x49,0x06,0x24,0x5C,0xC2,0xD3,0xAC,0x62,0x91,0x95,0xE4,0x79,
    0xE7,0xC8,0x37,0x6D,0x8D,0xD5,0x4E,0xA9,0x6C,0x56,0xF4,0xEA,0x65,0x7A,0xAE,0x08,
    0xBA,0x78,0x25,0x2E,0x1C,0xA6,0xB4,0xC6,0xE8,0xDD,0x74,0x1F,0x4B,0xBD,0x8B,0x8A,
    0x70,0x3E,0xB5,0x66,0x48,0x03,0xF6,0x0E,0x61,0x35,0x57,0xB9,0x86,0xC1,0x1D,0x9E,
    0xE1,0xF8,0x98,0x11,0x69,0xD9,0x8E,0x94,0x9B,0x1E,0x87,0xE9,0xCE,0x55,0x28,0xDF,
    0x8C,0xA1,0x89,0x0D,0xBF,0xE6,0x42,0x68,0x41,0x99,0x2D,0x0F,0xB0,0x54,0xBB,0x16,
])
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40)


def _xtime(x: int) -> int:
    return ((x << 1) ^ 0x1B) & 0xFF if x & 0x80 else (x << 1)


def _aes256_expand_key(key: bytes) -> list[list[int]]:
    w = [list(key[i : i + 4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        t = w[i - 1][:]
        if i % 8 == 0:
            t = [_AES_SBOX[t[1]] ^ _RCON[i // 8 - 1], _AES_SBOX[t[2]], _AES_SBOX[t[3]], _AES_SBOX[t[0]]]
        elif i % 8 == 4:
            t = [_AES_SBOX[x] for x in t]
        w.append([a ^ b for a, b in zip(w[i - 8], t)])
    return [[b for col in w[r * 4 : (r + 1) * 4] for b in col] for r in range(15)]


def _aes256_encrypt_block(block: bytes, rk: list[list[int]]) -> bytes:
    s = [a ^ b for a, b in zip(block, rk[0])]
    sbox = _AES_SBOX
    for r in range(1, 14):
        s = [sbox[x] for x in s]
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        k = rk[r]
        out = [0] * 16
        for c in range(0, 16, 4):
            a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
            t = a0 ^ a1 ^ a2 ^ a3
            out[c] = a0 ^ t ^ _xtime(a0 ^ a1) ^ k[c]
            out[c + 1] = a1 ^ t ^ _xtime(a1 ^ a2) ^ k[c + 1]
            out[c + 2] = a2 ^ t ^ _xtime(a2 ^ a3) ^ k[c + 2]
            out[c + 3] = a3 ^ t ^ _xtime(a3 ^ a0) ^ k[c + 3]
        s = out
    s = [sbox[x] for x in s]
    s = [
        s[0], s[5], s[10], s[15],
        s[4], s[9], s[14], s[3],
        s[8], s[13], s[2], s[7],
        s[12], s[1], s[6], s[11],
    ]
    return bytes(a ^ b for a, b in zip(s, rk[14]))


def _aes_ctr_pure_python(key: bytes, initial_counter: bytes, data: bytes) -> bytes:
    rk = _aes256_expand_key(key)
    ctr = int.from_bytes(initial_counter, "big")
    out = bytearray(len(data))
    for off in range(0, len(data), 16):
        ks = _aes256_encrypt_block(ctr.to_bytes(16, "big"), rk)
        ctr = (ctr + 1) & ((1 << 128) - 1)
        chunk = data[off : off + 16]
        for i, b in enumerate(chunk):
            out[off + i] = b ^ ks[i]
    return bytes(out)


# ---------------------------------------------------------------------------
# Checksums, hashes, LZ4, and container helpers
# ---------------------------------------------------------------------------

def joaat_signed(data: bytes, seed: int = JOAAT_SEED) -> int:
    """Jenkins one-at-a-time hash over signed 8-bit bytes."""
    h = seed & 0xFFFFFFFF
    for b in data:
        sb = b - 256 if b >= 128 else b
        h = (h + sb) & 0xFFFFFFFF
        h = (h + (h << 10)) & 0xFFFFFFFF
        h ^= h >> 6
    h = (h + (h << 3)) & 0xFFFFFFFF
    h ^= h >> 11
    h = (h + (h << 15)) & 0xFFFFFFFF
    return h


def header_checksum(hdr: bytes | bytearray) -> int:
    buf = bytearray(hdr[:HDR_SIZE])
    buf[OFF_CHECKSUM : OFF_CHECKSUM + 4] = b"\x00\x00\x00\x00"
    return joaat_signed(bytes(buf), JOAAT_SEED)


def fnv1a64(text: str) -> int:
    h = 0xCBF29CE484222325
    for b in text.encode("utf-8"):
        h = ((h ^ b) * 0x00000100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def slot_folder(slot_name: str) -> str:
    return f"{slot_name}~{fnv1a64(slot_name):016x}"


def build_manifest(slot_name: str) -> bytes:
    out = bytearray()
    for s in (slot_name, slot_name, "Save Game Data", "Save Game Header"):
        b = s.encode("utf-8")
        out += struct.pack("<I", len(b)) + b
    return bytes(out)


def build_header_file(f0: bytes) -> bytes:
    """Build the 296-byte (0x128) companion metadata header (file '1')."""
    if len(f0) < HDR_SIZE:
        raise ValueError("ASAV container is shorter than header size")
    f1 = bytearray(0x128)
    struct.pack_into("<I", f1, 0x00, 6)
    struct.pack_into("<I", f1, 0x04, len(f0))
    struct.pack_into("<I", f1, 0x08, joaat_signed(f0, 0))
    f1[0x10:0x18] = f0[0x20:0x28]     # timestamp
    f1[0x18:0x1C] = f0[0x154:0x158]   # slot info
    f1[0x1C:0x20] = f0[0x18:0x1C]     # compressed / clear size
    f1[0x20:0x24] = f0[0x1C:0x20]     # decompressed / decoded size
    f1[0x24:0x124] = f0[0x28:0x128]   # UTF-16LE title
    h = 0
    for a, b in ((0x10, 0x18), (0x24, 0x124), (0x18, 0x1C), (0x1C, 0x20), (0x20, 0x24), (0x08, 0x0C)):
        h = joaat_signed(bytes(f1[a:b]), h)
    struct.pack_into("<I", f1, 0x0C, h)
    return bytes(f1)


def unwrap_slayer(raw: bytes) -> bytes:
    """Unwrap SLAYER1 chives.dat wrapper if present."""
    if raw.startswith(b"SLAYER1\x00") and len(raw) >= 24:
        _count, name_len = struct.unpack_from("<II", raw, 8)
        size_off = 16 + name_len
        if size_off + 8 <= len(raw):
            payload_len = struct.unpack_from("<Q", raw, size_off)[0]
            data_off = size_off + 8
            if data_off + payload_len <= len(raw):
                return raw[data_off : data_off + payload_len]
    return raw


def pkcs7_unpad(data: bytes) -> bytes:
    if not data or len(data) % 16 != 0:
        raise ValueError("Invalid PKCS#7 padded length")
    pad = data[-1]
    if not (1 <= pad <= 16) or data[-pad:] != bytes([pad]) * pad:
        raise ValueError("Invalid PKCS#7 padding")
    return data[:-pad]


def lz4_decompress(src: bytes) -> bytes:
    out = bytearray()
    i = 0
    n = len(src)
    while i < n:
        token = src[i]
        i += 1
        lit_len = token >> 4
        if lit_len == 15:
            while i < n:
                b = src[i]
                i += 1
                lit_len += b
                if b != 255:
                    break
        out.extend(src[i : i + lit_len])
        i += lit_len
        if i >= n:
            break
        offset = src[i] | (src[i + 1] << 8)
        i += 2
        if offset == 0 or offset > len(out):
            raise ValueError("Corrupt LZ4 back-reference offset")
        match_len = (token & 0x0F) + 4
        if (token & 0x0F) == 15:
            while i < n:
                b = src[i]
                i += 1
                match_len += b
                if b != 255:
                    break
        pos = len(out) - offset
        for _ in range(match_len):
            out.append(out[pos])
            pos += 1
    return bytes(out)


@dataclass
class AsavHeader:
    version: int
    kind: int
    mode: int
    flags: int
    clear: int
    decoded: int
    timestamp: int
    title: str
    slot: str
    checksum: int
    stored: int
    checksum_ok: bool


def parse_asav_header(raw: bytes) -> AsavHeader:
    if len(raw) < HDR_SIZE or raw[:4] != b"ASAV":
        raise ValueError("Not an ASAV container")
    hdr_size = struct.unpack_from("<I", raw, 0x14)[0]
    if hdr_size != HDR_SIZE:
        raise ValueError(f"Unexpected ASAV header size: 0x{hdr_size:X}")
    version, kind, mode, flags = struct.unpack_from("<4I", raw, 0x04)
    clear, decoded = struct.unpack_from("<2I", raw, 0x18)
    timestamp = struct.unpack_from("<Q", raw, 0x20)[0]
    title = raw[0x28:0x128].decode("utf-16-le", errors="replace").split("\x00", 1)[0]
    slot = raw[0x128:0x160].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    checksum = struct.unpack_from("<I", raw, OFF_CHECKSUM)[0]
    stored = struct.unpack_from("<I", raw, 0x168)[0]
    return AsavHeader(
        version=version,
        kind=kind,
        mode=mode,
        flags=flags,
        clear=clear,
        decoded=decoded,
        timestamp=timestamp,
        title=title,
        slot=slot,
        checksum=checksum,
        stored=stored,
        checksum_ok=(checksum == header_checksum(raw)),
    )


def verify_asav(params: ContainerParams, raw: bytes) -> bytes:
    """Verify checksum, integrity trailer, and payload round-trip; return decoded bytes."""
    hdr = parse_asav_header(raw)
    if not hdr.checksum_ok:
        raise ValueError(f"{hdr.slot}: ASAV header checksum mismatch")
    end = hdr.stored
    if end > len(raw) or end < HDR_SIZE + TAG_SIZE:
        raise ValueError(f"{hdr.slot}: invalid stored length 0x{end:X}")
    expected_tag = raw[end - TAG_SIZE : end]
    actual_tag = compute_integrity_tag(params, raw[: end - TAG_SIZE])
    if actual_tag != expected_tag:
        raise ValueError(f"{hdr.slot}: integrity trailer mismatch")
    ct = raw[HDR_SIZE : end - TAG_SIZE]
    comp = pkcs7_unpad(_aes_ctr_transform(params, ct))
    if HDR_SIZE + len(comp) != hdr.clear:
        raise ValueError(f"{hdr.slot}: clear size mismatch")
    decoded = lz4_decompress(comp)
    if HDR_SIZE + len(decoded) != hdr.decoded:
        raise ValueError(f"{hdr.slot}: decoded size mismatch")
    if not decoded.startswith(b"JSAV"):
        raise ValueError(f"{hdr.slot}: decoded payload is not JSAV")
    return decoded


def convert_asav_v1_to_v2(
    params: ContainerParams, raw: bytes, verify: bool = True
) -> tuple[bytes, AsavHeader]:
    hdr = parse_asav_header(raw)
    if hdr.version != 1:
        raise ValueError(f"{hdr.slot}: expected ASAV version 1, got {hdr.version}")
    if hdr.flags != SLOT_FLAGS:
        raise ValueError(f"{hdr.slot}: expected flags 0x180, got 0x{hdr.flags:X}")
    if not hdr.checksum_ok:
        raise ValueError(f"{hdr.slot}: source header checksum mismatch")

    before_payload = verify_asav(params, raw) if verify else None

    end = hdr.stored
    new_hdr = bytearray(raw[:HDR_SIZE])
    struct.pack_into("<I", new_hdr, OFF_VERSION, 2)
    struct.pack_into("<I", new_hdr, OFF_CHECKSUM, header_checksum(new_hdr))

    covered = bytes(new_hdr) + raw[HDR_SIZE : end - TAG_SIZE]
    f0 = covered + compute_integrity_tag(params, covered)

    if verify:
        after_payload = verify_asav(params, f0)
        if after_payload != before_payload:
            raise RuntimeError(f"{hdr.slot}: decoded payload mismatch after conversion")

    return f0, hdr


# ---------------------------------------------------------------------------
# Input discovery (supports zip archives, directories, or single files)
# ---------------------------------------------------------------------------

def discover_v1_containers(input_path: Path) -> list[tuple[str, bytes]]:
    """Return a list of (source_label, unwrapped_asav_bytes) for all ASAV v1 slot containers."""
    candidates: list[tuple[str, bytes]] = []

    if input_path.is_file() and zipfile.is_zipfile(input_path):
        with zipfile.ZipFile(input_path, "r") as zf:
            for name in sorted(zf.namelist()):
                if name.endswith("/"):
                    continue
                if Path(name).name in ("icon0.png", "keystone", "param.sfo", "chives.json"):
                    continue
                raw = unwrap_slayer(zf.read(name))
                if raw.startswith(b"ASAV"):
                    candidates.append((name, raw))
    elif input_path.is_dir():
        for fp in sorted(input_path.rglob("*")):
            if not fp.is_file():
                continue
            if fp.name in ("icon0.png", "keystone", "param.sfo", "chives.json"):
                continue
            raw = unwrap_slayer(fp.read_bytes())
            if raw.startswith(b"ASAV"):
                candidates.append((str(fp.relative_to(input_path)), raw))
    elif input_path.is_file():
        raw = unwrap_slayer(input_path.read_bytes())
        if raw.startswith(b"ASAV"):
            candidates.append((input_path.name, raw))
    else:
        raise FileNotFoundError(f"Input path not found: {input_path}")

    by_slot: dict[str, tuple[str, bytes]] = {}
    for label, raw in candidates:
        try:
            hdr = parse_asav_header(raw)
        except ValueError:
            continue
        if hdr.version == 1 and hdr.flags == SLOT_FLAGS and hdr.slot:
            if hdr.slot not in by_slot or label.endswith("chives.dat"):
                by_slot[hdr.slot] = (label, raw)

    return [by_slot[k] for k in sorted(by_slot)]


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Convert decrypted PS5 ASAV v1 save containers to LARP ASAV v2 directory layout."
    )
    parser.add_argument(
        "input",
        type=Path,
        help="Input .zip archive, exported directory, or single ASAV/SLAYER1 file",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=Path("7952987A_larp_saves.zip"),
        help="Output .zip path or directory (default: 7952987A_larp_saves.zip)",
    )
    parser.add_argument(
        "--format",
        choices=("auto", "zip", "dir"),
        default="auto",
        help="Output as a .zip archive or unpacked folder (default: auto from --output)",
    )
    parser.add_argument(
        "--slot-version",
        type=int,
        default=1,
        help="Version subfolder number vN inside each slot container (default: 1)",
    )
    parser.add_argument(
        "--params-file",
        type=Path,
        default=None,
        help="Path to local parameter file (or set ASAV_PARAMS_FILE env var)",
    )
    parser.add_argument(
        "--no-verify",
        action="store_true",
        help="Skip round-trip payload verification",
    )
    args = parser.parse_args(argv)

    params = load_params(args.params_file)
    containers = discover_v1_containers(args.input)
    if not containers:
        print(
            "No ASAV v1 slot containers found in input.\n"
            "Pass a directory or zip archive containing chives.dat or raw ASAV v1 files.",
            file=sys.stderr,
        )
        return 1

    out_fmt = args.format
    if out_fmt == "auto":
        out_fmt = "zip" if args.output.suffix.lower() == ".zip" else "dir"

    converted: list[tuple[str, bytes, bytes, bytes]] = []
    for label, raw in containers:
        f0, hdr = convert_asav_v1_to_v2(params, raw, verify=not args.no_verify)
        f1 = build_header_file(f0)
        manifest = build_manifest(hdr.slot)
        ts = datetime.fromtimestamp(hdr.timestamp, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        print(f"  [OK] {hdr.slot:10s} | {hdr.title:32s} | {ts} | {len(f0):7d} bytes ({label})")
        converted.append((hdr.slot, f0, f1, manifest))

    root_rel = Path(TITLE_ID) / "saves" / USER_ID / SCID
    ver_dir = f"v{args.slot_version}"

    if out_fmt == "zip":
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(args.output, "w", compression=zipfile.ZIP_DEFLATED) as ozf:
            for slot, f0, f1, manifest in converted:
                base = (root_rel / slot_folder(slot) / ver_dir).as_posix()
                ozf.writestr(f"{base}/0", f0)
                ozf.writestr(f"{base}/1", f1)
                ozf.writestr(f"{base}/manifest", manifest)
        print(f"\nConverted {len(converted)} container(s) -> {args.output}")
    else:
        for slot, f0, f1, manifest in converted:
            target = args.output / root_rel / slot_folder(slot) / ver_dir
            target.mkdir(parents=True, exist_ok=True)
            (target / "0").write_bytes(f0)
            (target / "1").write_bytes(f1)
            (target / "manifest").write_bytes(manifest)
        print(f"\nConverted {len(converted)} container(s) -> {args.output / TITLE_ID}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
