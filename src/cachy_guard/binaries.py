"""Facts about files that cannot be shown to the agent as text.

Only what this code verified itself is described: numbers, hexadecimal digits and fixed words.
No text from the file is repeated, so a file cannot use its description to talk to the agent.
"""

from __future__ import annotations

import hashlib
import zlib

_PNG = b"\x89PNG\r\n\x1a\n"
_PNG_CHUNKS = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"cHRM", b"gAMA", b"iCCP", b"sBIT", b"sRGB", b"cICP", b"mDCV", b"cLLI", b"bKGD", b"hIST", b"pHYs", b"sPLT", b"eXIf", b"tIME", b"acTL", b"fcTL", b"fdAT", b"tEXt", b"zTXt", b"iTXt"}
_PNG_METADATA = {b"tEXt", b"zTXt", b"iTXt", b"eXIf", b"iCCP"}
_KEY, _SUBKEY, _USER_ID, _USER_ATTRIBUTE, _SIGNATURE = 6, 14, 13, 17, 2


def describe(data: bytes) -> str:
    size = f"{len(data)} bytes, sha256 {hashlib.sha256(data).hexdigest()}"
    for check in (_png, _public_keys):
        try:
            if found := check(data):
                return f"{found} ({size})"
        except (IndexError, ValueError):
            pass
    kind = "a program (ELF)" if data.startswith(b"\x7fELF") else "not recognised"
    return f"binary or oversized file, {kind}, its content is not shown ({size})"


def _png(data: bytes) -> str:
    if not data.startswith(_PNG):
        return ""
    at, first, size, seen_idat, metadata = len(_PNG), True, "", False, 0
    while True:
        length = int.from_bytes(data[at:at + 4])
        kind, body = data[at + 4:at + 8], data[at + 8:at + 8 + length]
        crc = data[at + 8 + length:at + 12 + length]
        if len(crc) != 4 or int.from_bytes(crc) != zlib.crc32(kind + body) or first != (kind == b"IHDR"):
            return ""
        if kind not in _PNG_CHUNKS:
            return ""
        seen_idat |= kind == b"IDAT"
        if kind in _PNG_METADATA:
            metadata += length
        if first:
            size = f"{int.from_bytes(body[:4])}x{int.from_bytes(body[4:8])}"
        at, first = at + 12 + length, False
        if kind == b"IEND":
            break
    if not seen_idat or metadata > 65536 or at != len(data):
        return ""
    suffix = f", {metadata} bytes of embedded metadata that are not shown" if metadata else ""
    return f"valid PNG image, {size} pixels, no data after its end{suffix}"


def _public_keys(data: bytes) -> str:
    """Binary OpenPGP file that holds only public key, subkey, user ID, user attribute and signature packets."""
    at, fingerprints, attributes = 0, [], 0
    while at < len(data):
        tag, body, at = _packet(data, at)
        if not fingerprints and tag != _KEY:
            return ""
        if tag == _KEY:
            if body[0] != 4 or len(body) > 0xFFFF:
                return ""
            digest = hashlib.sha1(b"\x99" + len(body).to_bytes(2) + body, usedforsecurity=False)
            fingerprints.append(digest.hexdigest().upper())
        elif tag == _USER_ID:
            if len(body) > 256:
                return ""
            try:
                text = body.decode("utf-8")
            except UnicodeDecodeError:
                return ""
            if any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in text):
                return ""
        elif tag == _USER_ATTRIBUTE:
            if len(body) > 65536:
                return ""
            attributes += 1
        elif tag not in (_SUBKEY, _SIGNATURE):
            return ""
    if not fingerprints:
        return ""
    suffix = f", with {attributes} user attribute(s) that are not shown" if attributes else ""
    return "OpenPGP public key file, no secret key packets, primary key fingerprint " + ", ".join(fingerprints) + suffix


def _packet(data: bytes, at: int) -> tuple[int, bytes, int]:
    head = data[at]
    if not head & 0x80:
        raise ValueError
    at += 1
    if head & 0x40:
        tag, first = head & 0x3F, data[at]
        if first < 192:
            length, at = first, at + 1
        elif first < 224:
            length, at = ((first - 192) << 8) + data[at + 1] + 192, at + 2
        elif first == 255:
            length, at = int.from_bytes(data[at + 1:at + 5]), at + 5
        else:
            raise ValueError
    else:
        tag, width = (head >> 2) & 0x0F, {0: 1, 1: 2, 2: 4}.get(head & 3, 0)
        if not width:
            raise ValueError
        length, at = int.from_bytes(data[at:at + width]), at + width
    if at + length > len(data):
        raise ValueError
    return tag, data[at:at + length], at + length
