import base64
import io
import struct
import numpy as np
from PIL import Image
from pypdf import PdfReader, PdfWriter
import segno
import soundfile as sf
from . import config, payload

ZW_ZERO = "\u200b"
ZW_ONE = "\u2060"
PREFIX_BYTES = 4  # 32-bit length prefix for bit-stream carriers


def _bytes_to_bits(data: bytes):
    for byte in data:
        for shift in range(7, -1, -1):
            yield (byte >> shift) & 1


def _bits_to_bytes(bits) -> bytes:
    out = bytearray()
    acc = 0
    count = 0
    for bit in bits:
        acc = (acc << 1) | (bit & 1)
        count += 1
        if count == 8:
            out.append(acc)
            acc = 0
            count = 0
    return bytes(out)


def _lsb_embed(values: np.ndarray, data: bytes) -> np.ndarray:
    framed = struct.pack(">I", len(data)) + data
    bits = list(_bytes_to_bits(framed))
    if len(bits) > values.size:
        raise ValueError("Data exceeds available bit capacity")
    flat = values.reshape(-1).copy()
    dtype = flat.dtype
    for i, bit in enumerate(bits):
        updated = (int(flat[i]) & ~1) | int(bit)
        flat[i] = np.array(updated, dtype=dtype).item()
    return flat.reshape(values.shape)


def _lsb_extract(values: np.ndarray) -> bytes:
    flat = values.reshape(-1)
    if flat.size < PREFIX_BYTES * 8:
        raise ValueError("Insufficient bits for length prefix")
    len_bits = [int(flat[i]) & 1 for i in range(PREFIX_BYTES * 8)]
    msg_len = struct.unpack(">I", _bits_to_bytes(len_bits))[0]
    total_bits = (PREFIX_BYTES + msg_len) * 8
    if msg_len == 0 or total_bits > flat.size:
        raise ValueError("Invalid embedded payload length")
    payload_bits = [int(flat[i]) & 1 for i in range(PREFIX_BYTES * 8, total_bits)]
    return _bits_to_bytes(payload_bits)


def capacity(cover_bytes: bytes, fmt: str) -> int:
    if fmt == "image":
        with Image.open(io.BytesIO(cover_bytes)) as img:
            if img.mode in ("P", "I", "F"):
                return 0
            w, h = img.size
            return max(0, (w * h * 3) // 8 - PREFIX_BYTES)
    if fmt == "audio":
        samples, _ = sf.read(io.BytesIO(cover_bytes), dtype="int16")
        return max(0, samples.size // 8 - PREFIX_BYTES)
    if fmt in ("text", "pdf"):
        return 10_000_000
    if fmt == "qr":
        return 52
    raise ValueError(f"Unknown format: {fmt}")


def _hide_carrier(cover_bytes: bytes, envelope: bytes, fmt: str) -> bytes:
    if fmt == "image":
        with Image.open(io.BytesIO(cover_bytes)) as img:
            if img.mode in ("P", "I", "F"):
                raise ValueError("Unsupported image mode")
            rgba = img.convert("RGBA")
            arr = np.array(rgba, dtype=np.uint8)
            # Modify R, G, B only; leave alpha channel (index 3) untouched
            rgb = arr[:, :, :3]
            arr[:, :, :3] = _lsb_embed(rgb, envelope)
            out = io.BytesIO()
            Image.fromarray(arr, mode="RGBA").save(out, format="PNG")
            return out.getvalue()

    if fmt == "audio":
        samples, sample_rate = sf.read(io.BytesIO(cover_bytes), dtype="int16")
        embedded = _lsb_embed(samples, envelope)
        out = io.BytesIO()
        sf.write(out, embedded, sample_rate, format="WAV", subtype="PCM_16")
        return out.getvalue()

    if fmt == "text":
        base = cover_bytes.decode("utf-8")
        zw = "".join(ZW_ONE if b else ZW_ZERO for b in _bytes_to_bits(envelope))
        return (base + zw).encode("utf-8")

    if fmt == "pdf":
        reader = PdfReader(io.BytesIO(cover_bytes))
        writer = PdfWriter()
        writer.append(reader)
        writer.add_attachment("deaddrop.bin", envelope)
        out = io.BytesIO()
        writer.write(out)
        return out.getvalue()

    if fmt == "qr":
        qr = segno.make(base64.b64encode(envelope).decode("ascii"), error="H")
        out = io.BytesIO()
        qr.save(out, kind="png", scale=6)
        return out.getvalue()

    raise ValueError(f"Unknown format: {fmt}")


def _reveal_carrier(stego_bytes: bytes, fmt: str) -> bytes:
    if fmt == "image":
        if not stego_bytes.startswith((b"\x89PNG\r\n\x1a\n", b"BM")):
            raise ValueError("Not a PNG or BMP image")
        with Image.open(io.BytesIO(stego_bytes)) as img:
            arr = np.array(img.convert("RGBA"), dtype=np.uint8)
            return _lsb_extract(arr[:, :, :3])

    if fmt == "audio":
        if not stego_bytes.startswith(b"RIFF"):
            raise ValueError("Not a WAV audio file")
        samples, _ = sf.read(io.BytesIO(stego_bytes), dtype="int16")
        return _lsb_extract(samples)

    if fmt == "text":
        text = stego_bytes.decode("utf-8", errors="ignore")
        bits = [1 if ch == ZW_ONE else 0 for ch in text if ch in (ZW_ZERO, ZW_ONE)]
        if not bits:
            raise ValueError("No zero-width bits found")
        return _bits_to_bytes(bits)

    if fmt == "pdf":
        if not stego_bytes.startswith(b"%PDF-"):
            raise ValueError("Not a PDF file")
        reader = PdfReader(io.BytesIO(stego_bytes))
        attachments = getattr(reader, "attachments", {}) or {}
        if "deaddrop.bin" in attachments:
            entry = attachments["deaddrop.bin"]
            if isinstance(entry, list) and entry:
                return bytes(entry[0])
            if isinstance(entry, (bytes, bytearray)):
                return bytes(entry)
        raise ValueError("No DeadDrop attachment found")

    if fmt == "qr":
        raise ValueError("Use image carrier or decode QR matrix to raw bytes")

    raise ValueError(f"Unknown format: {fmt}")


def hide(
    cover_bytes: bytes,
    secret: bytes,
    fmt: str,
    passphrase: str | None = None,
    compress: bool = False,
    cipher_id: int = config.CIPHER_CHACHA20,
    high_strength: bool = False,
) -> bytes:
    if fmt not in config.FORMATS:
        raise ValueError(f"Unsupported format: {fmt}")
    envelope = payload.pack_envelope(
        secret,
        passphrase=passphrase,
        compress=compress,
        cipher_id=cipher_id,
        high_strength=high_strength,
    )
    max_cap = capacity(cover_bytes, fmt)
    if len(envelope) > max_cap:
        raise ValueError(f"Envelope ({len(envelope)}B) exceeds {fmt} capacity ({max_cap}B)")
    return _hide_carrier(cover_bytes, envelope, fmt)


def reveal(stego_bytes: bytes, fmt: str | None = None, passphrase: str | None = None) -> bytes:
    candidates = (fmt,) if fmt else config.FORMATS
    for candidate in candidates:
        try:
            raw_envelope = _reveal_carrier(stego_bytes, candidate)
            return payload.unpack_envelope(raw_envelope, passphrase=passphrase)
        except Exception:
            continue
    raise ValueError("No valid DeadDrop envelope found or invalid passphrase")