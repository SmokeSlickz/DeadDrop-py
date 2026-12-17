import os
import struct
import zlib
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from . import config

ENCRYPTED_HEADER_FMT = ">4sBBBBIH16s12s"
ENCRYPTED_HEADER_LEN = struct.calcsize(ENCRYPTED_HEADER_FMT)  # 42 bytes


def derive_key(passphrase: str, salt: bytes, profile: tuple[int, int, int] = config.KDF_DEFAULT) -> bytes:
    time_cost, memory_kib, parallelism = profile
    return hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_kib,
        parallelism=parallelism,
        hash_len=32,
        type=Type.ID,
    )


def pack_envelope(
    data: bytes,
    passphrase: str | None = None,
    compress: bool = False,
    cipher_id: int = config.CIPHER_CHACHA20,
    high_strength: bool = False,
) -> bytes:
    flags = 0
    if compress:
        flags |= config.FLAG_COMPRESSED
        comp = zlib.compressobj(level=6, wbits=-15)
        data = comp.compress(data) + comp.flush()

    if not passphrase:
        header = struct.pack(">4sBBI", config.MAGIC, config.VERSION, flags, len(data))
        body = header + data
        return body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)

    flags |= config.FLAG_ENCRYPTED
    salt = os.urandom(16)
    nonce = os.urandom(12)
    t_cost, m_cost, p_cost = config.KDF_HIGH if high_strength else config.KDF_DEFAULT
    key = derive_key(passphrase, salt, (t_cost, m_cost, p_cost))

    aad = struct.pack(
        ENCRYPTED_HEADER_FMT,
        config.MAGIC,
        config.VERSION,
        flags,
        cipher_id,
        t_cost,
        m_cost,
        p_cost,
        salt,
        nonce,
    )
    aead = ChaCha20Poly1305(key) if cipher_id == config.CIPHER_CHACHA20 else AESGCM(key)
    ciphertext = aead.encrypt(nonce, data, aad)

    framed = aad + struct.pack(">I", len(ciphertext)) + ciphertext
    return framed + struct.pack(">I", zlib.crc32(framed) & 0xFFFFFFFF)


def unpack_envelope(raw: bytes, passphrase: str | None = None) -> bytes:
    if len(raw) < 14:
        raise ValueError("Envelope too short")

    body_without_crc, expected_crc = raw[:-4], struct.unpack(">I", raw[-4:])[0]
    if (zlib.crc32(body_without_crc) & 0xFFFFFFFF) != expected_crc:
        raise ValueError("Envelope CRC32 mismatch")

    magic, version, flags = struct.unpack(">4sBB", raw[:6])
    if magic != config.MAGIC or version != config.VERSION:
        raise ValueError("Invalid header or unsupported version")

    is_encrypted = bool(flags & config.FLAG_ENCRYPTED)
    is_compressed = bool(flags & config.FLAG_COMPRESSED)

    if not is_encrypted:
        body_len = struct.unpack(">I", raw[6:10])[0]
        payload = raw[10 : 10 + body_len]
        if len(payload) != body_len:
            raise ValueError("Truncated plaintext payload")
    else:
        if not passphrase:
            raise ValueError("Passphrase required")
        header_end = ENCRYPTED_HEADER_LEN
        if len(raw) < header_end + 8:
            raise ValueError("Truncated encrypted header")
        _, _, _, cipher_id, t_cost, m_cost, p_cost, salt, nonce = struct.unpack(
            ENCRYPTED_HEADER_FMT, raw[:header_end]
        )
        ct_len = struct.unpack(">I", raw[header_end : header_end + 4])[0]
        ct_start = header_end + 4
        ciphertext = raw[ct_start : ct_start + ct_len]
        if len(ciphertext) != ct_len:
            raise ValueError("Truncated ciphertext")

        key = derive_key(passphrase, salt, (t_cost, m_cost, p_cost))
        aead = ChaCha20Poly1305(key) if cipher_id == config.CIPHER_CHACHA20 else AESGCM(key)
        payload = aead.decrypt(nonce, ciphertext, raw[:header_end])

    if is_compressed:
        decomp = zlib.decompressobj(wbits=-15)
        payload = decomp.decompress(payload) + decomp.flush()

    return payload