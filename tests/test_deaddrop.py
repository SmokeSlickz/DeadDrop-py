import io
import json
import struct
import numpy as np
from PIL import Image
from pypdf import PdfWriter
import pytest
import soundfile as sf
from typer.testing import CliRunner

from deaddrop import cli, config, engine, payload

runner = CliRunner()


def make_png_bytes(width: int = 128, height: int = 128) -> bytes:
    arr = np.random.randint(0, 256, (height, width, 3), dtype=np.uint8)
    buf = io.BytesIO()
    Image.fromarray(arr, mode="RGB").save(buf, format="PNG")
    return buf.getvalue()


def make_wav_bytes(samples_count: int = 22050, sr: int = 22050) -> bytes:
    samples = np.random.randint(-500, 500, (samples_count,), dtype=np.int16)
    buf = io.BytesIO()
    sf.write(buf, samples, sr, format="WAV", subtype="PCM_16")
    return buf.getvalue()


def make_pdf_bytes() -> bytes:
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


@pytest.mark.parametrize("cipher_id", [config.CIPHER_CHACHA20, config.CIPHER_AES256GCM])
def test_envelope_ciphers_compression_and_tamper(cipher_id):
    secret = b"rendezvous-alpha-0600-" * 8
    env = payload.pack_envelope(
        secret,
        passphrase="strong-passphrase",
        compress=True,
        cipher_id=cipher_id,
    )
    assert payload.unpack_envelope(env, passphrase="strong-passphrase") == secret

    with pytest.raises(Exception):
        payload.unpack_envelope(env, passphrase="wrong-passphrase")

    tampered = bytearray(env)
    tampered[-5] ^= 0xFF
    with pytest.raises(ValueError):
        payload.unpack_envelope(bytes(tampered), passphrase="strong-passphrase")


def test_high_strength_profile_in_envelope(monkeypatch):
    fast_high = (2, 16384, 2)
    monkeypatch.setattr(config, "KDF_HIGH", fast_high)

    secret = b"high-strength-secret"
    env = payload.pack_envelope(secret, passphrase="pw", high_strength=True)

    t_cost, m_cost, p_cost = struct.unpack(">BIH", env[7:14])
    assert (t_cost, m_cost, p_cost) == fast_high
    assert payload.unpack_envelope(env, passphrase="pw") == secret


@pytest.mark.parametrize(
    "fmt,make_cover",
    [
        ("image", make_png_bytes),
        ("audio", make_wav_bytes),
        ("text", lambda: b"Plain cover text for steganography.\n"),
        ("pdf", make_pdf_bytes),
    ],
)
def test_carriers_roundtrip_and_autodetect(fmt, make_cover):
    cover = make_cover()
    secret = f"payload-for-{fmt}".encode("utf-8")
    stego = engine.hide(cover, secret, fmt=fmt, passphrase="pw", compress=True)
    recovered = engine.reveal(stego, fmt=None, passphrase="pw")
    assert recovered == secret


def test_image_capacity_limit():
    cover = make_png_bytes(24, 24)
    max_cap = engine.capacity(cover, "image")
    assert max_cap > 0

    with pytest.raises(ValueError, match="exceeds image capacity"):
        engine.hide(cover, b"x" * (max_cap + 50), fmt="image")


def test_lossy_png_to_jpeg_strips_lsb_payload():
    cover = make_png_bytes(128, 128)
    stego_png = engine.hide(cover, b"sensitive-msg", fmt="image", passphrase="pw", compress=True)

    with Image.open(io.BytesIO(stego_png)) as img:
        jpeg_buf = io.BytesIO()
        img.convert("RGB").save(jpeg_buf, format="JPEG", quality=85)
        jpeg_bytes = jpeg_buf.getvalue()

    with pytest.raises(ValueError, match="No valid DeadDrop envelope"):
        engine.reveal(jpeg_bytes, fmt="image", passphrase="pw")


@pytest.mark.parametrize(
    "mode,size,dtype,img_format,expected_err",
    [
        ("P", (32, 32), np.uint8, "PNG", "exceeds image capacity"),
        ("I", (32, 32), np.int32, "TIFF", "exceeds image capacity"),
    ],
)
def test_unsupported_image_modes_rejected(mode, size, dtype, img_format, expected_err):
    arr = np.zeros(size, dtype=dtype)
    img = Image.fromarray(arr).convert(mode)
    buf = io.BytesIO()
    img.save(buf, format=img_format)
    raw = buf.getvalue()

    assert engine.capacity(raw, "image") == 0
    with pytest.raises(ValueError, match=expected_err):
        engine.hide(raw, b"secret", fmt="image")


def test_env_var_passphrase_and_missing_passphrase_fails():
    cover = make_png_bytes(64, 64)
    stego = engine.hide(cover, b"env-secret", fmt="image", passphrase="env-pw")

    with pytest.raises(ValueError, match="No valid DeadDrop envelope"):
        engine.reveal(stego, fmt="image", passphrase=None)


def test_cli_hide_reveal_and_json_commands(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "KDF_HIGH", (2, 16384, 2))

    cover_path = tmp_path / "cover.png"
    stego_path = tmp_path / "stego.png"
    cover_path.write_bytes(make_png_bytes(128, 128))

    res_fmts = runner.invoke(cli.app, ["formats", "--json"])
    assert res_fmts.exit_code == 0, res_fmts.stdout
    fmts_data = json.loads(res_fmts.stdout)
    assert set(config.FORMATS).issubset(set(fmts_data["formats"]))

    res_cap = runner.invoke(cli.app, ["capacity", "-i", str(cover_path), "-f", "image", "--json"])
    assert res_cap.exit_code == 0, res_cap.stdout
    cap_data = json.loads(res_cap.stdout)
    assert cap_data["format"] == "image"
    assert cap_data["capacity_bytes"] > 0

    res_hide = runner.invoke(
        cli.app,
        [
            "hide",
            "-i",
            str(cover_path),
            "-o",
            str(stego_path),
            "-f",
            "image",
            "-m",
            "meet at 06:00",
            "--encrypt",
            "--compress",
            "--cipher",
            "aes256gcm",
            "--high-strength",
            "-k",
            "my-passphrase",
        ],
    )
    assert res_hide.exit_code == 0, res_hide.stdout

    res_reveal = runner.invoke(
        cli.app,
        ["reveal", str(stego_path), "-k", "my-passphrase"],
    )
    assert res_reveal.exit_code == 0, res_reveal.stdout
    assert "meet at 06:00" in res_reveal.stdout


def test_cli_secret_file_and_reveal_output_file(tmp_path):
    cover_path = tmp_path / "cover.png"
    secret_path = tmp_path / "secret.bin"
    stego_path = tmp_path / "stego.png"
    recovered_path = tmp_path / "recovered.bin"

    binary_secret = bytes(range(256)) * 4
    cover_path.write_bytes(make_png_bytes(128, 128))
    secret_path.write_bytes(binary_secret)

    res_hide = runner.invoke(
        cli.app,
        [
            "hide",
            "-i",
            str(cover_path),
            "-o",
            str(stego_path),
            "-f",
            "image",
            "--secret-file",
            str(secret_path),
            "--encrypt",
            "--compress",
            "-k",
            "file-passphrase",
        ],
    )
    assert res_hide.exit_code == 0, res_hide.stdout

    res_reveal = runner.invoke(
        cli.app,
        [
            "reveal",
            str(stego_path),
            "-k",
            "file-passphrase",
            "-o",
            str(recovered_path),
        ],
    )
    assert res_reveal.exit_code == 0, res_reveal.stdout
    assert recovered_path.exists()
    assert recovered_path.read_bytes() == binary_secret