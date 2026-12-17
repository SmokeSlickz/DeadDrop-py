import json
import os
from pathlib import Path
import typer
from . import config, engine

app = typer.Typer(name="deaddrop", help="Multi-carrier steganography with encrypted envelopes.")

CIPHER_MAP = {
    "chacha20": config.CIPHER_CHACHA20,
    "aes256gcm": config.CIPHER_AES256GCM,
}


def _get_passphrase(passphrase: str | None, encrypt: bool, confirm: bool = False) -> str | None:
    if passphrase:
        return passphrase
    env_pw = os.getenv("DEADDROP_PASSPHRASE")
    if env_pw:
        return env_pw
    if encrypt:
        return typer.prompt("Passphrase", hide_input=True, confirmation_prompt=confirm)
    return None


@app.command()
def hide(
    input_file: Path = typer.Option(..., "-i", "--input", exists=True, readable=True),
    output_file: Path = typer.Option(..., "-o", "--output"),
    fmt: str = typer.Option(..., "-f", "--format"),
    message: str | None = typer.Option(None, "-m", "--message"),
    secret_file: Path | None = typer.Option(None, "--secret-file"),
    passphrase: str | None = typer.Option(None, "-k", "--passphrase"),
    encrypt: bool = typer.Option(False, "--encrypt"),
    compress: bool = typer.Option(False, "--compress"),
    cipher: str = typer.Option("chacha20", "--cipher", help="AEAD cipher: chacha20 or aes256gcm"),
    high_strength: bool = typer.Option(
        False,
        "--high-strength",
        help="Use high-memory Argon2id KDF profile (2 GiB)",
    ),
):
    cipher_key = cipher.strip().lower()
    if cipher_key not in CIPHER_MAP:
        raise typer.BadParameter("Cipher must be 'chacha20' or 'aes256gcm'")

    secret = secret_file.read_bytes() if secret_file else (message or "").encode("utf-8")
    pw = _get_passphrase(passphrase, encrypt=encrypt, confirm=encrypt)
    out = engine.hide(
        input_file.read_bytes(),
        secret,
        fmt=fmt,
        passphrase=pw,
        compress=compress,
        cipher_id=CIPHER_MAP[cipher_key],
        high_strength=high_strength,
    )
    output_file.write_bytes(out)
    typer.echo(f"Wrote {len(out)} bytes to {output_file}")


@app.command()
def reveal(
    input_file: Path = typer.Argument(..., exists=True, readable=True),
    fmt: str | None = typer.Option(None, "-f", "--format"),
    passphrase: str | None = typer.Option(None, "-k", "--passphrase"),
    output_file: Path | None = typer.Option(None, "-o", "--output"),
):
    pw = passphrase or os.getenv("DEADDROP_PASSPHRASE")
    try:
        data = engine.reveal(input_file.read_bytes(), fmt=fmt, passphrase=pw)
    except ValueError:
        pw = typer.prompt("Passphrase", hide_input=True)
        data = engine.reveal(input_file.read_bytes(), fmt=fmt, passphrase=pw)

    if output_file:
        output_file.write_bytes(data)
    else:
        typer.echo(data.decode("utf-8", errors="replace"))


@app.command()
def capacity(
    input_file: Path = typer.Option(..., "-i", "--input", exists=True, readable=True),
    fmt: str = typer.Option(..., "-f", "--format"),
    as_json: bool = typer.Option(False, "--json", help="Output capacity as JSON"),
):
    cap_bytes = engine.capacity(input_file.read_bytes(), fmt)
    if as_json:
        typer.echo(
            json.dumps(
                {
                    "file": str(input_file),
                    "format": fmt,
                    "capacity_bytes": cap_bytes,
                }
            )
        )
    else:
        typer.echo(f"{cap_bytes} bytes")


@app.command()
def formats(
    as_json: bool = typer.Option(False, "--json", help="Output supported formats as JSON"),
):
    fmt_list = list(config.FORMATS)
    if as_json:
        typer.echo(json.dumps({"formats": fmt_list}))
    else:
        for name in fmt_list:
            typer.echo(name)