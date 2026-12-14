"""Sign image files and verify signatures against a trusted public key."""

import hashlib
import hmac
import json
import os
import re
import sys
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import iris_gate


FORMAT = "png-scatter-image-signature-v1"
FIELDS = {"format", "author", "sha256", "signature"}
MAX_METADATA_BYTES = 64 * 1024


def read_metadata(path):
    with path.open("rb") as source:
        data = source.read(MAX_METADATA_BYTES + 1)
    if len(data) > MAX_METADATA_BYTES:
        raise ValueError(f"Key or signature file exceeds 64 KiB: {path}")
    return data


def image_digest(image):
    digest = hashlib.sha256()
    with image.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def signed_bytes(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")


def fingerprint(public_key):
    key_bytes = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(key_bytes).hexdigest()


def generate_keys(prefix, password, iris_path=None, side=None):
    if (iris_path is None) != (side is None):
        raise ValueError("Specify both --iris and --eye to enroll an iris")
    suffix = "pem" if iris_path is None else "iris"
    private_path = prefix.with_name(f"{prefix.name}.private.{suffix}")
    public_path = prefix.with_name(f"{prefix.name}.public.pem")
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    if iris_path is not None:
        private_data = iris_gate.enroll(private_key, password, iris_path, side)
    else:
        private_data = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password),
        )
    public_pem = public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with tempfile.TemporaryDirectory(dir=prefix.parent, prefix=".png-scatter-") as staging:
        staged_private = Path(staging) / "private.pem"
        staged_public = Path(staging) / "public.pem"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(staged_private, flags, 0o600), "wb") as target:
            target.write(private_data)
        staged_public.write_bytes(public_pem)
        private_path.hardlink_to(staged_private)
        try:
            public_path.hardlink_to(staged_public)
        except BaseException:
            private_path.unlink(missing_ok=True)
            raise
    return private_path, public_path, fingerprint(public_key)


def unlock_key(private_path, password, iris_path):
    key_data = read_metadata(private_path)
    if key_data.startswith(iris_gate.MAGIC):
        return iris_gate.unlock(key_data, password, iris_path)
    if iris_path is not None:
        raise ValueError("This PEM key has no iris enrollment; generate a new key with --iris and --eye")
    try:
        private_key = serialization.load_pem_private_key(key_data, password=password)
    except (ValueError, TypeError, UnsupportedAlgorithm) as error:
        raise ValueError("Could not unlock the private key: check the password and key file") from error
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("An Ed25519 private key is required")
    return private_key


def sign_image(image, private_path, password, author, output, iris_path=None):
    author = author.strip()
    if not author:
        raise ValueError("Author name cannot be empty")
    private_key = unlock_key(private_path, password, iris_path)
    record = {"format": FORMAT, "author": author, "sha256": image_digest(image)}
    record["signature"] = private_key.sign(signed_bytes(record)).hex()
    data = (json.dumps(record, indent=2) + "\n").encode("ascii")
    if len(data) > MAX_METADATA_BYTES:
        raise ValueError("Author label is too long for a 64 KiB signature file")
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".png-scatter-") as staging:
        staged = Path(staging) / "signature.json"
        staged.write_bytes(data)
        output.hardlink_to(staged)


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Signature file contains duplicate fields")
    return fields


def read_signature(path):
    try:
        record = json.loads(read_metadata(path).decode("utf-8"), object_pairs_hook=unique_fields)
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as error:
        raise ValueError("Invalid image signature file") from error
    if (
        not isinstance(record, dict)
        or record.keys() != FIELDS
        or not all(isinstance(value, str) for value in record.values())
        or record["format"] != FORMAT
        or not record["author"].strip()
        or not re.fullmatch(r"[0-9a-f]{64}", record["sha256"])
        or not re.fullmatch(r"[0-9a-f]{128}", record["signature"])
    ):
        raise ValueError("Invalid image signature file")
    signature = bytes.fromhex(record.pop("signature"))
    return record, signature


def verify_image(image, public_path, signature_path):
    try:
        public_key = serialization.load_pem_public_key(read_metadata(public_path))
    except (ValueError, UnsupportedAlgorithm) as error:
        raise ValueError("Could not load the Ed25519 public key") from error
    if not isinstance(public_key, Ed25519PublicKey):
        raise ValueError("An Ed25519 public key is required")
    record, signature = read_signature(signature_path)
    try:
        public_key.verify(signature, signed_bytes(record))
    except InvalidSignature as error:
        raise ValueError("Signature verification failed: wrong public key or modified signature file") from error
    if not hmac.compare_digest(record["sha256"], image_digest(image)):
        raise ValueError("Image has changed since it was signed")
    return record["author"], fingerprint(public_key)


def signature_path(image):
    return image.with_name(f"{image.name}.sig.json")


def keygen_command(args, read_password):
    password = read_password("New private key password: ")
    if not password:
        raise ValueError("Enter a private key password")
    if password != read_password("Confirm private key password: "):
        raise ValueError("Passwords do not match")
    private_path, public_path, public_fingerprint = generate_keys(
        args.prefix, password.encode("utf-8"), args.iris, args.eye,
    )
    print(f"Private key (keep secret): {private_path}")
    print(f"Public key (share with verifiers): {public_path}")
    print(f"Public key fingerprint (SHA-256): {public_fingerprint}")


def sign_command(args, read_password):
    output = args.output or signature_path(args.image)
    password = read_password("Private key password: ").encode("utf-8")
    sign_image(args.image, args.key, password, args.author, output, args.iris)
    print(f"Signature saved: {output}")


def verify_command(args, _read_password):
    author, public_fingerprint = verify_image(
        args.image, args.key, args.signature or signature_path(args.image),
    )
    print("Valid signature: the image matches the signed file.")
    label = json.dumps(author, ensure_ascii=False)
    encoding = sys.stdout.encoding or "utf-8"
    print("Signed author label:", label.encode(encoding, "backslashreplace").decode(encoding))
    print(f"Public key fingerprint (SHA-256): {public_fingerprint}")


def add_signature_commands(subparsers):
    keygen = subparsers.add_parser("keygen", help="Create an encrypted Ed25519 private key and a public key")
    keygen.add_argument("prefix", type=Path, help="Path prefix for the key pair, such as artist")
    keygen.add_argument("--iris", type=Path, help="Enroll an infrared eye image locally (experimental)")
    keygen.add_argument("--eye", choices=("left", "right"), help="Eye side for --iris")
    keygen.set_defaults(signature_command=keygen_command)

    sign = subparsers.add_parser("sign", help="Create a detached signature for an image")
    sign.add_argument("image", type=Path)
    sign.add_argument("--key", required=True, type=Path, help="Encrypted private key")
    sign.add_argument("--author", required=True, help="Author label to include in the signed record")
    sign.add_argument("--iris", type=Path, help="Infrared image of the enrolled eye")
    sign.add_argument("-o", "--output", type=Path, help="Signature path (default: <image>.sig.json)")
    sign.set_defaults(signature_command=sign_command)

    verify = subparsers.add_parser("verify", help="Verify an image signature with a trusted public key")
    verify.add_argument("image", type=Path)
    verify.add_argument("--key", required=True, type=Path, help="Trusted public key")
    verify.add_argument("-s", "--signature", type=Path, help="Signature path (default: <image>.sig.json)")
    verify.set_defaults(signature_command=verify_command)
