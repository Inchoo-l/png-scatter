"""Optional local Open-IRIS check for signing. This is not a liveness test."""

import hashlib
import json
import math
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from PIL import Image


MAGIC = b"PNG-SCATTER-IRIS-1\n"
MAX_DISTANCE = 0.32


def extract_template(path, side):
    try:
        import iris
        import numpy as np
    except ImportError as error:
        raise ValueError("Install the iris extra with Python 3.11 to use Open-IRIS") from error
    with Image.open(path) as source:
        pixels = np.array(source.convert("L"))
    try:
        result = iris.IRISPipeline()(iris.IRImage(img_data=pixels, image_id="local", eye_side=side))
    except Exception as error:
        raise ValueError("Open-IRIS inference failed; check the model installation and eye image") from error
    if result.get("error") or result.get("iris_template") is None:
        raise ValueError("Open-IRIS could not extract a usable template from the eye image")
    return result["iris_template"]


def check_match(enrolled, probe):
    from iris.io.dataclasses import IrisTemplate
    from iris.nodes.matcher.hamming_distance_matcher import HammingDistanceMatcher

    try:
        reference = IrisTemplate.deserialize(enrolled)
        distance = float(HammingDistanceMatcher().run(reference, probe))
    except Exception as error:
        raise ValueError("Open-IRIS could not compare the templates") from error
    if not math.isfinite(distance) or not 0 <= distance < MAX_DISTANCE:
        raise ValueError("Iris comparison failed")


def cipher(password, salt):
    key = hashlib.scrypt(password, salt=salt, n=2**16, r=8, p=1, maxmem=128 * 1024**2, dklen=32)
    return AESGCM(key)


def enroll(private_key, password, path, side):
    template = extract_template(path, side).serialize()
    record = {
        "side": side,
        "template": {field: template[field] for field in ("iris_codes", "mask_codes", "iris_code_version")},
        "key": private_key.private_bytes_raw().hex(),
    }
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    payload = cipher(password, salt).encrypt(nonce, json.dumps(record).encode("ascii"), MAGIC)
    return MAGIC + salt + nonce + payload


def unlock(data, password, path):
    if path is None:
        raise ValueError("This key requires an infrared eye image via --iris")
    body = data[len(MAGIC):]
    if len(body) < 44:
        raise ValueError("Incomplete iris key file")
    try:
        payload = cipher(password, body[:16]).decrypt(body[16:28], body[28:], MAGIC)
    except InvalidTag as error:
        raise ValueError("Wrong password or modified iris key file") from error
    record = json.loads(payload)
    probe = extract_template(path, record["side"])
    check_match(record["template"], probe)
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(record["key"]))
