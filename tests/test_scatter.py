import json
import os
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidTag

from png_scatter.__main__ import decode, write_restored
from png_scatter.provenance import generate_keys, sign_image, verify_image


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class ScatterTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.output = self.root / "restored"

    def test_published_example(self):
        image = EXAMPLES / "encoded.png"
        with self.assertRaises(InvalidTag):
            decode(image, self.output, "wrong")
        self.assertFalse(self.output.exists())
        decode(image, self.output, "png-scatter-demo")
        self.assertEqual(self.output.read_bytes(), b"Hello from PNG Scatter!\n")

    def test_signed_example(self):
        image = EXAMPLES / "encoded.png"
        signature = EXAMPLES / "encoded.png.sig.json"
        key = EXAMPLES / "demo.public.pem"
        author, fingerprint = verify_image(image, key, signature)
        self.assertEqual(author, "PNG Scatter demo")
        self.assertEqual(fingerprint, "5e5c5e72d2e75439810bb2487a9204e65b721ef3fe6ca87069c02cad85bfde1f")
        with self.assertRaisesRegex(ValueError, "Image has changed"):
            verify_image(EXAMPLES / "original.png", key, signature)
        record = json.loads(signature.read_bytes())
        raw = bytearray.fromhex(record["signature"])
        raw[0] ^= 1
        record["signature"] = raw.hex()
        self.output.write_text(json.dumps(record), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "verification failed"):
            verify_image(image, key, self.output)

    @patch("png_scatter.iris_gate.extract_template")
    @patch("png_scatter.iris_gate.check_match")
    def test_local_iris_gate(self, compare, extract):
        image = EXAMPLES / "encoded.png"
        template = {"iris_codes": "sensitive-template", "mask_codes": "mask", "iris_code_version": "v1"}
        extract.return_value.serialize.return_value = template
        private, public, _ = generate_keys(self.root / "test", b"password", Path("enroll.png"), "left")
        self.assertNotIn(b"sensitive-template", private.read_bytes())
        with self.assertRaisesRegex(ValueError, "requires"):
            sign_image(image, private, b"password", "Artist", self.output)
        probe = Path("probe.png")
        with self.assertRaisesRegex(ValueError, "Wrong password"):
            sign_image(image, private, b"wrong", "Artist", self.output, probe)
        compare.assert_not_called()
        compare.side_effect = ValueError("Mismatch")
        with self.assertRaisesRegex(ValueError, "Mismatch"):
            sign_image(image, private, b"password", "Artist", self.output, probe)
        self.assertFalse(self.output.exists())
        compare.side_effect = None
        sign_image(image, private, b"password", "Artist", self.output, probe)
        extract.assert_called_with(probe, "left")
        self.assertEqual(set(json.loads(self.output.read_bytes())), {"format", "author", "sha256", "signature"})
        self.assertEqual(verify_image(image, public, self.output)[0], "Artist")

    def test_streaming_and_no_overwrite(self):
        data = os.urandom(1100000) + b"x" * 4000000
        compressed = zlib.compress(data)
        for invalid in (compressed[:-1], compressed + b"extra"):
            with self.assertRaises(ValueError):
                write_restored(invalid, self.output)
            self.assertFalse(self.output.exists())
        write_restored(compressed, self.output)
        with self.assertRaises(FileExistsError):
            write_restored(zlib.compress(b"replacement"), self.output)
        self.assertEqual(self.output.read_bytes(), data)

    def test_signature_binds_author_image_and_key(self):
        image = self.root / "test.png"
        image.write_bytes((EXAMPLES / "original.png").read_bytes())
        signature = self.root / "test.sig.json"
        private, public, fingerprint = generate_keys(self.root / "artist", b"test")
        sign_image(image, private, b"test", "作者", signature)
        self.assertEqual(verify_image(image, public, signature), ("作者", fingerprint))
        _, other, _ = generate_keys(self.root / "other", b"test")
        with self.assertRaisesRegex(ValueError, "verification failed"):
            verify_image(image, other, signature)
        original_record = signature.read_bytes()
        record = json.loads(original_record)
        record["author"] = "another artist"
        signature.write_text(json.dumps(record), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "verification failed"):
            verify_image(image, public, signature)
        signature.write_bytes(original_record)
        image.write_bytes((EXAMPLES / "encoded.png").read_bytes())
        with self.assertRaisesRegex(ValueError, "Image has changed"):
            verify_image(image, public, signature)

    def test_reject_bad_signature_metadata(self):
        _, public, _ = generate_keys(self.root / "artist", b"test")
        signature = self.root / "bad.json"
        for data in (b'{"author":"a","author":"b"}', b"[" * 4000, b"x" * 65537):
            signature.write_bytes(data)
            with self.assertRaises(ValueError):
                verify_image(EXAMPLES / "original.png", public, signature)
