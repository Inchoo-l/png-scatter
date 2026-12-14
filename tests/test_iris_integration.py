"""Set OPEN_IRIS_TEST_IMAGE to an anonymized infrared sample to run this test."""

import os
import tempfile
import unittest
from pathlib import Path

from png_scatter.provenance import generate_keys, sign_image, verify_image


@unittest.skipUnless(os.environ.get("OPEN_IRIS_TEST_IMAGE"), "Requires Open-IRIS and a local IR sample")
class IrisIntegrationTest(unittest.TestCase):
    def test_enroll_sign_verify(self):
        sample = Path(os.environ["OPEN_IRIS_TEST_IMAGE"])
        image = Path(__file__).resolve().parents[1] / "examples" / "encoded.png"
        with tempfile.TemporaryDirectory() as directory:
            prefix = Path(directory) / "artist"
            private, public, fingerprint = generate_keys(prefix, b"test", sample, "left")
            signature = prefix.with_suffix(".sig.json")
            sign_image(image, private, b"test", "Demo", signature, sample)
            self.assertEqual(verify_image(image, public, signature), ("Demo", fingerprint))
