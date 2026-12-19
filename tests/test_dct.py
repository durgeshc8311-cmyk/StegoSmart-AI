"""
Unit tests for DCT Steganography.
"""

import os
import pytest
from stego.dct import DCTSteganography
from security.encryption import FramingError, DecryptionError

SAMPLE_IMG = os.path.join(os.path.dirname(__file__), "..", "uploads", "samples", "sample_natural_texture.png")
OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "..", "outputs", "test_runs")
os.makedirs(OUTPUT_DIR, exist_ok=True)


def test_dct_capacity():
    cap = DCTSteganography.calculate_capacity(512, 512, 3)
    # (512/8)*(512/8)*3 = 64*64*3 = 12288 bits = 1536 bytes
    assert cap["total_bits"] == 12288
    assert cap["total_raw_bytes"] == 1536
    assert cap["usable_payload_bytes"] == 1536 - 64


def test_dct_embed_and_extract_unencrypted():
    output_stego = os.path.join(OUTPUT_DIR, "stego_dct_plain.png")
    message = b"DCT Transform Domain Embedding Test Payload."

    res = DCTSteganography.embed(SAMPLE_IMG, message, output_stego)
    assert res["success"] is True
    assert os.path.exists(output_stego)

    extracted_msg, meta = DCTSteganography.extract(output_stego)
    assert extracted_msg == message
    assert meta["crc_verified"] is True
    assert meta["is_encrypted"] is False


def test_dct_embed_and_extract_encrypted():
    output_stego = os.path.join(OUTPUT_DIR, "stego_dct_enc.png")
    message = b"Secret DCT Key: XYZ-987"
    password = "DctSecretPass!"

    DCTSteganography.embed(SAMPLE_IMG, message, output_stego, password=password)

    extracted_msg, meta = DCTSteganography.extract(output_stego, password=password)
    assert extracted_msg == message
    assert meta["is_encrypted"] is True

    with pytest.raises(DecryptionError):
        DCTSteganography.extract(output_stego, password="WrongPassword")
