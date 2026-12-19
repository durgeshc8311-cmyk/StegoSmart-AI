"""
Unit tests for LSB Steganography.
"""

import os
import pytest
from stego.lsb import LSBSteganography
from security.encryption import FramingError, DecryptionError

SAMPLE_IMG = os.path.join(os.path.dirname(__file__), "..", "uploads", "samples", "sample_smooth_gradient.png")
OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "..", "outputs", "test_runs")
os.makedirs(OUTPUT_DIR, exist_ok=True)


def test_lsb_capacity():
    cap = LSBSteganography.calculate_capacity(512, 512, 3)
    assert cap["total_bits"] == 512 * 512 * 3
    assert cap["usable_payload_bytes"] > 90_000


def test_lsb_embed_and_extract_unencrypted():
    output_stego = os.path.join(OUTPUT_DIR, "stego_lsb_plain.png")
    message = b"Testing LSB plain steganography recovery."

    res = LSBSteganography.embed(SAMPLE_IMG, message, output_stego)
    assert res["success"] is True
    assert os.path.exists(output_stego)

    extracted_msg, meta = LSBSteganography.extract(output_stego)
    assert extracted_msg == message
    assert meta["crc_verified"] is True
    assert meta["is_encrypted"] is False


def test_lsb_embed_and_extract_encrypted():
    output_stego = os.path.join(OUTPUT_DIR, "stego_lsb_enc.png")
    message = b"Classified military coordinate: 34.0522 N, 118.2437 W"
    password = "SuperSafePassword123!"

    LSBSteganography.embed(SAMPLE_IMG, message, output_stego, password=password)

    # Correct password succeeds
    extracted_msg, meta = LSBSteganography.extract(output_stego, password=password)
    assert extracted_msg == message
    assert meta["is_encrypted"] is True

    # Wrong password raises DecryptionError
    with pytest.raises(DecryptionError):
        LSBSteganography.extract(output_stego, password="BadPassword")


def test_lsb_oversized_payload():
    output_stego = os.path.join(OUTPUT_DIR, "stego_lsb_oversized.png")
    # 200 KB message into 512x512 image (which can only hold ~98 KB)
    huge_message = b"A" * (200 * 1024)

    with pytest.raises(ValueError):
        LSBSteganography.embed(SAMPLE_IMG, huge_message, output_stego)
