"""
Unit tests for Adaptive Edge/Texture-Guided Steganography.
"""

import os
import pytest
from stego.adaptive import AdaptiveSteganography
from security.encryption import DecryptionError

SAMPLE_IMG = os.path.join(os.path.dirname(__file__), "..", "uploads", "samples", "sample_natural_texture.png")
OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "..", "outputs", "test_runs")
os.makedirs(OUTPUT_DIR, exist_ok=True)


def test_adaptive_capacity():
    cap = AdaptiveSteganography.calculate_capacity(512, 512, 3)
    total_pixels = 512 * 512 * 3
    assert cap["total_bits"] == int(total_pixels * 0.50)
    assert cap["usable_payload_bytes"] > 40_000


def test_adaptive_embed_and_extract_unencrypted():
    output_stego = os.path.join(OUTPUT_DIR, "stego_adaptive_plain.png")
    message = b"Adaptive Gradient-Guided Stego Payload."

    res = AdaptiveSteganography.embed(SAMPLE_IMG, message, output_stego)
    assert res["success"] is True
    assert os.path.exists(output_stego)

    extracted_msg, meta = AdaptiveSteganography.extract(output_stego)
    assert extracted_msg == message
    assert meta["crc_verified"] is True
    assert meta["is_encrypted"] is False


def test_adaptive_embed_and_extract_encrypted():
    output_stego = os.path.join(OUTPUT_DIR, "stego_adaptive_enc.png")
    message = b"Confidential Adaptive Mission Payload"
    password = "AdaptiveKey*998"

    AdaptiveSteganography.embed(SAMPLE_IMG, message, output_stego, password=password)

    extracted_msg, meta = AdaptiveSteganography.extract(output_stego, password=password)
    assert extracted_msg == message
    assert meta["is_encrypted"] is True

    with pytest.raises(DecryptionError):
        AdaptiveSteganography.extract(output_stego, password="BadPassword")
