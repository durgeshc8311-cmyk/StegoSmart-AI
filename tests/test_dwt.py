"""
Unit tests for DWT Steganography.
"""

import os
import pytest
from stego.dwt import DWTSteganography
from security.encryption import DecryptionError

SAMPLE_IMG = os.path.join(os.path.dirname(__file__), "..", "uploads", "samples", "sample_geometric_edges.png")
OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "..", "outputs", "test_runs")
os.makedirs(OUTPUT_DIR, exist_ok=True)


def test_dwt_capacity():
    cap = DWTSteganography.calculate_capacity(512, 512, 3)
    # (256 * 256 * 3) = 196608 bits = 24576 bytes
    assert cap["total_bits"] == 256 * 256 * 3
    assert cap["total_raw_bytes"] == 24576


def test_dwt_embed_and_extract_unencrypted():
    output_stego = os.path.join(OUTPUT_DIR, "stego_dwt_plain.png")
    message = b"Wavelet Haar LH Subband Steganography Verification Message."

    res = DWTSteganography.embed(SAMPLE_IMG, message, output_stego)
    assert res["success"] is True
    assert os.path.exists(output_stego)

    extracted_msg, meta = DWTSteganography.extract(output_stego)
    assert extracted_msg == message
    assert meta["crc_verified"] is True
    assert meta["is_encrypted"] is False


def test_dwt_embed_and_extract_encrypted():
    output_stego = os.path.join(OUTPUT_DIR, "stego_dwt_enc.png")
    message = b"Wavelet Cryptographic Payload AES-256"
    password = "DwtPassword$2026"

    DWTSteganography.embed(SAMPLE_IMG, message, output_stego, password=password)

    extracted_msg, meta = DWTSteganography.extract(output_stego, password=password)
    assert extracted_msg == message
    assert meta["is_encrypted"] is True

    with pytest.raises(DecryptionError):
        DWTSteganography.extract(output_stego, password="FalsePassword")
