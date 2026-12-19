"""
Unit tests for input and upload validation.
"""

import os
import pytest
from security.validation import validate_image_file, sanitize_filename

SAMPLES_DIR = os.path.join(os.path.dirname(__file__), "..", "uploads", "samples")

def test_sanitize_filename():
    assert sanitize_filename("../../../etc/passwd") == "passwd"
    assert sanitize_filename("..\\..\\windows\\system32\\cmd.exe") == "cmd.exe"
    assert sanitize_filename("image space 123!.png") == "image_space_123_.png"


def test_validate_valid_sample_image():
    valid_path = os.path.join(SAMPLES_DIR, "sample_natural_texture.png")
    is_valid, err, info = validate_image_file(valid_path)
    assert is_valid is True
    assert err == ""
    assert info["format"] == "PNG"
    assert info["is_lossless"] is True
    assert info["width"] == 512
    assert info["height"] == 512


def test_validate_nonexistent_file():
    is_valid, err, info = validate_image_file("non_existent_file.png")
    assert is_valid is False
    assert "does not exist" in err.lower()


def test_validate_fake_extension(tmp_path):
    # Create text file with .png extension
    fake_png = tmp_path / "fake.png"
    fake_png.write_text("This is not a real PNG image content.")

    is_valid, err, info = validate_image_file(str(fake_png))
    assert is_valid is False
    assert "invalid image header" in err.lower()
