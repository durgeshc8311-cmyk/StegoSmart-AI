"""
StegoSmart AI - Input & Upload Validation Module
Ensures secure handling of user uploads, verifies image integrity, formats, and sizes.
"""

import os
import re
from typing import Tuple, Optional
from PIL import Image

# Allowed extensions and MIME types
ALLOWED_EXTENSIONS = {".png", ".bmp", ".jpg", ".jpeg", ".webp"}
LOSSLESS_EXTENSIONS = {".png", ".bmp"}
MAX_FILE_SIZE_BYTES = 25 * 1024 * 1024  # 25 MB max
MAX_IMAGE_PIXELS = 16_000_000  # 16 Megapixels (e.g., 4000x4000)
MIN_IMAGE_DIMENSION = 32  # 32x32 minimum dimension for transform blocks

# Magic bytes signatures for image formats
MAGIC_NUMBERS = {
    b"\x89PNG\r\n\x1a\n": "PNG",
    b"BM": "BMP",
    b"\xff\xd8\xff": "JPEG",
    b"RIFF": "WEBP"  # Checked further with WEBP chunk
}

class ValidationError(Exception):
    """Raised when an uploaded file or input violates security/format constraints."""
    pass


def sanitize_filename(filename: str) -> str:
    """
    Sanitize filename to prevent directory traversal and invalid characters.
    """
    clean_name = os.path.basename(filename)
    clean_name = re.sub(r"[^a-zA-Z0-9_\-\.]", "_", clean_name)
    if not clean_name or clean_name.startswith("."):
        clean_name = f"upload_{clean_name.lstrip('.')}"
    return clean_name


def validate_image_file(file_path: str) -> Tuple[bool, str, dict]:
    """
    Strict validation of uploaded image file:
    1. File existence and size.
    2. Magic bytes header inspection (never trust extension alone).
    3. PIL Image integrity verification.
    4. Dimension and pixel limit checks.
    5. Returns (is_valid, error_message, info_dict).
    """
    if not os.path.exists(file_path):
        return False, "File does not exist.", {}

    file_size = os.path.getsize(file_path)
    if file_size == 0:
        return False, "Uploaded file is empty (0 bytes).", {}

    if file_size > MAX_FILE_SIZE_BYTES:
        return False, f"File size exceeds maximum allowed limit of {MAX_FILE_SIZE_BYTES // (1024 * 1024)}MB.", {}

    # Check magic bytes
    detected_format = None
    with open(file_path, "rb") as f:
        head = f.read(16)
        for magic, fmt in MAGIC_NUMBERS.items():
            if head.startswith(magic):
                if fmt == "WEBP" and b"WEBP" not in head[8:16]:
                    continue
                detected_format = fmt
                break

    if not detected_format:
        return False, "Invalid image header. File does not match supported image signatures.", {}

    # Verify image with PIL
    try:
        with Image.open(file_path) as img:
            img.verify()
    except Exception as e:
        return False, f"Image file is corrupted or unreadable: {str(e)}", {}

    # Re-open for metadata inspection (verify() closes file)
    try:
        with Image.open(file_path) as img:
            width, height = img.size
            mode = img.mode
            format_name = img.format or detected_format

            if width < MIN_IMAGE_DIMENSION or height < MIN_IMAGE_DIMENSION:
                return False, f"Image dimensions ({width}x{height}) are too small. Minimum dimension is {MIN_IMAGE_DIMENSION}x{MIN_IMAGE_DIMENSION}.", {}

            if width * height > MAX_IMAGE_PIXELS:
                return False, f"Image resolution ({width}x{height}) exceeds maximum allowed pixel count.", {}

            is_lossless = (format_name.upper() in ["PNG", "BMP"])

            info = {
                "filename": os.path.basename(file_path),
                "width": width,
                "height": height,
                "pixels": width * height,
                "mode": mode,
                "format": format_name.upper(),
                "file_size_bytes": file_size,
                "is_lossless": is_lossless,
                "channels": len(mode)
            }
            return True, "", info
    except Exception as e:
        return False, f"Failed reading image metadata: {str(e)}", {}
