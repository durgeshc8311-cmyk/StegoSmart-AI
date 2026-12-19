"""
StegoSmart AI - M2: LSB Matching (LSBM / ±1 Embedding) Steganography Module
Domain: Spatial domain

Unlike LSB Replacement (LSBR) which causes asymmetric Pair-of-Values (PoV) transitions,
LSB Matching (LSBM) checks if the pixel LSB equals the secret bit.
If it differs, it pseudo-randomly increments or decrements the pixel by 1 (±1 embedding).
This avoids PoV equalization, significantly increasing resistance to Chi-Square and RS steganalysis.
Extraction reads bit 0 directly, achieving 100% exact payload recovery.
"""

import os
import numpy as np
from PIL import Image
from typing import Tuple, Dict, Any, Optional

from security.encryption import (
    pack_payload, unpack_payload, METHOD_LSBM, FramingError, DecryptionError
)


class LSBMSteganography:
    """LSB Matching (±1 Embedding) Steganography Engine (M2)."""

    METHOD_NAME = "LSB Matching (LSBM)"
    METHOD_CODE = "lsbm"
    METHOD_ID = METHOD_LSBM
    METHOD_NUM = "M2"
    CATEGORY = "Spatial domain"
    DESCRIPTION = "Spatial ±1 LSB matching that preserves natural histogram Pair-of-Values distributions."

    @staticmethod
    def calculate_capacity(width: int, height: int, channels: int = 3) -> Dict[str, Any]:
        """
        Calculate capacity for LSBM embedding.
        Embeds 1 bit per RGB channel (3 bpp).
        """
        usable_channels = min(channels, 3)
        total_bits = width * height * usable_channels
        total_raw_bytes = total_bits // 8
        usable_payload_bytes = max(0, total_raw_bytes - 64)

        return {
            "total_bits": total_bits,
            "total_raw_bytes": total_raw_bytes,
            "usable_payload_bytes": usable_payload_bytes,
            "bits_per_pixel": usable_channels,
            "supported_formats": ["PNG", "BMP"]
        }

    @classmethod
    def embed(cls, image_path: str, message: bytes, output_path: str, password: Optional[str] = None) -> Dict[str, Any]:
        """
        Embed binary payload into cover image using LSB Matching (±1).
        Saves output as lossless PNG.
        """
        with Image.open(image_path) as img:
            img = img.convert("RGB")
            width, height = img.size
            img_arr = np.array(img, dtype=np.int16)  # Use int16 to prevent overflow during ±1

        capacity = cls.calculate_capacity(width, height, 3)
        packed_payload = pack_payload(message, cls.METHOD_ID, password)
        required_bytes = len(packed_payload)

        if required_bytes > capacity["total_raw_bytes"]:
            raise ValueError(
                f"Payload size ({required_bytes} bytes) exceeds image LSBM capacity ({capacity['total_raw_bytes']} bytes)."
            )

        payload_bits = np.unpackbits(np.frombuffer(packed_payload, dtype=np.uint8))
        total_bits = len(payload_bits)

        flat_pixels = img_arr.reshape(-1)
        target_slice = flat_pixels[:total_bits]

        current_lsb = target_slice & 1
        mismatch_mask = (current_lsb != payload_bits)

        # Deterministic pseudo-random direction choice based on position to avoid bias
        # Using a deterministic hash/pattern for reproducibility
        indices = np.arange(total_bits)
        direction_choice = np.where((indices % 2) == 0, 1, -1)

        # Handle boundary conditions (0 cannot be decremented, 255 cannot be incremented)
        for i in np.where(mismatch_mask)[0]:
            val = target_slice[i]
            if val <= 0:
                target_slice[i] = val + 1
            elif val >= 255:
                target_slice[i] = val - 1
            else:
                step = direction_choice[i]
                target_slice[i] = val + step

        flat_pixels[:total_bits] = target_slice
        stego_arr = np.clip(flat_pixels.reshape((height, width, 3)), 0, 255).astype(np.uint8)
        stego_img = Image.fromarray(stego_arr, mode="RGB")

        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        stego_img.save(output_path, format="PNG")

        payload_rate_bpp = total_bits / (width * height)

        return {
            "success": True,
            "method": cls.METHOD_NAME,
            "method_code": cls.METHOD_CODE,
            "method_num": cls.METHOD_NUM,
            "category": cls.CATEGORY,
            "output_path": output_path,
            "payload_bytes": len(message),
            "packed_bytes": required_bytes,
            "capacity_bytes": capacity["total_raw_bytes"],
            "capacity_usage_percent": round((required_bytes / capacity["total_raw_bytes"]) * 100, 2),
            "payload_rate_bpp": round(payload_rate_bpp, 4)
        }

    @classmethod
    def extract(cls, image_path: str, password: Optional[str] = None) -> Tuple[bytes, Dict[str, Any]]:
        """
        Extract hidden payload from LSBM stego image.
        Because LSBM modifies pixel values to match target LSB, extraction simply reads bit 0.
        """
        with Image.open(image_path) as img:
            img = img.convert("RGB")
            width, height = img.size
            img_arr = np.array(img, dtype=np.uint8)

        flat_pixels = img_arr.reshape(-1)
        total_available_bits = len(flat_pixels)

        if total_available_bits < 112:
            raise FramingError("Image does not contain enough pixels to hold an SSAI header.")

        # Read first 112 bits (14 bytes) for header
        header_bits = flat_pixels[:112] & 1
        header_bytes = np.packbits(header_bits).tobytes()

        if not header_bytes.startswith(b"SSAI"):
            raise FramingError("No SSAI steganographic signature detected in LSBM.")

        is_encrypted = bool(header_bytes[5] & 0x01)
        payload_len = int.from_bytes(header_bytes[6:10], byteorder="big")

        overhead = 10 + (28 if is_encrypted else 0) + 4
        total_packed_bytes = overhead + payload_len
        total_needed_bits = total_packed_bytes * 8

        if total_needed_bits > total_available_bits:
            raise FramingError(
                f"Declared payload length ({payload_len} bytes) exceeds image pixel capacity."
            )

        extracted_bits = flat_pixels[:total_needed_bits] & 1
        raw_packed_payload = np.packbits(extracted_bits).tobytes()

        message, meta = unpack_payload(raw_packed_payload, password)
        meta["dimensions"] = f"{width}x{height}"
        return message, meta
