"""
StegoSmart AI - M5: Optimal Pixel Adjustment Process (OPAP) Steganography Module
Domain: Spatial domain (Chan & Chen algorithm)

OPAP embeds k-bits (k=2) per channel into the least significant bits, then applies
an optimal mathematical pixel adjustment step:
  delta = p' - p
  If delta > 2^(k-1) and p' >= 2^k: p'' = p' - 2^k
  If delta < -2^(k-1) and p' + 2^k <= 255: p'' = p' + 2^k
  Else: p'' = p'

Because the modification is exactly ±2^k, the k LSBs are unchanged:
  (p'' mod 2^k) == (p' mod 2^k)
This guarantees 100% exact blind extraction while reducing Mean Squared Error (MSE)
by approximately 40-50% compared to standard k-bit substitution.
"""

import os
import numpy as np
from PIL import Image
from typing import Tuple, Dict, Any, Optional

from security.encryption import (
    pack_payload, unpack_payload, METHOD_OPAP, FramingError, DecryptionError
)


class OPAPSteganography:
    """Optimal Pixel Adjustment Process (OPAP) Steganography Engine (M5)."""

    METHOD_NAME = "Optimal Pixel Adjustment Process (OPAP)"
    METHOD_CODE = "opap"
    METHOD_ID = METHOD_OPAP
    METHOD_NUM = "M5"
    CATEGORY = "Spatial domain"
    DESCRIPTION = "Spatial domain embedding utilizing mathematical error compensation to minimize pixel distortion."

    K_BITS = 2  # 2 bits embedded per pixel channel

    @classmethod
    def calculate_capacity(cls, width: int, height: int, channels: int = 3) -> Dict[str, Any]:
        """
        Calculate capacity for OPAP embedding.
        Embeds 2 bits per RGB channel (6 bpp).
        """
        usable_channels = min(channels, 3)
        total_pixels = width * height * usable_channels
        total_bits = total_pixels * cls.K_BITS
        total_raw_bytes = total_bits // 8
        usable_payload_bytes = max(0, total_raw_bytes - 64)

        return {
            "total_bits": total_bits,
            "total_raw_bytes": total_raw_bytes,
            "usable_payload_bytes": usable_payload_bytes,
            "bits_per_pixel": round(total_bits / (width * height), 2),
            "supported_formats": ["PNG", "BMP"]
        }

    @classmethod
    def embed(cls, image_path: str, message: bytes, output_path: str, password: Optional[str] = None) -> Dict[str, Any]:
        """Embed binary payload using Chan & Chen OPAP algorithm."""
        with Image.open(image_path) as img:
            img = img.convert("RGB")
            width, height = img.size
            img_arr = np.array(img, dtype=np.uint8)

        capacity = cls.calculate_capacity(width, height, 3)
        packed_payload = pack_payload(message, cls.METHOD_ID, password)
        required_bytes = len(packed_payload)

        if required_bytes > capacity["total_raw_bytes"]:
            raise ValueError(
                f"Payload size ({required_bytes} bytes) exceeds OPAP capacity ({capacity['total_raw_bytes']} bytes)."
            )

        payload_bytes = np.frombuffer(packed_payload, dtype=np.uint8)
        # Decompose each byte into four 2-bit chunks
        c0 = (payload_bytes >> 6) & 3
        c1 = (payload_bytes >> 4) & 3
        c2 = (payload_bytes >> 2) & 3
        c3 = payload_bytes & 3
        chunks_2bit = np.column_stack([c0, c1, c2, c3]).flatten().astype(np.int32)
        total_chunks = len(chunks_2bit)

        flat_pixels = img_arr.flatten().astype(np.int32)

        # Apply OPAP on the targeted pixels
        k = cls.K_BITS
        mask = (1 << k) - 1
        half = 1 << (k - 1)
        full = 1 << k

        p_orig = flat_pixels[:total_chunks]
        p_prime = (p_orig & ~mask) | chunks_2bit
        delta = p_prime - p_orig

        p_opt = np.copy(p_prime)
        cond1 = (delta > half) & (p_prime >= full)
        cond2 = (delta < -half) & (p_prime + full <= 255)

        p_opt[cond1] = p_prime[cond1] - full
        p_opt[cond2] = p_prime[cond2] + full

        flat_pixels[:total_chunks] = np.clip(p_opt, 0, 255)
        stego_arr = flat_pixels.reshape((height, width, 3)).astype(np.uint8)
        stego_img = Image.fromarray(stego_arr, mode="RGB")

        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        stego_img.save(output_path, format="PNG")

        payload_rate_bpp = (total_chunks * k) / (width * height)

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
            "capacity_usage_percent": round((required_bytes / max(1, capacity["total_raw_bytes"])) * 100, 2),
            "payload_rate_bpp": round(payload_rate_bpp, 4)
        }

    @classmethod
    def extract(cls, image_path: str, password: Optional[str] = None) -> Tuple[bytes, Dict[str, Any]]:
        """Extract hidden payload from OPAP stego image."""
        with Image.open(image_path) as img:
            img = img.convert("RGB")
            width, height = img.size
            img_arr = np.array(img, dtype=np.uint8)

        flat_pixels = img_arr.flatten()
        total_pixels = len(flat_pixels)

        # Header requires 14 bytes = 56 2-bit chunks
        if total_pixels < 56:
            raise FramingError("Image does not contain enough pixels for OPAP header.")

        # Read first 56 chunks for header inspection
        header_chunks = (flat_pixels[:56] & 3).reshape((-1, 4))
        header_bytes = (
            (header_chunks[:, 0] << 6) |
            (header_chunks[:, 1] << 4) |
            (header_chunks[:, 2] << 2) |
            header_chunks[:, 3]
        ).astype(np.uint8).tobytes()

        if not header_bytes.startswith(b"SSAI"):
            raise FramingError("No SSAI steganographic signature detected in OPAP.")

        is_encrypted = bool(header_bytes[5] & 0x01)
        payload_len = int.from_bytes(header_bytes[6:10], byteorder="big")
        overhead = 10 + (28 if is_encrypted else 0) + 4
        total_packed_bytes = overhead + payload_len
        total_needed_chunks = total_packed_bytes * 4

        if total_needed_chunks > total_pixels:
            raise FramingError("Declared payload length exceeds available pixels in OPAP.")

        target_chunks = (flat_pixels[:total_needed_chunks] & 3).reshape((-1, 4))
        raw_packed = (
            (target_chunks[:, 0] << 6) |
            (target_chunks[:, 1] << 4) |
            (target_chunks[:, 2] << 2) |
            target_chunks[:, 3]
        ).astype(np.uint8).tobytes()

        message, meta = unpack_payload(raw_packed, password)
        meta["dimensions"] = f"{width}x{height}"
        return message, meta
