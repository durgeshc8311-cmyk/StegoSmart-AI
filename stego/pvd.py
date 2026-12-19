"""
StegoSmart AI - M4: Pixel Value Differencing (PVD) Steganography Module
Domain: Spatial domain (Wu & Tsai algorithm)

PVD partitions the image into non-overlapping consecutive pixel pairs.
The difference between the two pixels determines whether the area is smooth or edged.
Edge regions have larger differences and can tolerate larger payload embedding without
human visual perception, while smooth regions use smaller range intervals.
"""

import os
import numpy as np
from PIL import Image
from typing import Tuple, Dict, Any, Optional

from security.encryption import (
    pack_payload, unpack_payload, METHOD_PVD, FramingError, DecryptionError
)

# Standard Wu & Tsai range intervals: (lower_bound, upper_bound, bit_capacity)
PVD_RANGES = [
    (0, 7, 3),      # Range 1: width 8 -> 3 bits
    (8, 15, 3),     # Range 2: width 8 -> 3 bits
    (16, 31, 4),    # Range 3: width 16 -> 4 bits
    (32, 63, 5),    # Range 4: width 32 -> 5 bits
    (64, 127, 6),   # Range 5: width 64 -> 6 bits
    (128, 255, 7),  # Range 6: width 128 -> 7 bits
]


def _get_pvd_range(diff: int) -> Tuple[int, int, int]:
    abs_d = abs(diff)
    for l, u, m in PVD_RANGES:
        if l <= abs_d <= u:
            return l, u, m
    return 128, 255, 7


class PVDSteganography:
    """Pixel Value Differencing (PVD) Steganography Engine (M4)."""

    METHOD_NAME = "Pixel Value Differencing (PVD)"
    METHOD_CODE = "pvd"
    METHOD_ID = METHOD_PVD
    METHOD_NUM = "M4"
    CATEGORY = "Spatial domain"
    DESCRIPTION = "Spatial domain embedding utilizing local pixel pair differences and Human Visual System (HVS) masking."

    @staticmethod
    def calculate_capacity(width: int, height: int, channels: int = 3) -> Dict[str, Any]:
        """
        Calculate conservative capacity for PVD embedding.
        Assumes average of 3 bits per pixel pair (1.5 bpp).
        """
        usable_channels = min(channels, 3)
        total_pixels = width * height * usable_channels
        total_pairs = total_pixels // 2
        # Average 3 bits per pair
        estimated_total_bits = total_pairs * 3
        total_raw_bytes = estimated_total_bits // 8
        usable_payload_bytes = max(0, total_raw_bytes - 64)

        return {
            "total_bits": estimated_total_bits,
            "total_raw_bytes": total_raw_bytes,
            "usable_payload_bytes": usable_payload_bytes,
            "bits_per_pixel": round(estimated_total_bits / (width * height), 2),
            "supported_formats": ["PNG", "BMP"]
        }

    @classmethod
    def embed(cls, image_path: str, message: bytes, output_path: str, password: Optional[str] = None) -> Dict[str, Any]:
        """Embed payload using Wu & Tsai Pixel Value Differencing."""
        with Image.open(image_path) as img:
            img = img.convert("RGB")
            width, height = img.size
            img_arr = np.array(img, dtype=np.int32)

        packed_payload = pack_payload(message, cls.METHOD_ID, password)
        required_bytes = len(packed_payload)

        payload_bits = np.unpackbits(np.frombuffer(packed_payload, dtype=np.uint8))
        total_bits = len(payload_bits)

        flat_pixels = img_arr.flatten()
        n_pairs = len(flat_pixels) // 2

        bit_idx = 0
        pair_idx = 0

        while bit_idx < total_bits and pair_idx < n_pairs:
            p1 = flat_pixels[2 * pair_idx]
            p2 = flat_pixels[2 * pair_idx + 1]
            d = p2 - p1

            l, u, m = _get_pvd_range(d)
            bits_to_take = min(m, total_bits - bit_idx)

            # Get integer value of the bit sequence
            chunk = payload_bits[bit_idx:bit_idx + bits_to_take]
            # Zero-pad if at end
            if len(chunk) < m:
                padded = np.zeros(m, dtype=np.uint8)
                padded[:len(chunk)] = chunk
                chunk = padded

            val = 0
            for b in chunk:
                val = (val << 1) | int(b)

            d_new = (l + val) if d >= 0 else -(l + val)
            p1_new = int(np.round((p1 + p2 - d_new) / 2.0))
            p2_new = p1_new + d_new

            # Boundary shift handling
            if p1_new < 0 or p1_new > 255 or p2_new < 0 or p2_new > 255:
                shift = 0
                if p1_new < 0:
                    shift = -p1_new
                elif p2_new < 0:
                    shift = -p2_new
                elif p1_new > 255:
                    shift = 255 - p1_new
                elif p2_new > 255:
                    shift = 255 - p2_new
                p1_new += shift
                p2_new += shift

            # If still valid within bounds
            if 0 <= p1_new <= 255 and 0 <= p2_new <= 255:
                flat_pixels[2 * pair_idx] = p1_new
                flat_pixels[2 * pair_idx + 1] = p2_new
                bit_idx += bits_to_take
            else:
                # Skip this pair if boundary cannot be satisfied
                pass

            pair_idx += 1

        if bit_idx < total_bits:
            raise ValueError(f"Payload size ({required_bytes} bytes) exceeded available PVD capacity on this image.")

        stego_arr = np.clip(flat_pixels.reshape((height, width, 3)), 0, 255).astype(np.uint8)
        stego_img = Image.fromarray(stego_arr, mode="RGB")

        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        stego_img.save(output_path, format="PNG")

        capacity = cls.calculate_capacity(width, height, 3)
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
            "payload_rate_bpp": round(total_bits / (width * height), 4)
        }

    @classmethod
    def extract(cls, image_path: str, password: Optional[str] = None) -> Tuple[bytes, Dict[str, Any]]:
        """Extract hidden payload from PVD stego image."""
        with Image.open(image_path) as img:
            img = img.convert("RGB")
            width, height = img.size
            img_arr = np.array(img, dtype=np.int32)

        flat_pixels = img_arr.flatten()
        n_pairs = len(flat_pixels) // 2

        # Extract bits from pixel pairs
        extracted_bits = []
        for pair_idx in range(n_pairs):
            p1 = flat_pixels[2 * pair_idx]
            p2 = flat_pixels[2 * pair_idx + 1]
            diff = abs(p2 - p1)
            l, u, m = _get_pvd_range(diff)
            val = diff - l
            if val < 0 or val >= (1 << m):
                # Out of valid range; fallback 0
                val = 0

            # Convert val to m bits
            for shift in range(m - 1, -1, -1):
                extracted_bits.append((val >> shift) & 1)

            # Check if we have extracted enough for header (112 bits = 14 bytes)
            if len(extracted_bits) >= 112 and (len(extracted_bits) % 8 == 0):
                curr_bytes = np.packbits(np.array(extracted_bits[:112], dtype=np.uint8)).tobytes()
                if curr_bytes.startswith(b"SSAI"):
                    is_encrypted = bool(curr_bytes[5] & 0x01)
                    payload_len = int.from_bytes(curr_bytes[6:10], byteorder="big")
                    overhead = 10 + (28 if is_encrypted else 0) + 4
                    total_needed_bits = (overhead + payload_len) * 8
                    if len(extracted_bits) >= total_needed_bits:
                        break

        if len(extracted_bits) < 112:
            raise FramingError("Image does not contain enough data for PVD header.")

        raw_bits = np.array(extracted_bits, dtype=np.uint8)
        header_bytes = np.packbits(raw_bits[:112]).tobytes()
        if not header_bytes.startswith(b"SSAI"):
            raise FramingError("No SSAI steganographic signature detected in PVD.")

        is_encrypted = bool(header_bytes[5] & 0x01)
        payload_len = int.from_bytes(header_bytes[6:10], byteorder="big")
        overhead = 10 + (28 if is_encrypted else 0) + 4
        total_needed_bits = (overhead + payload_len) * 8

        if len(extracted_bits) < total_needed_bits:
            raise FramingError("Extracted PVD bitstream is shorter than declared payload.")

        raw_packed = np.packbits(raw_bits[:total_needed_bits]).tobytes()
        message, meta = unpack_payload(raw_packed, password)
        meta["dimensions"] = f"{width}x{height}"
        return message, meta
