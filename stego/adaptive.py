"""
StegoSmart AI - Adaptive Texture/Edge-Guided Steganography Module
Embeds data selectively into complex, high-texture/edge regions where human
visual sensitivity is lowest and statistical steganalysis artifacts are masked.
Uses MSB-invariant spatial gradient ranking for fully deterministic extraction.
"""

import os
import numpy as np
from PIL import Image
from typing import Tuple, Dict, Any, Optional

from security.encryption import (
    pack_payload, unpack_payload, METHOD_EDGE_LSB, METHOD_ADAPTIVE, FramingError
)

class AdaptiveSteganography:
    """
    Edge/Texture-Adaptive Steganography.
    Ranks pixel embedding locations by spatial gradient magnitude computed on the
    6 Most Significant Bits (MSBs: pixel & 0xFC).
    Because LSB embedding strictly modifies only bit 0, the MSB texture map and pixel
    ranking are strictly identical before and after embedding.
    """

    METHOD_NAME = "Adaptive Edge-Based LSB"
    METHOD_CODE = "edge_lsb"
    METHOD_ALIAS = "adaptive"
    METHOD_ID = METHOD_EDGE_LSB
    METHOD_NUM = "M3"
    CATEGORY = "Adaptive spatial"
    DESCRIPTION = "MSB-invariant edge-guided LSB embedding prioritizing high-variance textures."

    @staticmethod
    def _compute_texture_ranking(img_rgb: np.ndarray) -> np.ndarray:
        """
        Compute deterministic pixel priority ranking based on MSB spatial gradient.
        Returns 1D array of flattened channel indices sorted from highest texture to lowest.
        """
        # Mask out 2 LSBs so calculation is strictly invariant to 1-bit steganography
        msb_arr = (img_rgb & 0xFC).astype(np.float64)

        # Compute gradient magnitude for each color channel
        texture_scores = np.zeros_like(msb_arr)
        for ch in range(3):
            gy, gx = np.gradient(msb_arr[:, :, ch])
            texture_scores[:, :, ch] = np.hypot(gx, gy)

        flat_scores = texture_scores.reshape(-1)
        # Stable sort in descending order of texture complexity
        ranked_indices = np.argsort(-flat_scores, kind="stable")
        return ranked_indices

    @classmethod
    def calculate_capacity(cls, width: int, height: int, channels: int = 3) -> Dict[str, Any]:
        """
        Calculate usable capacity for adaptive embedding.
        Adaptive steganography targets the top 50% most textured pixels to avoid
        tampering with smooth/flat areas.
        """
        usable_channels = min(channels, 3)
        total_pixels = width * height * usable_channels
        # High-texture budget: 50% of pixels
        adaptive_budget_bits = int(total_pixels * 0.50)
        total_raw_bytes = adaptive_budget_bits // 8
        usable_payload_bytes = max(0, total_raw_bytes - 64)

        return {
            "total_bits": adaptive_budget_bits,
            "total_raw_bytes": total_raw_bytes,
            "usable_payload_bytes": usable_payload_bytes,
            "adaptive_ratio": 0.50,
            "selection_criterion": "MSB-invariant Sobel/Gradient Texture Ranking",
            "supported_formats": ["PNG", "BMP"]
        }

    @classmethod
    def embed(cls, image_path: str, message: bytes, output_path: str, password: Optional[str] = None) -> Dict[str, Any]:
        """
        Embed binary payload into the highest-texture pixels first.
        Saves output as PNG.
        """
        with Image.open(image_path) as img:
            img = img.convert("RGB")
            width, height = img.size
            img_arr = np.array(img, dtype=np.uint8)

        capacity = cls.calculate_capacity(width, height, 3)
        packed_payload = pack_payload(message, cls.METHOD_ID, password)
        required_bytes = len(packed_payload)

        if required_bytes > capacity["total_raw_bytes"]:
            raise ValueError(
                f"Payload size ({required_bytes} bytes) exceeds adaptive texture capacity ({capacity['total_raw_bytes']} bytes)."
            )

        payload_bits = np.unpackbits(np.frombuffer(packed_payload, dtype=np.uint8))
        total_bits = len(payload_bits)

        # Compute texture ranking
        ranked_indices = cls._compute_texture_ranking(img_arr)

        flat_pixels = img_arr.reshape(-1).copy()

        # Embed into top ranked texture indices
        for i in range(total_bits):
            idx = ranked_indices[i]
            flat_pixels[idx] = (flat_pixels[idx] & 0xFE) | int(payload_bits[i])

        stego_arr = flat_pixels.reshape((height, width, 3))
        stego_img = Image.fromarray(stego_arr, mode="RGB")
        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        stego_img.save(output_path, format="PNG")

        return {
            "success": True,
            "method": cls.METHOD_NAME,
            "method_code": cls.METHOD_CODE,
            "output_path": output_path,
            "payload_bytes": len(message),
            "packed_bytes": required_bytes,
            "capacity_bytes": capacity["total_raw_bytes"],
            "capacity_usage_percent": round((required_bytes / capacity["total_raw_bytes"]) * 100, 2),
            "payload_rate_bpp": round(total_bits / (width * height), 4)
        }

    @classmethod
    def extract(cls, image_path: str, password: Optional[str] = None) -> Tuple[bytes, Dict[str, Any]]:
        """
        Extract hidden payload from stego image using MSB texture ranking.
        Returns: (extracted_message_bytes, metadata_dict)
        """
        with Image.open(image_path) as img:
            img = img.convert("RGB")
            width, height = img.size
            img_arr = np.array(img, dtype=np.uint8)

        flat_pixels = img_arr.reshape(-1)
        total_available_bits = len(flat_pixels)

        if total_available_bits < 112:
            raise FramingError("Image resolution too small to hold Adaptive SSAI header.")

        # Compute identical texture ranking from stego image
        ranked_indices = cls._compute_texture_ranking(img_arr)

        # Read first 112 bits to parse header
        header_bits = np.array([flat_pixels[ranked_indices[i]] & 1 for i in range(112)], dtype=np.uint8)
        header_bytes = np.packbits(header_bits).tobytes()

        if not header_bytes.startswith(b"SSAI"):
            raise FramingError("No SSAI signature detected in adaptive texture channels.")

        is_encrypted = bool(header_bytes[5] & 0x01)
        payload_len = int.from_bytes(header_bytes[6:10], byteorder="big")

        overhead = 10 + (28 if is_encrypted else 0) + 4
        total_packed_bytes = overhead + payload_len
        total_needed_bits = total_packed_bytes * 8

        if total_needed_bits > len(ranked_indices):
            raise FramingError(f"Declared adaptive payload ({payload_len} bytes) exceeds available pixels.")

        # Read all needed bits
        extracted_bits = np.array([flat_pixels[ranked_indices[i]] & 1 for i in range(total_needed_bits)], dtype=np.uint8)
        raw_packed = np.packbits(extracted_bits).tobytes()

        message, meta = unpack_payload(raw_packed, password)
        meta["dimensions"] = f"{width}x{height}"
        return message, meta
