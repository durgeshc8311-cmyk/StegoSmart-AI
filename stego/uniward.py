"""
StegoSmart AI - M10: WOW / UNIWARD (S-UNIWARD Style Content-Adaptive) Steganography Module
Category: Content-adaptive embedding

Based on the Spatial UNIWARD (S-UNIWARD) and WOW (Wavelet Obtained Weights) principles:
Embedding distortion is modeled using directional filter banks (horizontal, vertical, diagonal).
The distortion cost rho_ij is inversely proportional to local directional residual energy:
  rho_ij = 1 / (|R_h| + |R_v| + |R_d| + sigma)
Flat, smooth image regions exhibit near-zero residuals and receive massive distortion costs,
while textured, complex foliage and edge areas have high residuals and receive minimal costs.

To enable blind extraction without the original cover image:
Directional residual costs are evaluated on the 6 Most Significant Bits (MSBs: pixel & 0xFC).
Because 1-bit embedding modifies only bit 0, the cost profile and pixel priority ranking
are strictly identical before and after embedding, guaranteeing 100% exact bit extraction.
"""

import os
import numpy as np
from PIL import Image
from scipy.ndimage import correlate
from typing import Tuple, Dict, Any, Optional

from security.encryption import (
    pack_payload, unpack_payload, METHOD_UNIWARD, FramingError, DecryptionError
)

# Directional filter kernels (horizontal, vertical, diagonal)
K_H = np.array([[-1, 2, -1]], dtype=np.float64)
K_V = np.array([[-1], [2], [-1]], dtype=np.float64)
K_D = np.array([[-1, 0, 1], [0, 0, 0], [1, 0, -1]], dtype=np.float64) * 0.5


def _compute_uniward_cost_map(img_rgb: np.ndarray) -> np.ndarray:
    """
    Compute MSB-invariant additive distortion cost map for S-UNIWARD style embedding.
    Lower cost = higher texture/edge complexity = ideal for embedding with minimal detectability.
    """
    # Use 6 MSBs for strict invariance (pixel & 0xFC)
    msb_rgb = (img_rgb & 0xFC).astype(np.float64)
    luminance = 0.299 * msb_rgb[:, :, 0] + 0.587 * msb_rgb[:, :, 1] + 0.114 * msb_rgb[:, :, 2]

    # Directional filter residuals
    res_h = np.abs(correlate(luminance, K_H, mode="nearest"))
    res_v = np.abs(correlate(luminance, K_V, mode="nearest"))
    res_d = np.abs(correlate(luminance, K_D, mode="nearest"))

    total_residual = res_h + res_v + res_d
    # Cost is inversely proportional to residual energy
    sigma = 1.0
    costs_2d = 1.0 / (total_residual + sigma)

    # Replicate across 3 channels
    cost_3d = np.repeat(costs_2d[:, :, np.newaxis], 3, axis=2)
    return cost_3d


class UNIWARDSteganography:
    """WOW / UNIWARD Content-Adaptive Steganography Engine (M10)."""

    METHOD_NAME = "WOW or UNIWARD"
    METHOD_CODE = "uniward"
    METHOD_ALIAS = "wow"
    METHOD_ID = METHOD_UNIWARD
    METHOD_NUM = "M10"
    CATEGORY = "Content-adaptive embedding"
    DESCRIPTION = "Directional filter residual cost model prioritizing high-variance textures for minimal steganalysis detectability."

    CAPACITY_RATIO = 0.50  # Uses top 50% lowest-distortion pixels

    @classmethod
    def calculate_capacity(cls, width: int, height: int, channels: int = 3) -> Dict[str, Any]:
        """
        Calculate usable capacity for WOW/UNIWARD embedding.
        Embeds in top 50% lowest-cost pixel locations to ensure imperceptibility.
        """
        usable_channels = min(channels, 3)
        total_pixels = width * height * usable_channels
        usable_pixels = int(total_pixels * cls.CAPACITY_RATIO)
        total_raw_bytes = usable_pixels // 8
        usable_payload_bytes = max(0, total_raw_bytes - 64)

        return {
            "total_bits": usable_pixels,
            "total_raw_bytes": total_raw_bytes,
            "usable_payload_bytes": usable_payload_bytes,
            "bits_per_pixel": round(usable_pixels / (width * height), 2),
            "supported_formats": ["PNG", "BMP"]
        }

    @classmethod
    def embed(cls, image_path: str, message: bytes, output_path: str, password: Optional[str] = None) -> Dict[str, Any]:
        """Embed binary payload using S-UNIWARD distortion cost-ordered embedding."""
        with Image.open(image_path) as img:
            img = img.convert("RGB")
            width, height = img.size
            img_arr = np.array(img, dtype=np.uint8)

        capacity = cls.calculate_capacity(width, height, 3)
        packed_payload = pack_payload(message, cls.METHOD_ID, password)
        required_bytes = len(packed_payload)

        if required_bytes > capacity["total_raw_bytes"]:
            raise ValueError(
                f"Payload size ({required_bytes} bytes) exceeds WOW/UNIWARD capacity ({capacity['total_raw_bytes']} bytes)."
            )

        payload_bits = np.unpackbits(np.frombuffer(packed_payload, dtype=np.uint8))
        total_bits = len(payload_bits)

        # Compute cost map and stable sort indices (ascending: lowest cost first)
        cost_map = _compute_uniward_cost_map(img_arr)
        sorted_indices = np.argsort(cost_map.flatten(), kind="stable")

        target_indices = sorted_indices[:total_bits]
        flat_pixels = img_arr.flatten()

        # Strict bit 0 assignment guarantees (stego & 0xFC) == (cover & 0xFC)
        # ensuring 100% identical cost map and ranking on blind extraction
        flat_pixels[target_indices] = (flat_pixels[target_indices] & 0xFE) | payload_bits

        stego_arr = flat_pixels.reshape((height, width, 3)).astype(np.uint8)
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
            "capacity_usage_percent": round((required_bytes / max(1, capacity["total_raw_bytes"])) * 100, 2),
            "payload_rate_bpp": round(payload_rate_bpp, 4)
        }

    @classmethod
    def extract(cls, image_path: str, password: Optional[str] = None) -> Tuple[bytes, Dict[str, Any]]:
        """Extract hidden payload from WOW/UNIWARD stego image."""
        with Image.open(image_path) as img:
            img = img.convert("RGB")
            width, height = img.size
            img_arr = np.array(img, dtype=np.uint8)

        cost_map = _compute_uniward_cost_map(img_arr)
        sorted_indices = np.argsort(cost_map.flatten(), kind="stable")
        flat_pixels = img_arr.flatten()

        total_available = len(sorted_indices)
        if total_available < 112:
            raise FramingError("Image does not contain enough pixels for UNIWARD header.")

        # Read first 112 bits for header
        header_indices = sorted_indices[:112]
        header_bits = flat_pixels[header_indices] & 1
        header_bytes = np.packbits(header_bits.astype(np.uint8)).tobytes()

        if not header_bytes.startswith(b"SSAI"):
            raise FramingError("No SSAI steganographic signature detected in WOW/UNIWARD.")

        is_encrypted = bool(header_bytes[5] & 0x01)
        payload_len = int.from_bytes(header_bytes[6:10], byteorder="big")
        overhead = 10 + (28 if is_encrypted else 0) + 4
        total_packed_bytes = overhead + payload_len
        total_needed_bits = total_packed_bytes * 8

        if total_needed_bits > total_available:
            raise FramingError("Declared payload length exceeds available pixels in UNIWARD.")

        payload_indices = sorted_indices[:total_needed_bits]
        extracted_bits = flat_pixels[payload_indices] & 1
        raw_packed = np.packbits(extracted_bits.astype(np.uint8)).tobytes()

        message, meta = unpack_payload(raw_packed, password)
        meta["dimensions"] = f"{width}x{height}"
        return message, meta
