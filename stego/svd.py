"""
StegoSmart AI - M9: SVD-Based Steganography Module
Domain: Transform / matrix decomposition

Singular Value Decomposition (A = U * S * V^T) decomposes 4x4 image blocks into
orthogonal basis matrices U, V and singular values S = diag(s_1, s_2, s_3, s_4).
The largest singular value s_1 represents the primary algebraic energy of the block.
Embedding quantizes s_1 using Quantization Index Modulation (QIM):
  k = round(s_1 / delta)
  If (k mod 2) != bit: adjust k by ±1
  s_1' = k * delta
Reconstructing the block via A' = U * S' * V^T provides high geometric stability
and resistance to spatial noise attacks.
"""

import os
import numpy as np
from PIL import Image
from typing import Tuple, Dict, Any, Optional

from security.encryption import (
    pack_payload, unpack_payload, METHOD_SVD, FramingError, DecryptionError
)

BLOCK_SIZE = 4
SVD_DELTA = 16.0  # Quantization step size for singular values


class SVDSteganography:
    """Singular Value Decomposition (SVD) Steganography Engine (M9)."""

    METHOD_NAME = "SVD-Based Steganography"
    METHOD_CODE = "svd"
    METHOD_ID = METHOD_SVD
    METHOD_NUM = "M9"
    CATEGORY = "Transform / matrix decomposition"
    DESCRIPTION = "4x4 Block Singular Value Decomposition QIM on primary singular values for algebraic stability."

    @staticmethod
    def calculate_capacity(width: int, height: int, channels: int = 3) -> Dict[str, Any]:
        """
        Calculate capacity for SVD embedding.
        Each 4x4 block across 3 color channels embeds 1 bit per channel (3 bits per block).
        """
        usable_channels = min(channels, 3)
        num_blocks_y = height // BLOCK_SIZE
        num_blocks_x = width // BLOCK_SIZE
        total_blocks = num_blocks_y * num_blocks_x
        total_bits = total_blocks * usable_channels
        total_raw_bytes = total_bits // 8
        usable_payload_bytes = max(0, total_raw_bytes - 64)

        return {
            "total_bits": total_bits,
            "total_raw_bytes": total_raw_bytes,
            "usable_payload_bytes": usable_payload_bytes,
            "bits_per_pixel": round(total_bits / (width * height), 4),
            "supported_formats": ["PNG", "BMP"]
        }

    @classmethod
    def embed(cls, image_path: str, message: bytes, output_path: str, password: Optional[str] = None) -> Dict[str, Any]:
        """Embed binary payload into cover image using 4x4 block SVD QIM."""
        with Image.open(image_path) as img:
            img = img.convert("RGB")
            orig_w, orig_h = img.size
            crop_w = orig_w - (orig_w % BLOCK_SIZE)
            crop_h = orig_h - (orig_h % BLOCK_SIZE)
            if (crop_w, crop_h) != (orig_w, orig_h):
                img = img.crop((0, 0, crop_w, crop_h))
            width, height = img.size
            img_arr = np.array(img, dtype=np.uint8)

        capacity = cls.calculate_capacity(width, height, 3)
        packed_payload = pack_payload(message, cls.METHOD_ID, password)
        required_bytes = len(packed_payload)

        if required_bytes > capacity["total_raw_bytes"]:
            raise ValueError(
                f"Payload size ({required_bytes} bytes) exceeds SVD capacity ({capacity['total_raw_bytes']} bytes)."
            )

        payload_bits = np.unpackbits(np.frombuffer(packed_payload, dtype=np.uint8))
        total_bits = len(payload_bits)

        stego_arr = img_arr.copy().astype(np.float64)
        bit_idx = 0
        delta = SVD_DELTA

        num_blocks_y = height // BLOCK_SIZE
        num_blocks_x = width // BLOCK_SIZE

        for by in range(num_blocks_y):
            for bx in range(num_blocks_x):
                r0 = by * BLOCK_SIZE
                r1 = r0 + BLOCK_SIZE
                c0 = bx * BLOCK_SIZE
                c1 = c0 + BLOCK_SIZE

                for ch in range(3):
                    if bit_idx >= total_bits:
                        break

                    target_bit = int(payload_bits[bit_idx])
                    block = stego_arr[r0:r1, c0:c1, ch]

                    U, S, Vt = np.linalg.svd(block)
                    s1 = S[0]
                    k = int(np.round(s1 / delta))

                    if (k % 2) != target_bit:
                        if s1 >= k * delta:
                            k += 1
                        else:
                            k -= 1

                    S_new = S.copy()
                    S_new[0] = k * delta
                    rec_block = U @ np.diag(S_new) @ Vt
                    stego_arr[r0:r1, c0:c1, ch] = rec_block
                    bit_idx += 1

                if bit_idx >= total_bits:
                    break
            if bit_idx >= total_bits:
                break

        stego_final = np.clip(np.round(stego_arr), 0, 255).astype(np.uint8)
        stego_img = Image.fromarray(stego_final, mode="RGB")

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
        """Extract hidden payload from SVD stego image."""
        with Image.open(image_path) as img:
            img = img.convert("RGB")
            orig_w, orig_h = img.size
            crop_w = orig_w - (orig_w % BLOCK_SIZE)
            crop_h = orig_h - (orig_h % BLOCK_SIZE)
            if (crop_w, crop_h) != (orig_w, orig_h):
                img = img.crop((0, 0, crop_w, crop_h))
            width, height = img.size
            img_arr = np.array(img, dtype=np.float64)

        delta = SVD_DELTA
        num_blocks_y = height // BLOCK_SIZE
        num_blocks_x = width // BLOCK_SIZE

        extracted_bits = []
        # Extract bits block by block
        for by in range(num_blocks_y):
            for bx in range(num_blocks_x):
                r0 = by * BLOCK_SIZE
                r1 = r0 + BLOCK_SIZE
                c0 = bx * BLOCK_SIZE
                c1 = c0 + BLOCK_SIZE

                for ch in range(3):
                    block = img_arr[r0:r1, c0:c1, ch]
                    _, S, _ = np.linalg.svd(block)
                    k = int(np.round(S[0] / delta))
                    extracted_bits.append(k % 2)

                # Check header condition (112 bits)
                if len(extracted_bits) >= 112 and (len(extracted_bits) % 8 == 0):
                    raw_sample = np.packbits(np.array(extracted_bits[:112], dtype=np.uint8)).tobytes()
                    if raw_sample.startswith(b"SSAI"):
                        is_encrypted = bool(raw_sample[5] & 0x01)
                        payload_len = int.from_bytes(raw_sample[6:10], byteorder="big")
                        overhead = 10 + (28 if is_encrypted else 0) + 4
                        total_needed_bits = (overhead + payload_len) * 8
                        if len(extracted_bits) >= total_needed_bits:
                            break
            if len(extracted_bits) >= 112 and (len(extracted_bits) % 8 == 0):
                raw_sample = np.packbits(np.array(extracted_bits[:112], dtype=np.uint8)).tobytes()
                if raw_sample.startswith(b"SSAI"):
                    is_encrypted = bool(raw_sample[5] & 0x01)
                    payload_len = int.from_bytes(raw_sample[6:10], byteorder="big")
                    overhead = 10 + (28 if is_encrypted else 0) + 4
                    total_needed_bits = (overhead + payload_len) * 8
                    if len(extracted_bits) >= total_needed_bits:
                        break

        if len(extracted_bits) < 112:
            raise FramingError("Image does not contain enough SVD blocks for header.")

        raw_bits = np.array(extracted_bits, dtype=np.uint8)
        header_bytes = np.packbits(raw_bits[:112]).tobytes()
        if not header_bytes.startswith(b"SSAI"):
            raise FramingError("No SSAI steganographic signature detected in SVD.")

        is_encrypted = bool(header_bytes[5] & 0x01)
        payload_len = int.from_bytes(header_bytes[6:10], byteorder="big")
        overhead = 10 + (28 if is_encrypted else 0) + 4
        total_needed_bits = (overhead + payload_len) * 8

        if len(extracted_bits) < total_needed_bits:
            raise FramingError("Extracted SVD bitstream is shorter than declared payload.")

        raw_packed = np.packbits(raw_bits[:total_needed_bits]).tobytes()
        message, meta = unpack_payload(raw_packed, password)
        meta["dimensions"] = f"{width}x{height}"
        return message, meta
