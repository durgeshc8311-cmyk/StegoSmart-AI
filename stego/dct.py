"""
StegoSmart AI - DCT (Discrete Cosine Transform) Steganography Module
Embeds binary data into mid-frequency 2D-DCT coefficients of 8x8 image blocks.
Balances visual imperceptibility and robustness against minor numerical rounding.
"""

import os
import numpy as np
from PIL import Image
from scipy.fftpack import dct, idct
from typing import Tuple, Dict, Any, Optional

from security.encryption import pack_payload, unpack_payload, METHOD_DCT, FramingError

DELTA = 28.0  # Quantization step size for mid-frequency QIM
COEFF_POS = (3, 4)  # Mid-frequency coefficient position within 8x8 block


def _dct2(block: np.ndarray) -> np.ndarray:
    """2D Discrete Cosine Transform with orthonormal basis."""
    return dct(dct(block.T, norm="ortho").T, norm="ortho")


def _idct2(block: np.ndarray) -> np.ndarray:
    """2D Inverse Discrete Cosine Transform with orthonormal basis."""
    return idct(idct(block.T, norm="ortho").T, norm="ortho")


class DCTSteganography:
    """DCT Mid-Frequency Coefficient Quantization Steganography."""

    METHOD_NAME = "DCT-Based Steganography"
    METHOD_CODE = "dct"
    METHOD_ID = METHOD_DCT
    METHOD_NUM = "M6"
    CATEGORY = "Transform domain"
    DESCRIPTION = "8x8 Block 2D-DCT mid-frequency coefficient quantization index modulation."

    @staticmethod
    def calculate_capacity(width: int, height: int, channels: int = 3) -> Dict[str, Any]:
        """
        Calculate capacity for DCT embedding.
        Each 8x8 block across 3 color channels holds 1 bit per channel (3 bits per block).
        """
        usable_channels = min(channels, 3)
        num_blocks_y = height // 8
        num_blocks_x = width // 8
        total_blocks = num_blocks_y * num_blocks_x
        total_bits = total_blocks * usable_channels
        total_raw_bytes = total_bits // 8
        usable_payload_bytes = max(0, total_raw_bytes - 64)

        return {
            "total_bits": total_bits,
            "total_raw_bytes": total_raw_bytes,
            "usable_payload_bytes": usable_payload_bytes,
            "total_blocks": total_blocks,
            "block_size": "8x8",
            "supported_formats": ["PNG", "BMP"]
        }

    @classmethod
    def embed(cls, image_path: str, message: bytes, output_path: str, password: Optional[str] = None) -> Dict[str, Any]:
        """
        Embed binary payload into 8x8 block DCT coefficients.
        Saves output as PNG.
        """
        with Image.open(image_path) as img:
            img = img.convert("RGB")
            width, height = img.size
            img_arr = np.array(img, dtype=np.float64)

        capacity = cls.calculate_capacity(width, height, 3)
        packed_payload = pack_payload(message, cls.METHOD_ID, password)
        required_bytes = len(packed_payload)

        if required_bytes > capacity["total_raw_bytes"]:
            raise ValueError(
                f"Payload size ({required_bytes} bytes) exceeds image DCT capacity ({capacity['total_raw_bytes']} bytes)."
            )

        payload_bits = np.unpackbits(np.frombuffer(packed_payload, dtype=np.uint8))
        total_bits = len(payload_bits)

        bit_idx = 0
        blocks_y = height // 8
        blocks_x = width // 8
        cr, cc = COEFF_POS

        stego_arr = img_arr.copy()

        for by in range(blocks_y):
            if bit_idx >= total_bits:
                break
            y_start = by * 8
            y_end = y_start + 8
            for bx in range(blocks_x):
                if bit_idx >= total_bits:
                    break
                x_start = bx * 8
                x_end = x_start + 8

                for ch in range(3):
                    if bit_idx >= total_bits:
                        break
                    block = stego_arr[y_start:y_end, x_start:x_end, ch]
                    d_block = _dct2(block)

                    target_bit = int(payload_bits[bit_idx])
                    coeff_val = d_block[cr, cc]
                    q = int(np.round(coeff_val / DELTA))
                    if (q % 2) != target_bit:
                        q += 1 if (coeff_val - q * DELTA) >= 0 else -1

                    d_block[cr, cc] = q * DELTA
                    recon = _idct2(d_block)
                    stego_arr[y_start:y_end, x_start:x_end, ch] = np.clip(np.round(recon), 0, 255)

                    bit_idx += 1

        final_uint8 = np.clip(stego_arr, 0, 255).astype(np.uint8)
        stego_img = Image.fromarray(final_uint8, mode="RGB")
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
        Extract hidden payload from 8x8 DCT coefficients.
        Returns: (extracted_message_bytes, metadata_dict)
        """
        with Image.open(image_path) as img:
            img = img.convert("RGB")
            width, height = img.size
            img_arr = np.array(img, dtype=np.float64)

        blocks_y = height // 8
        blocks_x = width // 8
        total_blocks = blocks_y * blocks_x
        max_extractable_bits = total_blocks * 3

        if max_extractable_bits < 112:
            raise FramingError("Image does not contain enough DCT blocks for an SSAI header.")

        cr, cc = COEFF_POS
        extracted_bits = []

        # Read enough bits to parse the 14-byte base header (112 bits)
        bit_count = 0
        for by in range(blocks_y):
            y_start, y_end = by * 8, (by + 1) * 8
            for bx in range(blocks_x):
                x_start, x_end = bx * 8, (bx + 1) * 8
                for ch in range(3):
                    block = img_arr[y_start:y_end, x_start:x_end, ch]
                    d_block = _dct2(block)
                    q = int(np.round(d_block[cr, cc] / DELTA))
                    extracted_bits.append(q % 2)
                    bit_count += 1
                    if bit_count >= 112:
                        break
                if bit_count >= 112:
                    break
            if bit_count >= 112:
                break

        header_bytes = np.packbits(np.array(extracted_bits[:112], dtype=np.uint8)).tobytes()
        if not header_bytes.startswith(b"SSAI"):
            raise FramingError("No SSAI signature found in DCT coefficients.")

        is_encrypted = bool(header_bytes[5] & 0x01)
        payload_len = int.from_bytes(header_bytes[6:10], byteorder="big")

        overhead = 10 + (28 if is_encrypted else 0) + 4
        total_packed_bytes = overhead + payload_len
        total_needed_bits = total_packed_bytes * 8

        if total_needed_bits > max_extractable_bits:
            raise FramingError(f"Declared DCT payload ({payload_len} bytes) exceeds available blocks.")

        # Read all needed bits
        extracted_bits = []
        bit_count = 0
        for by in range(blocks_y):
            y_start, y_end = by * 8, (by + 1) * 8
            for bx in range(blocks_x):
                x_start, x_end = bx * 8, (bx + 1) * 8
                for ch in range(3):
                    block = img_arr[y_start:y_end, x_start:x_end, ch]
                    d_block = _dct2(block)
                    q = int(np.round(d_block[cr, cc] / DELTA))
                    extracted_bits.append(q % 2)
                    bit_count += 1
                    if bit_count >= total_needed_bits:
                        break
                if bit_count >= total_needed_bits:
                    break
            if bit_count >= total_needed_bits:
                break

        raw_packed = np.packbits(np.array(extracted_bits[:total_needed_bits], dtype=np.uint8)).tobytes()
        message, meta = unpack_payload(raw_packed, password)
        meta["dimensions"] = f"{width}x{height}"
        return message, meta
