"""
StegoSmart AI - DWT (Discrete Wavelet Transform) Steganography Module
Embeds binary data into 2D-DWT high-frequency subband (LH horizontal detail)
using Haar wavelets and Quantization Index Modulation (QIM).
"""

import os
import numpy as np
from PIL import Image
import pywt
from typing import Tuple, Dict, Any, Optional

from security.encryption import pack_payload, unpack_payload, METHOD_DWT, FramingError

WAVELET = "haar"
DELTA = 24.0  # Quantization step size for wavelet detail coefficients


class DWTSteganography:
    """Wavelet Subband Quantization Steganography."""

    METHOD_NAME = "DWT-Based Steganography"
    METHOD_CODE = "dwt"
    METHOD_ID = METHOD_DWT
    METHOD_NUM = "M7"
    CATEGORY = "Transform domain"
    DESCRIPTION = "1-Level 2D Discrete Wavelet Transform LH subband quantization."

    @staticmethod
    def calculate_capacity(width: int, height: int, channels: int = 3) -> Dict[str, Any]:
        """
        Calculate capacity for 1-level 2D DWT embedding.
        Embeds in LH subband coefficients across 3 color channels.
        Subband size is (height // 2, width // 2).
        """
        usable_channels = min(channels, 3)
        sub_h = height // 2
        sub_w = width // 2
        total_coeffs = sub_h * sub_w * usable_channels
        total_raw_bytes = total_coeffs // 8
        usable_payload_bytes = max(0, total_raw_bytes - 64)

        return {
            "total_bits": total_coeffs,
            "total_raw_bytes": total_raw_bytes,
            "usable_payload_bytes": usable_payload_bytes,
            "subband": "LH (Horizontal Detail)",
            "wavelet": WAVELET,
            "supported_formats": ["PNG", "BMP"]
        }

    @classmethod
    def embed(cls, image_path: str, message: bytes, output_path: str, password: Optional[str] = None) -> Dict[str, Any]:
        """
        Embed binary payload into DWT LH subband coefficients.
        Saves output as PNG.
        """
        with Image.open(image_path) as img:
            img = img.convert("RGB")
            width, height = img.size
            # Ensure dimensions are even for clean 1-level DWT
            trim_w = (width // 2) * 2
            trim_h = (height // 2) * 2
            if trim_w != width or trim_h != height:
                img = img.crop((0, 0, trim_w, trim_h))
                width, height = trim_w, trim_h
            img_arr = np.array(img, dtype=np.float64)

        capacity = cls.calculate_capacity(width, height, 3)
        packed_payload = pack_payload(message, cls.METHOD_ID, password)
        required_bytes = len(packed_payload)

        if required_bytes > capacity["total_raw_bytes"]:
            raise ValueError(
                f"Payload size ({required_bytes} bytes) exceeds image DWT capacity ({capacity['total_raw_bytes']} bytes)."
            )

        payload_bits = np.unpackbits(np.frombuffer(packed_payload, dtype=np.uint8))
        total_bits = len(payload_bits)

        sub_h = height // 2
        sub_w = width // 2
        stego_arr = np.zeros_like(img_arr)
        bit_idx = 0

        for ch in range(3):
            coeffs = pywt.dwt2(img_arr[:, :, ch], WAVELET)
            LL, (LH, HL, HH) = coeffs
            LH_mod = LH.copy()

            for r in range(sub_h):
                if bit_idx >= total_bits:
                    break
                for c in range(sub_w):
                    if bit_idx >= total_bits:
                        break
                    target_bit = int(payload_bits[bit_idx])
                    coeff_val = LH[r, c]
                    q = int(np.round(coeff_val / DELTA))
                    if (q % 2) != target_bit:
                        q += 1 if (coeff_val - q * DELTA) >= 0 else -1
                    LH_mod[r, c] = q * DELTA
                    bit_idx += 1

            recon = pywt.idwt2((LL, (LH_mod, HL, HH)), WAVELET)
            stego_arr[:, :, ch] = np.clip(np.round(recon), 0, 255)

        stego_uint8 = stego_arr.astype(np.uint8)
        stego_img = Image.fromarray(stego_uint8, mode="RGB")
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
        Extract hidden payload from DWT LH subband coefficients.
        Returns: (extracted_message_bytes, metadata_dict)
        """
        with Image.open(image_path) as img:
            img = img.convert("RGB")
            width, height = img.size
            trim_w = (width // 2) * 2
            trim_h = (height // 2) * 2
            if trim_w != width or trim_h != height:
                img = img.crop((0, 0, trim_w, trim_h))
                width, height = trim_w, trim_h
            img_arr = np.array(img, dtype=np.float64)

        sub_h = height // 2
        sub_w = width // 2
        total_available_bits = sub_h * sub_w * 3

        if total_available_bits < 112:
            raise FramingError("Image resolution too small to hold DWT SSAI header.")

        # Extract bits channel by channel
        extracted_bits = []
        bit_count = 0
        header_read = False
        total_needed_bits = 112

        for ch in range(3):
            if bit_count >= total_needed_bits:
                break
            coeffs = pywt.dwt2(img_arr[:, :, ch], WAVELET)
            _, (LH, _, _) = coeffs

            for r in range(sub_h):
                if bit_count >= total_needed_bits:
                    break
                for c in range(sub_w):
                    if bit_count >= total_needed_bits:
                        break
                    q = int(np.round(LH[r, c] / DELTA))
                    extracted_bits.append(q % 2)
                    bit_count += 1

                    # Check header once we hit 112 bits
                    if bit_count == 112 and not header_read:
                        header_bytes = np.packbits(np.array(extracted_bits[:112], dtype=np.uint8)).tobytes()
                        if not header_bytes.startswith(b"SSAI"):
                            raise FramingError("No SSAI signature detected in DWT coefficients.")
                        is_encrypted = bool(header_bytes[5] & 0x01)
                        payload_len = int.from_bytes(header_bytes[6:10], byteorder="big")
                        overhead = 10 + (28 if is_encrypted else 0) + 4
                        total_packed_bytes = overhead + payload_len
                        total_needed_bits = total_packed_bytes * 8
                        header_read = True

                        if total_needed_bits > total_available_bits:
                            raise FramingError(f"Declared DWT payload ({payload_len} bytes) exceeds available capacity.")

        raw_packed = np.packbits(np.array(extracted_bits[:total_needed_bits], dtype=np.uint8)).tobytes()
        message, meta = unpack_payload(raw_packed, password)
        meta["dimensions"] = f"{width}x{height}"
        return message, meta
