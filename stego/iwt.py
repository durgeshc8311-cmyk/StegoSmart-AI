"""
StegoSmart AI - M8: Integer Wavelet Transform (IWT) Steganography Module
Domain: Transform domain (Haar / Le Gall 5/3 Lifting Scheme)

Unlike floating-point DWT which suffers from quantization and rounding drift when
saving back to integer pixel values, Integer Wavelet Transform (IWT) maps integers
to integers through the lifting scheme:
  Forward:
    d[n] = x[2n+1] - x[2n]
    s[n] = x[2n] + floor(d[n] / 2)
  Inverse:
    x[2n] = s[n] - floor(d[n] / 2)
    x[2n+1] = d[n] + x[2n]

Secret payload bits are embedded directly into the LSBs of the detail subband coefficients
(LH horizontal detail subband), preserving multiresolution transparency with 100% exact bit recovery.
"""

import os
import numpy as np
from PIL import Image
from typing import Tuple, Dict, Any, Optional

from security.encryption import (
    pack_payload, unpack_payload, METHOD_IWT, FramingError, DecryptionError
)


def _iwt2d_forward(channel: np.ndarray) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """2D Integer Wavelet Transform forward step via lifting scheme."""
    h, w = channel.shape
    arr = channel.astype(np.int32)

    # 1. Row transform
    d_row = arr[:, 1::2] - arr[:, 0::2]
    s_row = arr[:, 0::2] + (d_row >> 1)
    row_trans = np.hstack([s_row, d_row])

    # 2. Column transform
    d_col = row_trans[1::2, :] - row_trans[0::2, :]
    s_col = row_trans[0::2, :] + (d_col >> 1)
    col_trans = np.vstack([s_col, d_col])

    half_h, half_w = h // 2, w // 2
    ll = col_trans[:half_h, :half_w]
    hl = col_trans[:half_h, half_w:]
    lh = col_trans[half_h:, :half_w]
    hh = col_trans[half_h:, half_w:]
    return ll, hl, lh, hh


def _iwt2d_inverse(ll: np.ndarray, hl: np.ndarray, lh: np.ndarray, hh: np.ndarray) -> np.ndarray:
    """2D Integer Wavelet Transform inverse step via lifting scheme."""
    col_trans = np.vstack([np.hstack([ll, hl]), np.hstack([lh, hh])])
    half_h = ll.shape[0]

    # Inverse column
    s_col = col_trans[:half_h, :]
    d_col = col_trans[half_h:, :]

    h = half_h * 2
    w = col_trans.shape[1]
    row_trans = np.zeros((h, w), dtype=np.int32)
    x0_col = s_col - (d_col >> 1)
    x1_col = d_col + x0_col
    row_trans[0::2, :] = x0_col
    row_trans[1::2, :] = x1_col

    # Inverse row
    half_w = ll.shape[1]
    s_row = row_trans[:, :half_w]
    d_row = row_trans[:, half_w:]
    arr = np.zeros((h, half_w * 2), dtype=np.int32)
    x0_row = s_row - (d_row >> 1)
    x1_row = d_row + x0_row
    arr[:, 0::2] = x0_row
    arr[:, 1::2] = x1_row
    return arr


class IWTSteganography:
    """Integer Wavelet Transform (IWT) Steganography Engine (M8)."""

    METHOD_NAME = "Integer Wavelet Transform (IWT)"
    METHOD_CODE = "iwt"
    METHOD_ID = METHOD_IWT
    METHOD_NUM = "M8"
    CATEGORY = "Transform domain"
    DESCRIPTION = "Reversible integer-to-integer lifting wavelet transform embedding in high-frequency detail subbands."

    @staticmethod
    def calculate_capacity(width: int, height: int, channels: int = 3) -> Dict[str, Any]:
        """
        Calculate capacity for 1-level 2D IWT embedding.
        Embeds in LH subband across 3 color channels.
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
            "bits_per_pixel": round(total_coeffs / (width * height), 2),
            "supported_formats": ["PNG", "BMP"]
        }

    @classmethod
    def embed(cls, image_path: str, message: bytes, output_path: str, password: Optional[str] = None) -> Dict[str, Any]:
        """Embed binary payload into LH integer wavelet subband."""
        with Image.open(image_path) as img:
            img = img.convert("RGB")
            # Ensure even dimensions for wavelet decomposition
            orig_w, orig_h = img.size
            even_w = orig_w - (orig_w % 2)
            even_h = orig_h - (orig_h % 2)
            if (even_w, even_h) != (orig_w, orig_h):
                img = img.crop((0, 0, even_w, even_h))
            width, height = img.size
            img_arr = np.array(img, dtype=np.uint8)

        capacity = cls.calculate_capacity(width, height, 3)
        packed_payload = pack_payload(message, cls.METHOD_ID, password)
        required_bytes = len(packed_payload)

        if required_bytes > capacity["total_raw_bytes"]:
            raise ValueError(
                f"Payload size ({required_bytes} bytes) exceeds IWT capacity ({capacity['total_raw_bytes']} bytes)."
            )

        payload_bits = np.unpackbits(np.frombuffer(packed_payload, dtype=np.uint8))
        total_bits = len(payload_bits)

        # Decompose each channel
        channels_subbands = []
        for ch in range(3):
            ll, hl, lh, hh = _iwt2d_forward(img_arr[:, :, ch])
            channels_subbands.append({"ll": ll, "hl": hl, "lh": lh, "hh": hh})

        # Gather LH coefficients from R, G, B
        sub_h, sub_w = channels_subbands[0]["lh"].shape
        flat_lh = np.empty((3, sub_h * sub_w), dtype=np.int32)
        for ch in range(3):
            flat_lh[ch] = channels_subbands[ch]["lh"].flatten()

        flat_lh_all = flat_lh.reshape(-1)

        # Embed into LSB of LH coefficients
        target_coeffs = flat_lh_all[:total_bits]
        target_coeffs = (target_coeffs & ~1) | payload_bits
        flat_lh_all[:total_bits] = target_coeffs

        # Put back into subbands and inverse transform
        flat_lh_restored = flat_lh_all.reshape((3, sub_h * sub_w))
        stego_channels = []
        for ch in range(3):
            lh_modified = flat_lh_restored[ch].reshape((sub_h, sub_w))
            rec_ch = _iwt2d_inverse(
                channels_subbands[ch]["ll"],
                channels_subbands[ch]["hl"],
                lh_modified,
                channels_subbands[ch]["hh"]
            )
            # Clip safely
            rec_ch = np.clip(rec_ch, 0, 255).astype(np.uint8)
            stego_channels.append(rec_ch)

        stego_arr = np.stack(stego_channels, axis=-1)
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
        """Extract hidden payload from IWT stego image."""
        with Image.open(image_path) as img:
            img = img.convert("RGB")
            orig_w, orig_h = img.size
            even_w = orig_w - (orig_w % 2)
            even_h = orig_h - (orig_h % 2)
            if (even_w, even_h) != (orig_w, orig_h):
                img = img.crop((0, 0, even_w, even_h))
            width, height = img.size
            img_arr = np.array(img, dtype=np.uint8)

        # Decompose each channel
        channels_lh = []
        for ch in range(3):
            _, _, lh, _ = _iwt2d_forward(img_arr[:, :, ch])
            channels_lh.append(lh.flatten())

        flat_lh_all = np.array(channels_lh).reshape(-1)
        total_coeffs = len(flat_lh_all)

        if total_coeffs < 112:
            raise FramingError("Image does not contain enough wavelet coefficients for IWT header.")

        # Read first 112 bits for header
        header_bits = flat_lh_all[:112] & 1
        header_bytes = np.packbits(header_bits.astype(np.uint8)).tobytes()

        if not header_bytes.startswith(b"SSAI"):
            raise FramingError("No SSAI steganographic signature detected in IWT.")

        is_encrypted = bool(header_bytes[5] & 0x01)
        payload_len = int.from_bytes(header_bytes[6:10], byteorder="big")
        overhead = 10 + (28 if is_encrypted else 0) + 4
        total_packed_bytes = overhead + payload_len
        total_needed_bits = total_packed_bytes * 8

        if total_needed_bits > total_coeffs:
            raise FramingError("Declared payload length exceeds available IWT coefficients.")

        extracted_bits = flat_lh_all[:total_needed_bits] & 1
        raw_packed = np.packbits(extracted_bits.astype(np.uint8)).tobytes()

        message, meta = unpack_payload(raw_packed, password)
        meta["dimensions"] = f"{width}x{height}"
        return message, meta
