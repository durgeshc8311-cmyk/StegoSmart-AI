"""
StegoSmart AI - LSB (Least Significant Bit) Steganography Module
Supports lossless image formats (PNG, BMP).
Embeds secret payload into least significant bits of RGB color channels.
"""

import os
import numpy as np
from PIL import Image
from typing import Tuple, Dict, Any, Optional

from security.encryption import pack_payload, unpack_payload, METHOD_LSB, FramingError, DecryptionError

class LSBSteganography:
    """Least Significant Bit Steganography Engine."""

    METHOD_NAME = "LSB Replacement (LSBR)"
    METHOD_CODE = "lsbr"
    METHOD_ALIAS = "lsb"
    METHOD_ID = METHOD_LSB
    METHOD_NUM = "M1"
    CATEGORY = "Spatial domain"
    DESCRIPTION = "Direct spatial LSB replacement across RGB color channels."

    @staticmethod
    def calculate_capacity(width: int, height: int, channels: int = 3) -> Dict[str, Any]:
        """
        Calculate maximum raw capacity and usable payload capacity in bytes.
        LSB embeds 1 bit per RGB color channel.
        """
        usable_channels = min(channels, 3)  # Use R, G, B (preserve Alpha if present)
        total_bits = width * height * usable_channels
        total_raw_bytes = total_bits // 8
        # Subtract framing overhead (approx 42 bytes for encrypted, 14 bytes for unencrypted)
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
        Embed binary payload into the image using LSB replacement.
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
                f"Payload size ({required_bytes} bytes) exceeds image LSB capacity ({capacity['total_raw_bytes']} bytes)."
            )

        # Convert packed payload to bit array
        payload_bits = np.unpackbits(np.frombuffer(packed_payload, dtype=np.uint8))
        total_bits = len(payload_bits)

        # Flatten RGB array
        flat_pixels = img_arr.reshape(-1)

        # Modify LSBs
        flat_pixels[:total_bits] = (flat_pixels[:total_bits] & 0xFE) | payload_bits

        # Reshape back to image
        stego_arr = flat_pixels.reshape((height, width, 3))
        stego_img = Image.fromarray(stego_arr, mode="RGB")

        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        stego_img.save(output_path, format="PNG")

        payload_rate_bpp = (total_bits) / (width * height)

        return {
            "success": True,
            "method": cls.METHOD_NAME,
            "method_code": cls.METHOD_CODE,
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
        Extract hidden payload from stego image.
        Returns: (extracted_message_bytes, metadata_dict)
        """
        with Image.open(image_path) as img:
            img = img.convert("RGB")
            width, height = img.size
            img_arr = np.array(img, dtype=np.uint8)

        flat_pixels = img_arr.reshape(-1)
        total_available_bits = len(flat_pixels)

        # We need at least 14 bytes (112 bits) to read the header
        if total_available_bits < 112:
            raise FramingError("Image does not contain enough pixels to hold an SSAI header.")

        # Read first 112 bits (14 bytes) to parse magic and payload length
        header_bits = flat_pixels[:112] & 1
        header_bytes = np.packbits(header_bits).tobytes()

        if not header_bytes.startswith(b"SSAI"):
            raise FramingError("No SSAI steganographic signature detected in LSB.")

        # Header structure: Magic(4), method_id(1), flag_byte(1), payload_len(4)
        is_encrypted = bool(header_bytes[5] & 0x01)
        payload_len = int.from_bytes(header_bytes[6:10], byteorder="big")

        overhead = 10 + (28 if is_encrypted else 0) + 4  # 10 base + (16 salt + 12 nonce) + 4 crc
        total_packed_bytes = overhead + payload_len
        total_needed_bits = total_packed_bytes * 8

        if total_needed_bits > total_available_bits:
            raise FramingError(
                f"Declared payload length ({payload_len} bytes) exceeds image pixel capacity."
            )

        # Read all payload bits
        extracted_bits = flat_pixels[:total_needed_bits] & 1
        raw_packed_payload = np.packbits(extracted_bits).tobytes()

        # Unpack and verify CRC / decrypt
        message, meta = unpack_payload(raw_packed_payload, password)
        meta["dimensions"] = f"{width}x{height}"
        return message, meta
