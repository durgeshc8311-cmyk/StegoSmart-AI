"""
StegoSmart AI - Encryption and Secure Framing Module
Implements AES-256-GCM authenticated encryption and reliable binary payload framing.
"""

import struct
import zlib
import os
from typing import Optional, Tuple, Dict, Any
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

MAGIC_HEADER = b"SSAI"  # StegoSmart AI Magic identifier
KDF_ITERATIONS = 100_000
SALT_SIZE = 16
NONCE_SIZE = 12

# Method IDs (M1 to M10 as per Professor evaluation framework)
METHOD_LSBR = 1
METHOD_LSBM = 2
METHOD_EDGE_LSB = 3
METHOD_PVD = 4
METHOD_OPAP = 5
METHOD_DCT = 6
METHOD_DWT = 7
METHOD_IWT = 8
METHOD_SVD = 9
METHOD_UNIWARD = 10

# Aliases for backward compatibility
METHOD_LSB = METHOD_LSBR
METHOD_ADAPTIVE = METHOD_EDGE_LSB

METHOD_NAMES = {
    METHOD_LSBR: "LSB Replacement (LSBR)",
    METHOD_LSBM: "LSB Matching (LSBM)",
    METHOD_EDGE_LSB: "Adaptive Edge-Based LSB",
    METHOD_PVD: "Pixel Value Differencing (PVD)",
    METHOD_OPAP: "Optimal Pixel Adjustment Process (OPAP)",
    METHOD_DCT: "DCT-Based Steganography",
    METHOD_DWT: "DWT-Based Steganography",
    METHOD_IWT: "Integer Wavelet Transform (IWT)",
    METHOD_SVD: "SVD-Based Steganography",
    METHOD_UNIWARD: "WOW / UNIWARD",
    # Legacy alias support
    2: "LSB Matching (LSBM)",
}

class SecurityError(Exception):
    """Base exception for security and framing operations."""
    pass

class DecryptionError(SecurityError):
    """Raised when decryption fails due to invalid password or corrupted data."""
    pass

class FramingError(SecurityError):
    """Raised when payload framing is malformed or corrupted."""
    pass


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit AES key from a password and salt using PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=KDF_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_data(plaintext: bytes, password: str) -> Tuple[bytes, bytes, bytes]:
    """
    Encrypt plaintext using AES-256-GCM.
    Returns: (ciphertext_with_tag, salt, nonce)
    """
    if not password:
        raise ValueError("Password cannot be empty for encryption.")
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return ciphertext, salt, nonce


def decrypt_data(ciphertext: bytes, password: str, salt: bytes, nonce: bytes) -> bytes:
    """
    Decrypt AES-256-GCM ciphertext.
    Raises DecryptionError if authentication fails or password is wrong.
    """
    if not password:
        raise DecryptionError("Password required to decrypt this payload.")
    try:
        key = derive_key(password, salt)
        aesgcm = AESGCM(key)
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        return plaintext
    except Exception as e:
        raise DecryptionError("Decryption failed: Incorrect password or corrupted payload.") from e


def pack_payload(data: bytes, method_id: int, password: Optional[str] = None) -> bytes:
    """
    Packs data into a framed binary payload with magic header, metadata, CRC32,
    and optional AES-256-GCM authenticated encryption.

    Structure:
      - Magic: 4 bytes (b"SSAI")
      - Method ID: 1 byte uint8
      - Flags: 1 byte uint8 (bit 0 = is_encrypted)
      - Payload length: 4 bytes uint32 BE
      - If encrypted:
          - Salt: 16 bytes
          - Nonce: 12 bytes
          - Ciphertext (with 16-byte tag): payload_len bytes
      - If unencrypted:
          - Plaintext: payload_len bytes
      - CRC32 checksum: 4 bytes uint32 BE (calculated over payload data)
    """
    is_encrypted = 1 if (password and len(password.strip()) > 0) else 0

    if is_encrypted:
        ciphertext, salt, nonce = encrypt_data(data, password.strip())
        payload_data = ciphertext
        flag_byte = 1
    else:
        payload_data = data
        salt = b""
        nonce = b""
        flag_byte = 0

    payload_len = len(payload_data)
    crc = zlib.crc32(payload_data) & 0xFFFFFFFF

    # Base header: Magic(4) + method_id(1) + flag_byte(1) + payload_len(4) = 10 bytes
    header = MAGIC_HEADER + struct.pack(">BBI", method_id, flag_byte, payload_len)

    if is_encrypted:
        packed = header + salt + nonce + payload_data + struct.pack(">I", crc)
    else:
        packed = header + payload_data + struct.pack(">I", crc)

    return packed


def unpack_payload(raw_bytes: bytes, password: Optional[str] = None) -> Tuple[bytes, Dict[str, Any]]:
    """
    Unpacks and verifies a framed binary payload.
    Returns: (unpacked_bytes, metadata_dict)
    Raises FramingError or DecryptionError on failure.
    """
    if len(raw_bytes) < 14:
        raise FramingError("Data too short to contain a valid StegoSmart AI header.")

    if not raw_bytes.startswith(MAGIC_HEADER):
        raise FramingError("Missing or invalid SSAI magic header. Data is not formatted with StegoSmart AI.")

    method_id, flag_byte, payload_len = struct.unpack(">BBI", raw_bytes[4:10])
    is_encrypted = bool(flag_byte & 0x01)

    offset = 10
    if is_encrypted:
        if len(raw_bytes) < offset + SALT_SIZE + NONCE_SIZE + payload_len + 4:
            raise FramingError("Encrypted payload truncated or incomplete.")
        salt = raw_bytes[offset:offset + SALT_SIZE]
        offset += SALT_SIZE
        nonce = raw_bytes[offset:offset + NONCE_SIZE]
        offset += NONCE_SIZE
    else:
        salt = b""
        nonce = b""

    if len(raw_bytes) < offset + payload_len + 4:
        raise FramingError(f"Payload corrupted: expected {payload_len} bytes, found {len(raw_bytes) - offset - 4}.")

    payload_data = raw_bytes[offset:offset + payload_len]
    offset += payload_len

    expected_crc = struct.unpack(">I", raw_bytes[offset:offset + 4])[0]
    computed_crc = zlib.crc32(payload_data) & 0xFFFFFFFF

    if expected_crc != computed_crc:
        raise FramingError(f"CRC32 integrity check failed! Expected {expected_crc:#010x}, calculated {computed_crc:#010x}.")

    if is_encrypted:
        plaintext = decrypt_data(payload_data, password if password else "", salt, nonce)
    else:
        plaintext = payload_data

    meta = {
        "method_id": method_id,
        "method_name": METHOD_NAMES.get(method_id, "Unknown"),
        "is_encrypted": is_encrypted,
        "crc_verified": True,
        "payload_length_bytes": len(plaintext),
        "raw_payload_bytes": payload_len
    }

    return plaintext, meta
