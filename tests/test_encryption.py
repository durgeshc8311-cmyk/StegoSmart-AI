"""
Unit tests for security and encryption module.
"""

import pytest
from security.encryption import (
    pack_payload, unpack_payload, encrypt_data, decrypt_data,
    METHOD_LSB, DecryptionError, FramingError
)

def test_unencrypted_pack_unpack():
    secret = b"Hello, StegoSmart AI World! 1234567890"
    packed = pack_payload(secret, METHOD_LSB, password=None)
    assert packed.startswith(b"SSAI")

    unpacked, meta = unpack_payload(packed, password=None)
    assert unpacked == secret
    assert meta["method_id"] == METHOD_LSB
    assert meta["is_encrypted"] is False
    assert meta["crc_verified"] is True


def test_encrypted_pack_unpack_success():
    secret = b"Top Secret Payload: Credentials #998877"
    password = "CorrectHorseBatteryStaple!"
    packed = pack_payload(secret, METHOD_LSB, password=password)

    # Payload must not contain plaintext
    assert secret not in packed

    unpacked, meta = unpack_payload(packed, password=password)
    assert unpacked == secret
    assert meta["is_encrypted"] is True
    assert meta["crc_verified"] is True


def test_encrypted_unpack_wrong_password():
    secret = b"Confidential Data"
    packed = pack_payload(secret, METHOD_LSB, password="good_password")

    with pytest.raises(DecryptionError):
        unpack_payload(packed, password="wrong_password")


def test_corrupted_payload_crc_failure():
    secret = b"Sensitive payload"
    packed = bytearray(pack_payload(secret, METHOD_LSB, password=None))

    # Corrupt a byte in the payload
    packed[12] ^= 0xFF

    with pytest.raises(FramingError):
        unpack_payload(bytes(packed), password=None)


def test_invalid_header():
    invalid_data = b"NOT_SSAI_HEADER_123456789"
    with pytest.raises(FramingError):
        unpack_payload(invalid_data)
