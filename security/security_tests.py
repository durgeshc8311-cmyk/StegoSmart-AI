"""
StegoSmart AI - Academic Security Test Suite (Table V)
Executes the 6 rigorous security and integrity benchmarks specified in the research paper:
  1. Payload integrity (SHA-256)
  2. Capacity safety
  3. Extraction safety
  4. Corruption handling
  5. PNG reopening
  6. Tamper / Bit-flip resilience
"""

import os
import time
import hashlib
import numpy as np
from PIL import Image
from typing import List, Dict, Any

from stego.lsb import LSBSteganography
from security.encryption import FramingError, DecryptionError


def run_security_test_suite() -> List[Dict[str, Any]]:
    """
    Executes all 6 security tests and returns structured status, latency, and diagnostics.
    """
    results = []
    temp_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "outputs", "security_tests")
    os.makedirs(temp_dir, exist_ok=True)

    # 1. Payload integrity (SHA-256)
    t0 = time.perf_counter()
    try:
        cover_arr = np.random.randint(50, 200, (128, 128, 3), dtype=np.uint8)
        cover_path = os.path.join(temp_dir, "test1_cover.png")
        Image.fromarray(cover_arr).save(cover_path)

        secret_data = os.urandom(512)
        expected_sha = hashlib.sha256(secret_data).hexdigest()

        stego_path = os.path.join(temp_dir, "test1_stego.png")
        LSBSteganography.embed(cover_path, secret_data, stego_path)

        extracted, meta = LSBSteganography.extract(stego_path)
        actual_sha = hashlib.sha256(extracted).hexdigest()

        passed = (extracted == secret_data) and (expected_sha == actual_sha)
        results.append({
            "test_num": 1,
            "name": "Payload integrity (SHA-256)",
            "status": "Passed" if passed else "Failed",
            "passed": passed,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "details": f"SHA-256 digest verified match: {expected_sha[:16]}... (512 bytes payload exact)."
        })
    except Exception as e:
        results.append({
            "test_num": 1,
            "name": "Payload integrity (SHA-256)",
            "status": "Failed",
            "passed": False,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "details": f"Error: {str(e)}"
        })

    # 2. Capacity safety
    t0 = time.perf_counter()
    try:
        small_cover_arr = np.ones((32, 32, 3), dtype=np.uint8) * 128
        small_path = os.path.join(temp_dir, "test2_small.png")
        Image.fromarray(small_cover_arr).save(small_path)

        oversized_data = os.urandom(100_000)  # Exceeds 32x32 capacity
        stego_path = os.path.join(temp_dir, "test2_stego.png")

        try:
            LSBSteganography.embed(small_path, oversized_data, stego_path)
            passed = False
            details = "Capacity limit not enforced; oversized payload was incorrectly accepted."
        except ValueError:
            passed = True
            details = "Capacity overflow correctly caught; embedding safely aborted without memory crash."

        results.append({
            "test_num": 2,
            "name": "Capacity safety",
            "status": "Passed" if passed else "Failed",
            "passed": passed,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "details": details
        })
    except Exception as e:
        results.append({
            "test_num": 2,
            "name": "Capacity safety",
            "status": "Failed",
            "passed": False,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "details": f"Unexpected error: {str(e)}"
        })

    # 3. Extraction safety
    t0 = time.perf_counter()
    try:
        clean_arr = np.random.randint(60, 180, (64, 64, 3), dtype=np.uint8)
        clean_path = os.path.join(temp_dir, "test3_clean.png")
        Image.fromarray(clean_arr).save(clean_path)

        try:
            LSBSteganography.extract(clean_path)
            passed = False
            details = "Extraction returned phantom data from non-stego image."
        except FramingError:
            passed = True
            details = "Safely identified non-stego image; rejected cleanly with SSAI FramingError."

        results.append({
            "test_num": 3,
            "name": "Extraction safety",
            "status": "Passed" if passed else "Failed",
            "passed": passed,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "details": details
        })
    except Exception as e:
        results.append({
            "test_num": 3,
            "name": "Extraction safety",
            "status": "Failed",
            "passed": False,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "details": f"Unexpected crash: {str(e)}"
        })

    # 4. Corruption handling
    t0 = time.perf_counter()
    try:
        cover_arr = np.random.randint(50, 200, (128, 128, 3), dtype=np.uint8)
        cover_path = os.path.join(temp_dir, "test4_cover.png")
        Image.fromarray(cover_arr).save(cover_path)

        secret_data = b"Critical cryptographic payload to test corruption resistance"
        stego_path = os.path.join(temp_dir, "test4_stego.png")
        LSBSteganography.embed(cover_path, secret_data, stego_path)

        # Corrupt pixels inside stego image
        with Image.open(stego_path) as img:
            arr = np.array(img)
            # Invert 8 pixels in the payload region
            arr[1, 10:18, :] ^= 0x01
            corrupted_path = os.path.join(temp_dir, "test4_corrupted.png")
            Image.fromarray(arr).save(corrupted_path)

        try:
            LSBSteganography.extract(corrupted_path)
            passed = False
            details = "Corrupted image silent pass without integrity alarm."
        except FramingError:
            passed = True
            details = "CRC32 checksum mismatch caught corrupted bytes; alerted tampering immediately."

        results.append({
            "test_num": 4,
            "name": "Corruption handling",
            "status": "Passed" if passed else "Failed",
            "passed": passed,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "details": details
        })
    except Exception as e:
        results.append({
            "test_num": 4,
            "name": "Corruption handling",
            "status": "Failed",
            "passed": False,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "details": f"Error: {str(e)}"
        })

    # 5. PNG reopening
    t0 = time.perf_counter()
    try:
        cover_arr = np.random.randint(30, 220, (100, 100, 3), dtype=np.uint8)
        cover_path = os.path.join(temp_dir, "test5_cover.png")
        Image.fromarray(cover_arr).save(cover_path)

        secret_data = os.urandom(256)
        stego_path = os.path.join(temp_dir, "test5_stego.png")
        LSBSteganography.embed(cover_path, secret_data, stego_path)

        # Reopen with fresh PIL instance
        reopened = Image.open(stego_path)
        reopened.load()
        reopened_path = os.path.join(temp_dir, "test5_reopened.png")
        reopened.save(reopened_path)

        extracted, meta = LSBSteganography.extract(reopened_path)
        passed = (extracted == secret_data)
        results.append({
            "test_num": 5,
            "name": "PNG reopening",
            "status": "Passed" if passed else "Failed",
            "passed": passed,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "details": "Lossless PNG serialization and disk deserialization verified without bit shift."
        })
    except Exception as e:
        results.append({
            "test_num": 5,
            "name": "PNG reopening",
            "status": "Failed",
            "passed": False,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "details": f"PNG reopening failed: {str(e)}"
        })

    # 6. Tamper / Bit-flip resilience
    t0 = time.perf_counter()
    try:
        cover_arr = np.random.randint(50, 200, (64, 64, 3), dtype=np.uint8)
        cover_path = os.path.join(temp_dir, "test6_cover.png")
        Image.fromarray(cover_arr).save(cover_path)

        secret_data = b"Bit-flip resilience check payload."
        stego_path = os.path.join(temp_dir, "test6_stego.png")
        LSBSteganography.embed(cover_path, secret_data, stego_path)

        # Flip the first LSB (tampering with SSAI magic header)
        with Image.open(stego_path) as img:
            arr = np.array(img)
            arr[0, 0, 0] ^= 1
            tampered_path = os.path.join(temp_dir, "test6_tampered.png")
            Image.fromarray(arr).save(tampered_path)

        try:
            LSBSteganography.extract(tampered_path)
            passed = False
            details = "Magic header tamper not detected."
        except FramingError:
            passed = True
            details = "Single LSB header bit-flip correctly triggered invalid signature alert."

        results.append({
            "test_num": 6,
            "name": "Tamper / Bit-flip resilience",
            "status": "Passed" if passed else "Failed",
            "passed": passed,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "details": details
        })
    except Exception as e:
        results.append({
            "test_num": 6,
            "name": "Tamper / Bit-flip resilience",
            "status": "Failed",
            "passed": False,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "details": f"Error: {str(e)}"
        })

    return results
