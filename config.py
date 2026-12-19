"""
StegoSmart AI - Application Configuration
Centralized configuration parameters, paths, and limits.
"""

import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

# Storage Directories
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
OUTPUT_FOLDER = os.path.join(BASE_DIR, "outputs")
REPORT_FOLDER = os.path.join(BASE_DIR, "reports")
DATA_FOLDER = os.path.join(BASE_DIR, "data")
STATIC_FOLDER = os.path.join(BASE_DIR, "static")
SAMPLES_DIR = os.path.join(UPLOAD_FOLDER, "samples")

# Ensure required runtime directories exist
for folder in [UPLOAD_FOLDER, OUTPUT_FOLDER, REPORT_FOLDER, DATA_FOLDER, SAMPLES_DIR]:
    os.makedirs(folder, exist_ok=True)

class Config:
    """Flask Application Configuration."""
    SECRET_KEY = os.environ.get("STEGOSMART_SECRET_KEY", "stegosmart-cyber-ai-secret-key-2026-secure")
    UPLOAD_FOLDER = UPLOAD_FOLDER
    OUTPUT_FOLDER = OUTPUT_FOLDER
    REPORT_FOLDER = REPORT_FOLDER
    DATA_FOLDER = DATA_FOLDER
    MAX_CONTENT_LENGTH = 30 * 1024 * 1024  # 30 MB max upload
    ALLOWED_EXTENSIONS = {"png", "bmp", "jpg", "jpeg", "webp"}
    LOSSLESS_EXTENSIONS = {"png", "bmp"}

    # Security limits
    MIN_IMAGE_DIM = 32
    MAX_IMAGE_PIXELS = 16_000_000
