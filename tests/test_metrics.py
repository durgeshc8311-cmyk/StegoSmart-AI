"""
Unit tests for Image Metrics (MSE, PSNR, SSIM, Steganalysis).
"""

import os
import numpy as np
import pytest
from analysis.image_metrics import (
    calculate_mse, calculate_psnr, calculate_ssim, generate_difference_image, evaluate_cover_and_stego
)
from analysis.steganalysis import (
    chi_square_attack, rs_steganalysis, analyze_stego_indicators
)

SAMPLE_IMG = os.path.join(os.path.dirname(__file__), "..", "uploads", "samples", "sample_natural_texture.png")
OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "..", "outputs", "test_runs")
os.makedirs(OUTPUT_DIR, exist_ok=True)


def test_identical_image_metrics():
    im1 = np.full((100, 100, 3), 128, dtype=np.uint8)
    im2 = im1.copy()

    mse = calculate_mse(im1, im2)
    assert mse == 0.0

    psnr = calculate_psnr(im1, im2)
    assert psnr == float("inf")

    ssim = calculate_ssim(im1, im2)
    assert ssim == pytest.approx(1.0, 0.001)


def test_perturbed_image_metrics():
    im1 = np.full((100, 100, 3), 128, dtype=np.uint8)
    im2 = im1.copy()
    # Add minor 1-bit perturbation
    im2[0, 0, 0] ^= 1

    mse = calculate_mse(im1, im2)
    assert mse > 0.0
    psnr = calculate_psnr(im1, im2)
    assert psnr > 70.0  # Extremely high PSNR for 1 bit change in 30,000 subpixels


def test_steganalysis_on_natural_image():
    analysis = analyze_stego_indicators(SAMPLE_IMG)
    assert "overall_status" in analysis
    assert "chi_square" in analysis
    assert "rs_steganalysis" in analysis
    assert "scientific_disclaimer" in analysis
