"""
StegoSmart AI - Image Quality and Performance Evaluation Metrics
Calculates MSE, PSNR, SSIM, and generates visual difference maps.
"""

import numpy as np
from PIL import Image
from scipy.ndimage import uniform_filter
from typing import Dict, Any, Tuple

def calculate_mse(img1: np.ndarray, img2: np.ndarray) -> float:
    """Calculate Mean Squared Error between two images."""
    if img1.shape != img2.shape:
        raise ValueError(f"Shape mismatch: {img1.shape} vs {img2.shape}")
    return float(np.mean((img1.astype(np.float64) - img2.astype(np.float64)) ** 2))


def calculate_psnr(img1: np.ndarray, img2: np.ndarray, max_val: float = 255.0) -> float:
    """Calculate Peak Signal-to-Noise Ratio in decibels (dB)."""
    mse = calculate_mse(img1, img2)
    if mse == 0:
        return float("inf")
    return float(20.0 * np.log10(max_val) - 10.0 * np.log10(mse))


def calculate_ssim(img1: np.ndarray, img2: np.ndarray, k1: float = 0.01, k2: float = 0.03, win_size: int = 7) -> float:
    """
    Calculate Structural Similarity Index (SSIM) based on Wang et al. (2004).
    Computes multi-channel mean SSIM over RGB channels.
    """
    if img1.shape != img2.shape:
        raise ValueError("Image shapes must match for SSIM calculation.")

    img1 = img1.astype(np.float64)
    img2 = img2.astype(np.float64)

    # If single channel 2D
    if img1.ndim == 2:
        return _ssim_single_channel(img1, img2, k1, k2, win_size)

    # Multi-channel RGB
    ssim_channels = []
    for ch in range(img1.shape[2]):
        ssim_ch = _ssim_single_channel(img1[:, :, ch], img2[:, :, ch], k1, k2, win_size)
        ssim_channels.append(ssim_ch)

    return float(np.mean(ssim_channels))


def _ssim_single_channel(im1: np.ndarray, im2: np.ndarray, k1: float, k2: float, win_size: int) -> float:
    c1 = (k1 * 255.0) ** 2
    c2 = (k2 * 255.0) ** 2

    # Uniform box filter matching window size
    mu1 = uniform_filter(im1, size=win_size)
    mu2 = uniform_filter(im2, size=win_size)

    mu1_sq = mu1 * mu1
    mu2_sq = mu2 * mu2
    mu1_mu2 = mu1 * mu2

    sigma1_sq = uniform_filter(im1 * im1, size=win_size) - mu1_sq
    sigma2_sq = uniform_filter(im2 * im2, size=win_size) - mu2_sq
    sigma12 = uniform_filter(im1 * im2, size=win_size) - mu1_mu2

    # Avoid negative variance from numerical noise
    sigma1_sq = np.maximum(sigma1_sq, 0)
    sigma2_sq = np.maximum(sigma2_sq, 0)

    numerator = (2.0 * mu1_mu2 + c1) * (2.0 * sigma12 + c2)
    denominator = (mu1_sq + mu2_sq + c1) * (sigma1_sq + sigma2_sq + c2)

    ssim_map = numerator / (denominator + 1e-12)
    return float(np.mean(ssim_map))


def generate_difference_image(cover_path: str, stego_path: str, output_path: str, amplify_factor: int = 20) -> Dict[str, Any]:
    """
    Generate an amplified visual difference image highlighting modifications.
    """
    with Image.open(cover_path) as c_img, Image.open(stego_path) as s_img:
        c_arr = np.array(c_img.convert("RGB"), dtype=np.int32)
        s_arr = np.array(s_img.convert("RGB"), dtype=np.int32)

    # Align shapes if slightly trimmed
    min_h = min(c_arr.shape[0], s_arr.shape[0])
    min_w = min(c_arr.shape[1], s_arr.shape[1])
    c_arr = c_arr[:min_h, :min_w]
    s_arr = s_arr[:min_h, :min_w]

    diff_arr = np.abs(s_arr - c_arr)
    max_raw_diff = int(np.max(diff_arr)) if diff_arr.size > 0 else 0
    mean_raw_diff = float(np.mean(diff_arr)) if diff_arr.size > 0 else 0.0
    modified_pixels = int(np.sum(np.any(diff_arr > 0, axis=2)))
    total_pixels = min_h * min_w
    modified_ratio_pct = round((modified_pixels / total_pixels) * 100, 3)

    # Amplify difference for human visualization
    amplified = np.clip(diff_arr * amplify_factor, 0, 255).astype(np.uint8)
    diff_img = Image.fromarray(amplified, mode="RGB")
    diff_img.save(output_path, format="PNG")

    return {
        "output_path": output_path,
        "max_diff": max_raw_diff,
        "mean_diff": round(mean_raw_diff, 4),
        "modified_pixels": modified_pixels,
        "total_pixels": total_pixels,
        "modified_ratio_pct": modified_ratio_pct,
        "amplify_factor": amplify_factor
    }


def evaluate_cover_and_stego(cover_path: str, stego_path: str) -> Dict[str, Any]:
    """
    Run full quantitative quality comparison between original cover and output stego.
    """
    with Image.open(cover_path) as c_img, Image.open(stego_path) as s_img:
        c_arr = np.array(c_img.convert("RGB"), dtype=np.uint8)
        s_arr = np.array(s_img.convert("RGB"), dtype=np.uint8)

    min_h = min(c_arr.shape[0], s_arr.shape[0])
    min_w = min(c_arr.shape[1], s_arr.shape[1])
    c_arr = c_arr[:min_h, :min_w]
    s_arr = s_arr[:min_h, :min_w]

    mse = calculate_mse(c_arr, s_arr)
    psnr = calculate_psnr(c_arr, s_arr)
    ssim = calculate_ssim(c_arr, s_arr)

    # Per-channel PSNR
    r_psnr = calculate_psnr(c_arr[:, :, 0], s_arr[:, :, 0])
    g_psnr = calculate_psnr(c_arr[:, :, 1], s_arr[:, :, 1])
    b_psnr = calculate_psnr(c_arr[:, :, 2], s_arr[:, :, 2])

    return {
        "mse": round(mse, 6),
        "psnr_db": round(psnr, 2) if psnr != float("inf") else 999.0,
        "ssim": round(ssim, 5),
        "channel_psnr": {
            "red": round(r_psnr, 2) if r_psnr != float("inf") else 999.0,
            "green": round(g_psnr, 2) if g_psnr != float("inf") else 999.0,
            "blue": round(b_psnr, 2) if b_psnr != float("inf") else 999.0
        },
        "verdict": "Imperceptible degradation" if psnr >= 40.0 and ssim >= 0.99 else "Minor degradation"
    }
