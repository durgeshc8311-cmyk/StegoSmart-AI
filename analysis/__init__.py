"""
StegoSmart AI - Analysis Package
Exports ImageAnalyzer, metrics, statistics, bitplane, and steganalysis modules.
"""

from analysis.image_analyzer import ImageAnalyzer
from analysis.image_metrics import (
    calculate_mse, calculate_psnr, calculate_ssim,
    generate_difference_image, evaluate_cover_and_stego
)
from analysis.statistics import (
    compute_shannon_entropy, compute_adjacent_pixel_correlation, compute_channel_statistics
)
from analysis.bitplane import extract_bitplane, generate_bitplane_images
from analysis.steganalysis import (
    chi_square_attack, rs_steganalysis, analyze_stego_indicators
)
