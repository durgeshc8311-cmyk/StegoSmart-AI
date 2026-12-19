"""
StegoSmart AI - Image Analysis Engine
Performs comprehensive image feature extraction:
- Resolution, aspect ratio, colour spaces, file size
- Shannon entropy per channel and overall
- Edge density (Canny) and local texture variance (Laplacian)
- Descriptive statistical moments (mean, std, skewness, kurtosis)
- Method-specific capacity calculations
- Generates edge map and histogram charts for web display
"""

import os
import cv2
import numpy as np
from PIL import Image
from typing import Dict, Any, Optional

from analysis.statistics import compute_channel_statistics, compute_shannon_entropy
from stego import calculate_all_capacities


class ImageAnalyzer:
    """Comprehensive Image Feature Extraction and Visual Diagnostic Engine."""

    @classmethod
    def analyze(cls, image_path: str, output_visuals_dir: Optional[str] = None) -> Dict[str, Any]:
        """
        Run full analysis on an image file.
        Returns a rich dictionary of image properties, statistics, capacities, and visual paths.
        """
        if not os.path.exists(image_path):
            raise FileNotFoundError(f"Image not found at {image_path}")

        file_size = os.path.getsize(image_path)
        with Image.open(image_path) as pil_img:
            format_name = pil_img.format or "UNKNOWN"
            mode = pil_img.mode
            width, height = pil_img.size
            is_lossless = format_name.upper() in ["PNG", "BMP"]
            rgb_img = pil_img.convert("RGB")
            rgb_arr = np.array(rgb_img, dtype=np.uint8)

        # Grayscale representation for texture/edge analysis
        gray_arr = cv2.cvtColor(rgb_arr, cv2.COLOR_RGB2GRAY)

        # Edge analysis via Canny detector
        edges = cv2.Canny(gray_arr, 100, 200)
        edge_pixel_count = int(np.count_nonzero(edges))
        total_pixels = width * height
        edge_density = float(edge_pixel_count / total_pixels)

        # Texture roughness via Laplacian variance
        laplacian = cv2.Laplacian(gray_arr, cv2.CV_64F)
        texture_variance = float(laplacian.var())

        # Channel statistics
        r_stats = compute_channel_statistics(rgb_arr[:, :, 0])
        g_stats = compute_channel_statistics(rgb_arr[:, :, 1])
        b_stats = compute_channel_statistics(rgb_arr[:, :, 2])
        overall_entropy = float(compute_shannon_entropy(gray_arr))

        # Capacities across all 4 steganography methods
        capacities = calculate_all_capacities(width, height, 3)

        # Visualizations (Edge map, Histograms) if directory provided
        visual_paths = {}
        if output_visuals_dir:
            os.makedirs(output_visuals_dir, exist_ok=True)
            base_name = os.path.splitext(os.path.basename(image_path))[0]

            # Save Canny edge map
            edge_map_path = os.path.join(output_visuals_dir, f"{base_name}_edges.png")
            cv2.imwrite(edge_map_path, edges)
            visual_paths["edge_map"] = edge_map_path

        # Histogram data for Chart.js rendering
        r_hist, _ = np.histogram(rgb_arr[:, :, 0], bins=64, range=(0, 256))
        g_hist, _ = np.histogram(rgb_arr[:, :, 1], bins=64, range=(0, 256))
        b_hist, _ = np.histogram(rgb_arr[:, :, 2], bins=64, range=(0, 256))
        gray_hist, _ = np.histogram(gray_arr, bins=64, range=(0, 256))

        return {
            "metadata": {
                "filename": os.path.basename(image_path),
                "width": width,
                "height": height,
                "aspect_ratio": round(width / max(1, height), 2),
                "total_pixels": total_pixels,
                "format": format_name.upper(),
                "mode": mode,
                "file_size_bytes": file_size,
                "file_size_kb": round(file_size / 1024, 2),
                "is_lossless": is_lossless,
                "channels": 3
            },
            "features": {
                "edge_density": round(edge_density, 4),
                "edge_density_pct": round(edge_density * 100, 2),
                "texture_variance": round(texture_variance, 2),
                "texture_complexity": (
                    "High (Ideal for Adaptive Stego)" if texture_variance > 500 or edge_density > 0.08 else
                    "Moderate" if texture_variance > 100 or edge_density > 0.03 else
                    "Low / Smooth (LSB changes will be more noticeable)"
                ),
                "overall_entropy": round(overall_entropy, 4),
                "entropy_rating": "High entropy (Dense information)" if overall_entropy > 7.0 else "Low/Medium entropy",
            },
            "channel_statistics": {
                "red": r_stats,
                "green": g_stats,
                "blue": b_stats
            },
            "capacities": capacities,
            "visual_paths": visual_paths,
            "histogram_data": {
                "labels": [int(i * 4) for i in range(64)],
                "red": r_hist.tolist(),
                "green": g_hist.tolist(),
                "blue": b_hist.tolist(),
                "gray": gray_hist.tolist()
            }
        }
