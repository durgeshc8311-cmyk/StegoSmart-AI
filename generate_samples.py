"""
StegoSmart AI - Synthetic Sample Images Generator
Generates realistic, diverse test images for benchmarking and testing:
- High-texture image (edges, foliage, gradients)
- Smooth gradient image (ideal for testing steganalysis vulnerability)
- Geometric shapes with sharp edges
- High-entropy synthetic texture
- Small dimension image (boundary test)
"""

import os
import numpy as np
from PIL import Image, ImageDraw, ImageFilter

SAMPLES_DIR = os.path.join(os.path.dirname(__file__), "uploads", "samples")
os.makedirs(SAMPLES_DIR, exist_ok=True)


def generate_smooth_gradient(width=512, height=512) -> str:
    """Smooth horizontal/vertical color gradient (low edge density, smooth surface)."""
    x = np.linspace(30, 220, width)
    y = np.linspace(40, 200, height)
    xx, yy = np.meshgrid(x, y)

    r = (xx * 0.7 + yy * 0.3).astype(np.uint8)
    g = (xx * 0.4 + yy * 0.6).astype(np.uint8)
    b = (255 - xx * 0.5).astype(np.uint8)

    arr = np.stack([r, g, b], axis=-1)
    img = Image.fromarray(arr, mode="RGB")
    path = os.path.join(SAMPLES_DIR, "sample_smooth_gradient.png")
    img.save(path, format="PNG")
    return path


def generate_natural_texture(width=512, height=512) -> str:
    """Landscape-like scene with smooth sky, high-texture mountains and foliage."""
    img = Image.new("RGB", (width, height), (135, 206, 235))  # Sky blue
    draw = ImageDraw.Draw(img)

    # Sun
    draw.ellipse((80, 60, 150, 130), fill=(255, 223, 0), outline=(255, 180, 0))

    # Mountain ridges
    np.random.seed(42)
    for m in range(3):
        color = (70 + m * 20, 100 + m * 20, 80 + m * 15)
        points = [(0, height)]
        x_step = 16
        for x in range(0, width + x_step, x_step):
            y = int(220 + m * 60 + np.sin(x * 0.02 + m) * 40 + np.random.randint(-15, 15))
            points.append((x, y))
        points.append((width, height))
        draw.polygon(points, fill=color)

    # High-texture trees / grass
    for _ in range(300):
        tx = np.random.randint(0, width)
        ty = np.random.randint(350, height - 10)
        draw.ellipse((tx - 6, ty - 12, tx + 6, ty), fill=(34, 139, 34))

    # Add slight natural blur to sky, keep foliage crisp
    path = os.path.join(SAMPLES_DIR, "sample_natural_texture.png")
    img.save(path, format="PNG")
    return path


def generate_geometric_edges(width=512, height=512) -> str:
    """Sharp geometric patterns with high edge density."""
    img = Image.new("RGB", (width, height), (240, 240, 245))
    draw = ImageDraw.Draw(img)

    # Concentric circles and grid
    for r in range(20, 240, 25):
        draw.ellipse((256 - r, 256 - r, 256 + r, 256 + r), outline=(30, 41, 59), width=2)

    for x in range(0, width, 40):
        draw.line((x, 0, x, height), fill=(100, 116, 139), width=1)
    for y in range(0, height, 40):
        draw.line((0, y, width, y), fill=(100, 116, 139), width=1)

    # Colored polygons
    draw.polygon([(100, 100), (200, 80), (180, 180), (80, 160)], fill=(239, 68, 68), outline=(185, 28, 28))
    draw.polygon([(350, 320), (450, 350), (420, 450), (320, 400)], fill=(16, 185, 129), outline=(4, 120, 87))

    path = os.path.join(SAMPLES_DIR, "sample_geometric_edges.png")
    img.save(path, format="PNG")
    return path


def generate_high_entropy_texture(width=512, height=512) -> str:
    """High entropy perlin-like noise texture."""
    np.random.seed(101)
    # Layered noise
    base = np.random.randint(50, 205, (width, height, 3), dtype=np.uint8)
    img = Image.fromarray(base, mode="RGB").filter(ImageFilter.GaussianBlur(radius=1.5))
    path = os.path.join(SAMPLES_DIR, "sample_high_entropy.png")
    img.save(path, format="PNG")
    return path


def generate_small_boundary_image() -> str:
    """64x64 icon for boundary testing."""
    img = Image.new("RGB", (64, 64), (50, 120, 200))
    draw = ImageDraw.Draw(img)
    draw.rectangle((16, 16, 48, 48), fill=(255, 255, 255), outline=(0, 0, 0))
    path = os.path.join(SAMPLES_DIR, "sample_small_64x64.png")
    img.save(path, format="PNG")
    return path


def generate_all_samples():
    """Generate all synthetic test images."""
    paths = {
        "natural_texture": generate_natural_texture(),
        "smooth_gradient": generate_smooth_gradient(),
        "geometric_edges": generate_geometric_edges(),
        "high_entropy": generate_high_entropy_texture(),
        "small_boundary": generate_small_boundary_image()
    }
    print(f"Generated {len(paths)} sample images in {SAMPLES_DIR}")
    return paths

if __name__ == "__main__":
    generate_all_samples()
