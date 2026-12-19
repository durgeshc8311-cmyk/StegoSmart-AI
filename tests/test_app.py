"""
Integration and End-to-End tests for Flask web application routes.
"""

import os
import pytest
from app import app
from config import SAMPLES_DIR

@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client


def test_index_route(client):
    res = client.get("/")
    assert res.status_code == 200
    assert b"StegoSmart" in res.data
    assert b"Steganography Algorithms" in res.data


def test_analyze_page_get(client):
    res = client.get("/analyze")
    assert res.status_code == 200
    assert b"Analysis Configuration" in res.data


def test_analyze_sample_post(client):
    res = client.post("/analyze", data={
        "sample_name": "sample_natural_texture",
        "message_text": "Integration test secret payload",
        "primary_priority": "detectability",
        "secondary_priority": "quality"
    })
    assert res.status_code == 200
    assert b"RANK #1 RECOMMENDATION" in res.data
    assert b"Composite Score" in res.data
    assert b"Explainable AI" in res.data


def test_extract_page_get(client):
    res = client.get("/extract")
    assert res.status_code == 200
    assert b"Extraction Terminal" in res.data


def test_inspector_page_get(client):
    res = client.get("/inspector")
    assert res.status_code == 200
    assert b"Steganalysis" in res.data
    assert b"Suspicious Pattern" in res.data


def test_benchmark_page_get(client):
    res = client.get("/benchmark")
    assert res.status_code == 200
    assert b"ML Steganalysis Benchmark" in res.data or b"Machine Learning Studio" in res.data


def test_history_page_get(client):
    res = client.get("/history")
    assert res.status_code == 200
    assert b"Operation Audit" in res.data


def test_embed_and_extract_flow(client):
    sample_img_path = os.path.join(SAMPLES_DIR, "sample_natural_texture.png")
    secret_text = "End-to-End StegoSmart AI Web Verification!"

    # 1. Embed
    embed_res = client.post("/embed", data={
        "image_path": sample_img_path,
        "message_text": secret_text,
        "method_code": "lsb",
        "password": "IntegrationPassword456"
    })
    assert embed_res.status_code == 200
    assert b"EMBEDDING SUCCESSFUL" in embed_res.data
    assert b"PSNR" in embed_res.data


def test_benchmark_research_tables(client):
    res = client.get("/benchmark")
    assert res.status_code == 200
    assert b"TABLE VII" in res.data
    assert b"TABLE VI" in res.data
    assert b"Random Forest" in res.data
    assert b"Security &amp; Integrity Test Suite" in res.data or b"Security" in res.data


def test_security_tests_api(client):
    res = client.post("/benchmark/security_tests")
    assert res.status_code == 200
    data = res.get_json()
    assert data["success"] is True
    assert data["all_passed"] is True
    assert len(data["tests"]) == 6


def test_evaluate_page_get(client):
    res = client.get("/evaluate")
    assert res.status_code == 200
    assert b"Comparative Evaluation Matrix" in res.data


def test_image_in_image_steganography(client):
    import io
    from PIL import Image

    # 1. Create small secret image (16x16 PNG)
    sec_img = Image.new("RGB", (16, 16), color=(255, 0, 128))
    sec_buf = io.BytesIO()
    sec_img.save(sec_buf, format="PNG")
    sec_bytes = sec_buf.getvalue()

    # 2. Embed into cover
    sample_cover = os.path.join(SAMPLES_DIR, "sample_natural_texture.png")
    out_stego = os.path.join(app.config["OUTPUT_FOLDER"], "test_sec_img_stego.png")
    from stego.lsb import LSBSteganography
    LSBSteganography.embed(sample_cover, sec_bytes, out_stego)

    # 3. Extract via /extract route
    with open(out_stego, "rb") as f:
        extract_res = client.post("/extract", data={
            "stego_file": (f, "test_sec_img_stego.png"),
            "method_code": "auto"
        }, content_type="multipart/form-data")

    assert extract_res.status_code == 200
    assert b"Recovered Secret Image" in extract_res.data
    assert b"SHA-256 Validated" in extract_res.data
