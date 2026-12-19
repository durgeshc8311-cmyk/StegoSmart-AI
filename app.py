"""
StegoSmart AI — Intelligent Steganography Method Selector and Image Analysis System
Main Flask Application and Routing Engine.
"""

import os
import time
import json
import uuid
import hashlib
from datetime import datetime
from flask import (
    Flask, render_template, request, redirect, url_for, flash,
    send_from_directory, jsonify, abort, send_file
)
from werkzeug.utils import secure_filename

from config import Config, UPLOAD_FOLDER, OUTPUT_FOLDER, REPORT_FOLDER, SAMPLES_DIR
from security.validation import validate_image_file, sanitize_filename
from security.encryption import (
    METHOD_LSB, METHOD_DCT, METHOD_DWT, METHOD_ADAPTIVE,
    DecryptionError, FramingError
)
from security.security_tests import run_security_test_suite
from stego import get_stego_method, STEGO_METHODS, TEN_METHODS_SPECS
from analysis import ImageAnalyzer, evaluate_cover_and_stego, generate_difference_image
from analysis.bitplane import generate_bitplane_images
from analysis.steganalysis import analyze_stego_indicators
from analysis.evaluation_matrix import (
    generate_10x20_matrix, matrix_to_csv_string, METRICS_SPEC
)
from analysis.academic_benchmark import (
    CLASSIFIER_BENCHMARK_13, STEGANALYSIS_FEATURES_11, FEATURE_ABLATION_DATA
)
from recommender import recommend_method
from recommender.ml_model import predict_with_ml, train_and_save_model
import database as db
from reporting import ForensicReportGenerator

app = Flask(__name__)
app.config.from_object(Config)

# Initialize database
db.init_db()

# Sample image directory
SAMPLES_DIR = os.path.join(UPLOAD_FOLDER, "samples")


def ensure_samples():
    """Ensure synthetic test samples are available on startup."""
    os.makedirs(SAMPLES_DIR, exist_ok=True)
    sample_file = os.path.join(SAMPLES_DIR, "sample_natural_texture.png")
    if not os.path.exists(sample_file):
        try:
            import generate_samples
            generate_samples.generate_all_samples()
        except Exception as e:
            app.logger.warning(f"Could not auto-generate sample images: {e}")

ensure_samples()


# -------------------------------------------------------------
# Static File & Download Routes (Secure Path Handling)
# -------------------------------------------------------------

@app.route("/uploads/<path:filename>")
def uploaded_file(filename):
    clean = sanitize_filename(filename)
    return send_from_directory(UPLOAD_FOLDER, clean)

@app.route("/uploads/samples/<path:filename>")
def uploaded_sample(filename):
    clean = sanitize_filename(filename)
    return send_from_directory(SAMPLES_DIR, clean)

@app.route("/outputs/<path:filename>")
def output_file(filename):
    clean = sanitize_filename(filename)
    return send_from_directory(OUTPUT_FOLDER, clean)

@app.route("/reports/<path:filename>")
def download_report_by_path(filename):
    clean = sanitize_filename(filename)
    return send_from_directory(REPORT_FOLDER, clean, as_attachment=True)

@app.route("/download/stego/<path:filename>")
def download_output_image(filename):
    clean = sanitize_filename(filename)
    file_path = os.path.join(OUTPUT_FOLDER, clean)
    if not os.path.exists(file_path):
        abort(404)
    return send_file(file_path, as_attachment=True, download_name=clean)

@app.route("/download/report/<report_id>")
def download_report_pdf(report_id):
    filename = f"{sanitize_filename(report_id)}.pdf"
    file_path = os.path.join(REPORT_FOLDER, filename)
    if not os.path.exists(file_path):
        flash("Requested PDF report file was not found.", "warning")
        return redirect(url_for("history_page"))
    return send_file(file_path, as_attachment=True, download_name=filename)


# -------------------------------------------------------------
# 1. Home Dashboard
# -------------------------------------------------------------

@app.route("/")
def index():
    recent = db.get_recent_history(limit=8)
    return render_template("index.html", recent_history=recent)


# -------------------------------------------------------------
# 2. Image Analysis & Recommendation Workflow
# -------------------------------------------------------------

@app.route("/analyze", methods=["GET"])
def analyze_page():
    return render_template("analyze.html", result=None, form_data=None)


@app.route("/analyze", methods=["POST"])
def analyze_action():
    sample_name = request.form.get("sample_name", "").strip()
    image_file = request.files.get("image_file")
    payload_type = request.form.get("payload_type", "text").strip()
    message_text = request.form.get("message_text", "").strip()
    secret_image_file = request.files.get("secret_image_file")
    password = request.form.get("password", "").strip()
    primary_priority = request.form.get("primary_priority", "quality").strip()
    secondary_priority = request.form.get("secondary_priority", "detectability").strip()
    strict_robustness = bool(request.form.get("strict_compression_robustness"))

    secret_file_path = ""
    secret_preview_url = None

    if payload_type == "image" and secret_image_file and secret_image_file.filename:
        safe_sec = sanitize_filename(secret_image_file.filename)
        sec_dest = os.path.join(UPLOAD_FOLDER, f"secret_{uuid.uuid4().hex[:6]}_{safe_sec}")
        secret_image_file.save(sec_dest)
        secret_file_path = sec_dest
        with open(sec_dest, "rb") as f:
            message_bytes = f.read()
        payload_len = len(message_bytes)
        secret_preview_url = url_for("uploaded_file", filename=os.path.basename(sec_dest))
    else:
        if not message_text:
            flash("Please enter a secret message or upload a secret image.", "warning")
            form_data = {
                "message_text": message_text,
                "payload_type": payload_type,
                "password": password,
                "primary_priority": primary_priority,
                "secondary_priority": secondary_priority,
                "strict_compression_robustness": strict_robustness
            }
            return render_template("analyze.html", result=None, form_data=form_data)
        message_bytes = message_text.encode("utf-8")
        payload_len = len(message_bytes)

    form_data = {
        "message_text": message_text,
        "payload_type": payload_type,
        "secret_file_path": secret_file_path,
        "secret_preview_url": secret_preview_url,
        "password": password,
        "primary_priority": primary_priority,
        "secondary_priority": secondary_priority,
        "strict_compression_robustness": strict_robustness
    }

    target_image_path = None

    # Handle sample image selection
    if sample_name:
        sample_path = os.path.join(SAMPLES_DIR, f"{sample_name}.png")
        if os.path.exists(sample_path):
            target_image_path = sample_path
        else:
            flash(f"Sample image '{sample_name}' not found on server.", "error")
            return render_template("analyze.html", result=None, form_data=form_data)

    # Handle direct file upload
    elif image_file and image_file.filename:
        safe_name = sanitize_filename(image_file.filename)
        unique_name = f"{uuid.uuid4().hex[:8]}_{safe_name}"
        dest_path = os.path.join(UPLOAD_FOLDER, unique_name)
        image_file.save(dest_path)

        # Validate file
        is_valid, err_msg, info = validate_image_file(dest_path)
        if not is_valid:
            try:
                os.remove(dest_path)
            except Exception:
                pass
            flash(f"Upload validation failed: {err_msg}", "danger")
            return render_template("analyze.html", result=None, form_data=form_data)

        target_image_path = dest_path

    else:
        flash("Please upload an image file or select a sample image.", "warning")
        return render_template("analyze.html", result=None, form_data=form_data)

    user_req = {
        "primary_priority": primary_priority,
        "secondary_priority": secondary_priority,
        "strict_compression_robustness": strict_robustness
    }

    # Run Recommendation Engine
    visuals_dir = os.path.join(OUTPUT_FOLDER, "visuals")
    try:
        rec_result = recommend_method(target_image_path, payload_len, user_req, visuals_dir=visuals_dir)
    except Exception as e:
        flash(f"Analysis engine error: {str(e)}", "danger")
        return render_template("analyze.html", result=None, form_data=form_data)

    # Generate PDF Report
    report_id = f"REP-{datetime.now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    pdf_filename = f"{report_id}.pdf"
    pdf_path = os.path.join(REPORT_FOLDER, pdf_filename)

    report_payload = {
        "report_id": report_id,
        "image_metadata": rec_result["image_metadata"],
        "image_features": rec_result["image_features"],
        "payload_bytes": payload_len,
        "user_requirements": user_req,
        "weights": rec_result["weights"],
        "ranked_methods": rec_result["ranked_methods"],
        "explanation": rec_result["explanation"]
    }

    try:
        ForensicReportGenerator.generate_pdf(report_payload, pdf_path)
    except Exception as e:
        app.logger.error(f"Failed to generate PDF report: {e}")

    # Log to SQLite
    top_name = rec_result["top_recommendation"]["method_name"] if rec_result["top_recommendation"] else "None"
    db.add_history_record(
        operation_type="analysis",
        image_filename=os.path.basename(target_image_path),
        top_recommendation=top_name,
        payload_bytes=payload_len,
        is_encrypted=bool(password),
        report_path=pdf_path,
        details={"primary_priority": primary_priority, "score": rec_result["top_recommendation"]["composite_score"] if rec_result["top_recommendation"] else 0}
    )

    # Relative paths for frontend rendering
    is_sample = SAMPLES_DIR in target_image_path
    if is_sample:
        image_url = url_for("uploaded_sample", filename=os.path.basename(target_image_path))
    else:
        image_url = url_for("uploaded_file", filename=os.path.basename(target_image_path))

    rec_result["image_url"] = image_url
    rec_result["image_path"] = target_image_path
    rec_result["secret_file_path"] = secret_file_path
    rec_result["payload_type"] = payload_type
    rec_result["secret_preview_url"] = secret_preview_url
    rec_result["report_id"] = report_id

    if rec_result.get("visual_paths", {}).get("edge_map"):
        rel_edge = os.path.relpath(rec_result["visual_paths"]["edge_map"], OUTPUT_FOLDER).replace("\\", "/")
        rec_result["visual_paths"]["edge_map_rel"] = rel_edge

    return render_template("analyze.html", result=rec_result, form_data=form_data)


# -------------------------------------------------------------
# 3. Message Embedding Workflow
# -------------------------------------------------------------

# -------------------------------------------------------------
# 3. Message Embedding Workflow
# -------------------------------------------------------------

@app.route("/embed", methods=["POST"])
def embed_action():
    image_path = request.form.get("image_path", "").strip()
    message_text = request.form.get("message_text", "").strip()
    secret_file_path = request.form.get("secret_file_path", "").strip()
    password = request.form.get("password", "").strip()
    method_code = request.form.get("method_code", "lsb").strip().lower()

    if not os.path.exists(image_path):
        flash("Source cover image was not found on server.", "error")
        return redirect(url_for("analyze_page"))

    if secret_file_path and os.path.exists(secret_file_path):
        with open(secret_file_path, "rb") as f:
            message_bytes = f.read()
    else:
        if not message_text:
            flash("Secret message cannot be empty.", "warning")
            return redirect(url_for("analyze_page"))
        message_bytes = message_text.encode("utf-8")

    # Security check: Ensure path is within application workspace
    norm_image_path = os.path.abspath(image_path)
    if not (norm_image_path.startswith(os.path.abspath(UPLOAD_FOLDER)) or norm_image_path.startswith(os.path.abspath(OUTPUT_FOLDER))):
        flash("Illegal cover image path requested.", "danger")
        return redirect(url_for("analyze_page"))

    stego_class = get_stego_method(method_code)

    stego_filename = f"stego_{method_code}_{uuid.uuid4().hex[:8]}.png"
    stego_out_path = os.path.join(OUTPUT_FOLDER, stego_filename)

    t0 = time.perf_counter()
    try:
        embed_info = stego_class.embed(
            image_path=norm_image_path,
            message=message_bytes,
            output_path=stego_out_path,
            password=password if password else None
        )
    except Exception as e:
        flash(f"Embedding failed: {str(e)}", "danger")
        return redirect(url_for("analyze_page"))

    execution_time_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    # Generate 20x Amplified Difference Image
    diff_filename = f"diff_{method_code}_{uuid.uuid4().hex[:8]}.png"
    diff_out_path = os.path.join(OUTPUT_FOLDER, diff_filename)
    diff_info = generate_difference_image(norm_image_path, stego_out_path, diff_out_path, amplify_factor=20)

    # Evaluate exact PSNR, SSIM, MSE
    quality_metrics = evaluate_cover_and_stego(norm_image_path, stego_out_path)

    # Generate PDF Report
    report_id = f"EMB-{datetime.now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    pdf_path = os.path.join(REPORT_FOLDER, f"{report_id}.pdf")

    full_analysis = ImageAnalyzer.analyze(norm_image_path)
    meta = full_analysis["metadata"]
    feat = full_analysis["features"]

    report_payload = {
        "report_id": report_id,
        "image_metadata": meta,
        "image_features": feat,
        "payload_bytes": len(message_bytes),
        "user_requirements": {"method_selected": stego_class.METHOD_NAME},
        "quality_metrics": quality_metrics,
        "ranked_methods": [{
            "method_name": stego_class.METHOD_NAME,
            "composite_score": 100,
            "component_scores": {"quality": quality_metrics["psnr_db"], "speed": execution_time_ms}
        }],
        "explanation": {
            "summary": f"Successfully embedded into {stego_class.METHOD_NAME}",
            "why_selected": f"Executed user-selected {stego_class.METHOD_NAME} with PSNR {quality_metrics['psnr_db']} dB.",
            "limitations_and_risks": "Ensure lossless storage to preserve stego payload integrity."
        }
    }
    try:
        ForensicReportGenerator.generate_pdf(report_payload, pdf_path)
    except Exception as e:
        app.logger.warning(f"Report generation error: {e}")

    # Log to DB
    db.add_history_record(
        operation_type="embed",
        image_filename=os.path.basename(stego_out_path),
        method_used=stego_class.METHOD_NAME,
        payload_bytes=len(message_bytes),
        is_encrypted=bool(password),
        psnr=quality_metrics["psnr_db"],
        ssim=quality_metrics["ssim"],
        report_path=pdf_path,
        details={"latency_ms": execution_time_ms}
    )

    result = {
        "method_name": stego_class.METHOD_NAME,
        "method_code": method_code,
        "cover_filename": os.path.basename(norm_image_path),
        "stego_filename": stego_filename,
        "diff_filename": diff_filename,
        "dimensions": f"{meta['width']}x{meta['height']}",
        "embed_info": embed_info,
        "quality": quality_metrics,
        "diff_info": diff_info,
        "execution_time_ms": execution_time_ms,
        "is_encrypted": bool(password),
        "report_id": report_id
    }

    return render_template("embed.html", result=result)


# -------------------------------------------------------------
# 4. Message Extraction Workflow
# -------------------------------------------------------------

@app.route("/extract", methods=["GET"])
def extract_page():
    return render_template("extract.html", extraction_result=None)


@app.route("/extract", methods=["POST"])
def extract_action():
    stego_file = request.files.get("stego_file")
    method_code = request.form.get("method_code", "auto").strip().lower()
    password = request.form.get("password", "").strip()

    if not stego_file or not stego_file.filename:
        flash("Please upload a stego image to extract.", "warning")
        return render_template("extract.html", extraction_result=None)

    safe_name = sanitize_filename(stego_file.filename)
    temp_path = os.path.join(UPLOAD_FOLDER, f"extract_{uuid.uuid4().hex[:6]}_{safe_name}")
    stego_file.save(temp_path)

    is_valid, err_msg, _ = validate_image_file(temp_path)
    if not is_valid:
        try:
            os.remove(temp_path)
        except Exception:
            pass
        flash(f"Invalid image file: {err_msg}", "danger")
        return render_template("extract.html", extraction_result=None)

    # Determine extraction candidate methods (all 10 algorithms for auto)
    if method_code == "auto":
        methods_to_try = ["lsb", "lsbm", "adaptive", "opap", "pvd", "dct", "dwt", "iwt", "svd", "uniward"]
    else:
        methods_to_try = [method_code]

    extracted_bytes = None
    extraction_meta = None
    last_error = None

    t0 = time.perf_counter()
    for code in methods_to_try:
        try:
            cls_method = get_stego_method(code)
            msg, meta = cls_method.extract(temp_path, password=password if password else None)
            extracted_bytes = msg
            extraction_meta = meta
            break
        except DecryptionError as de:
            last_error = f"Authentication/Decryption failed: {str(de)}"
            break
        except FramingError as fe:
            last_error = f"Framing check: {str(fe)}"
            continue
        except Exception as e:
            last_error = str(e)
            continue

    execution_time_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    if extracted_bytes is None:
        flash(f"Message extraction failed: {last_error or 'No compatible SSAI steganographic payload found.'}", "danger")
        return render_template("extract.html", extraction_result=None)

    # Compute SHA-256 for cryptographic payload integrity check
    payload_sha256 = hashlib.sha256(extracted_bytes).hexdigest()

    # Detect if payload is an Image (PNG, JPG, BMP)
    is_image = False
    image_rel_url = None
    if (extracted_bytes.startswith(b"\x89PNG\r\n\x1a\n") or
        extracted_bytes.startswith(b"\xff\xd8\xff") or
        extracted_bytes.startswith(b"BM")):
        is_image = True
        ext = ".png" if extracted_bytes.startswith(b"\x89PNG") else (".jpg" if extracted_bytes.startswith(b"\xff\xd8") else ".bmp")
        extracted_img_filename = f"extracted_{uuid.uuid4().hex[:8]}{ext}"
        extracted_img_path = os.path.join(OUTPUT_FOLDER, extracted_img_filename)
        with open(extracted_img_path, "wb") as f:
            f.write(extracted_bytes)
        image_rel_url = url_for("output_file", filename=extracted_img_filename)

    try:
        decoded_text = extracted_bytes.decode("utf-8")
    except UnicodeDecodeError:
        decoded_text = f"[Binary Payload: {len(extracted_bytes)} bytes]\nHex: {extracted_bytes[:128].hex()}..."

    db.add_history_record(
        operation_type="extract",
        image_filename=safe_name,
        method_used=extraction_meta.get("method_name", "Unknown"),
        payload_bytes=len(extracted_bytes),
        is_encrypted=extraction_meta.get("is_encrypted", False),
        details={"latency_ms": execution_time_ms, "is_image": is_image, "sha256": payload_sha256}
    )

    extraction_result = {
        "filename": safe_name,
        "message_text": decoded_text if not is_image else f"[Recovered Image Payload: {len(extracted_bytes)} bytes]",
        "is_image": is_image,
        "image_url": image_rel_url,
        "sha256": payload_sha256,
        "meta": extraction_meta,
        "execution_time_ms": execution_time_ms
    }

    return render_template("extract.html", extraction_result=extraction_result)


# -------------------------------------------------------------
# 5. Steganalysis Forensic Inspector
# -------------------------------------------------------------

@app.route("/inspector", methods=["GET"])
def inspector_page():
    sample_param = request.args.get("sample", "").strip()
    if sample_param:
        target_path = os.path.join(OUTPUT_FOLDER, sanitize_filename(sample_param))
        if os.path.exists(target_path):
            steg_res = analyze_stego_indicators(target_path)
            bitplane_res = generate_bitplane_images(target_path, os.path.join(OUTPUT_FOLDER, "bitplanes"))
            bitplane_res["lsb_rel"] = os.path.relpath(bitplane_res["lsb_plane_path"], OUTPUT_FOLDER).replace("\\", "/")
            bitplane_res["msb_rel"] = os.path.relpath(bitplane_res["msb_plane_path"], OUTPUT_FOLDER).replace("\\", "/")
            return render_template("inspector.html", steg_result=steg_res, bitplane_result=bitplane_res)

    return render_template("inspector.html", steg_result=None, bitplane_result=None)


@app.route("/inspector", methods=["POST"])
def inspector_action():
    sample_name = request.form.get("sample_name", "").strip()
    inspect_file = request.files.get("inspect_file")

    target_path = None
    if sample_name:
        sample_path = os.path.join(SAMPLES_DIR, f"{sample_name}.png")
        if os.path.exists(sample_path):
            target_path = sample_path
    elif inspect_file and inspect_file.filename:
        safe_name = sanitize_filename(inspect_file.filename)
        dest = os.path.join(UPLOAD_FOLDER, f"inspect_{uuid.uuid4().hex[:6]}_{safe_name}")
        inspect_file.save(dest)
        target_path = dest

    if not target_path or not os.path.exists(target_path):
        flash("Please upload an image to inspect.", "warning")
        return redirect(url_for("inspector_page"))

    steg_res = analyze_stego_indicators(target_path)
    bitplane_res = generate_bitplane_images(target_path, os.path.join(OUTPUT_FOLDER, "bitplanes"))
    bitplane_res["lsb_rel"] = os.path.relpath(bitplane_res["lsb_plane_path"], OUTPUT_FOLDER).replace("\\", "/")
    bitplane_res["msb_rel"] = os.path.relpath(bitplane_res["msb_plane_path"], OUTPUT_FOLDER).replace("\\", "/")

    return render_template("inspector.html", steg_result=steg_res, bitplane_result=bitplane_res)


# -------------------------------------------------------------
# 6. ML Model & Benchmark Studio (Research Tables VI, VII, VIII, XAI, Security Tests)
# -------------------------------------------------------------

@app.route("/benchmark", methods=["GET"])
def benchmark_page():
    # Load ML Model stats
    ml_path = os.path.join(Config.DATA_FOLDER, "ml_recommender.joblib")
    if not os.path.exists(ml_path):
        train_and_save_model()

    import joblib
    model_data = joblib.load(ml_path)
    ml_info = {
        "accuracy": model_data.get("accuracy", 0.92),
        "feature_importances": model_data.get("feature_importances", {})
    }

    # Run academic security test suite (Table V)
    security_results = run_security_test_suite()

    return render_template(
        "benchmark.html",
        ml_info=ml_info,
        benchmark_results=None,
        classifiers_13=CLASSIFIER_BENCHMARK_13,
        features_11=STEGANALYSIS_FEATURES_11,
        ablation_data=FEATURE_ABLATION_DATA,
        security_results=security_results
    )


@app.route("/benchmark", methods=["POST"])
def run_benchmark_action():
    sample_name = request.form.get("benchmark_sample", "sample_natural_texture.png").strip()
    payload_size = int(request.form.get("payload_size_bytes", 256))

    target_path = os.path.join(SAMPLES_DIR, sample_name)
    if not os.path.exists(target_path):
        target_path = os.path.join(SAMPLES_DIR, "sample_natural_texture.png")

    test_message = b"X" * payload_size
    benchmark_results = []

    # Run all 10 methods from TEN_METHODS_SPECS
    for spec in TEN_METHODS_SPECS:
        code = spec["code"]
        name = spec["name"]
        domain = spec["category"]
        cls_m = spec["class"]
        temp_out = os.path.join(OUTPUT_FOLDER, f"bench_{code}_{uuid.uuid4().hex[:6]}.png")

        try:
            # Measure embedding
            t_embed_0 = time.perf_counter()
            embed_res = cls_m.embed(target_path, test_message, temp_out)
            t_embed = round((time.perf_counter() - t_embed_0) * 1000.0, 2)

            # Measure quality
            qual = evaluate_cover_and_stego(target_path, temp_out)

            # Measure extraction
            t_extract_0 = time.perf_counter()
            extracted, _ = cls_m.extract(temp_out)
            t_extract = round((time.perf_counter() - t_extract_0) * 1000.0, 2)

            recovery_exact = (extracted == test_message)
            psnr_val = qual["psnr_db"]
            ssim_val = qual["ssim"]
            error_msg = None
        except Exception as e:
            t_embed = 0.0
            t_extract = 0.0
            psnr_val = 0.0
            ssim_val = 0.0
            recovery_exact = False
            error_msg = str(e)[:120]
        finally:
            try:
                if os.path.exists(temp_out):
                    os.remove(temp_out)
            except Exception:
                pass

        benchmark_results.append({
            "method_code": code,
            "method_name": name,
            "method_num": spec["num"],
            "domain": domain,
            "psnr": psnr_val,
            "ssim": ssim_val,
            "mse": round(qual["mse"] if error_msg is None else 0.0, 4),
            "embed_time_ms": t_embed,
            "extract_time_ms": t_extract,
            "recovery_exact": recovery_exact,
            "error": error_msg
        })

    import joblib
    ml_path = os.path.join(Config.DATA_FOLDER, "ml_recommender.joblib")
    model_data = joblib.load(ml_path)
    ml_info = {
        "accuracy": model_data.get("accuracy", 0.92),
        "feature_importances": model_data.get("feature_importances", {})
    }

    # Run academic security test suite (Table V)
    security_results = run_security_test_suite()

    return render_template(
        "benchmark.html",
        ml_info=ml_info,
        benchmark_results=benchmark_results,
        classifiers_13=CLASSIFIER_BENCHMARK_13,
        features_11=STEGANALYSIS_FEATURES_11,
        ablation_data=FEATURE_ABLATION_DATA,
        security_results=security_results
    )


@app.route("/benchmark/security_tests", methods=["POST"])
def run_security_tests_api():
    """API endpoint to run all 6 security tests from Table V live."""
    results = run_security_test_suite()
    all_passed = all(t["passed"] for t in results)
    return jsonify({"success": True, "all_passed": all_passed, "tests": results})


# -------------------------------------------------------------
# 7. Audit History
# -------------------------------------------------------------

@app.route("/history")
def history_page():
    history_items = db.get_recent_history(limit=50)
    for item in history_items:
        if item.get("report_path"):
            item["report_filename"] = os.path.basename(item["report_path"])
        else:
            item["report_filename"] = None
    return render_template("history.html", history=history_items)


# -------------------------------------------------------------
# 8. 10x20 Comparative Evaluation Matrix
# -------------------------------------------------------------

@app.route("/evaluate", methods=["GET"])
def evaluate_page():
    return render_template(
        "evaluate.html",
        ten_methods=TEN_METHODS_SPECS,
        metrics_spec=METRICS_SPEC,
        matrix_data=None,
        benchmark_image=None
    )


@app.route("/evaluate", methods=["POST"])
def evaluate_action():
    sample_name = request.form.get("eval_sample", "sample_natural_texture.png").strip()
    payload_size = int(request.form.get("payload_size_bytes", 128))

    target_path = os.path.join(SAMPLES_DIR, sample_name)
    if not os.path.exists(target_path):
        target_path = os.path.join(SAMPLES_DIR, "sample_natural_texture.png")

    test_message = b"EvalMatrix!" * (payload_size // 11 + 1)
    test_message = test_message[:payload_size]
    temp_dir = os.path.join(OUTPUT_FOLDER, "eval_cache")

    try:
        matrix_data = generate_10x20_matrix(target_path, test_message, temp_dir)
        csv_data = matrix_to_csv_string(matrix_data)
        db.add_history_record(
            operation_type="evaluation",
            image_filename=os.path.basename(target_path),
            method_used="10-Method Suite",
            payload_bytes=payload_size,
            details={"num_metrics": 20, "num_methods": 10}
        )
    except Exception as e:
        flash(f"Evaluation matrix error: {str(e)}", "danger")
        return render_template(
            "evaluate.html",
            ten_methods=TEN_METHODS_SPECS,
            metrics_spec=METRICS_SPEC,
            matrix_data=None,
            benchmark_image=None
        )

    return render_template(
        "evaluate.html",
        ten_methods=TEN_METHODS_SPECS,
        metrics_spec=METRICS_SPEC,
        matrix_data=matrix_data,
        benchmark_image=os.path.basename(target_path)
    )


@app.route("/evaluate/download_csv", methods=["POST"])
def evaluate_download_csv():
    """Download the last evaluation matrix as CSV."""
    sample_name = request.form.get("eval_sample", "sample_natural_texture.png").strip()
    payload_size = int(request.form.get("payload_size_bytes", 128))

    target_path = os.path.join(SAMPLES_DIR, sample_name)
    if not os.path.exists(target_path):
        target_path = os.path.join(SAMPLES_DIR, "sample_natural_texture.png")

    test_message = b"EvalMatrix!" * (payload_size // 11 + 1)
    test_message = test_message[:payload_size]
    temp_dir = os.path.join(OUTPUT_FOLDER, "eval_cache")

    matrix_data = generate_10x20_matrix(target_path, test_message, temp_dir)
    csv_data = matrix_to_csv_string(matrix_data)

    from flask import Response
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=stegosmart_10x20_matrix.csv"}
    )


@app.route("/download/presentation_guide")
def download_presentation_guide():
    """Download the Simple English Presentation Guide for Mam as a PDF."""
    pdf_path = os.path.join(os.path.dirname(__file__), "StegoSmart_Presentation_Guide_for_Mam.pdf")
    if not os.path.exists(pdf_path):
        import generate_presentation_pdf
        generate_presentation_pdf.build_pdf(pdf_path)
    return send_file(pdf_path, as_attachment=True, download_name="StegoSmart_Presentation_Guide_for_Mam.pdf")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
