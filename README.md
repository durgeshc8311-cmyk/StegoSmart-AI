# StegoSmart AI — Intelligent Steganography Method Selector and Image Analysis System

[![Python](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.14-blue.svg)](https://python.org)
[![Framework](https://img.shields.io/badge/Framework-Flask%203.1-black.svg)](https://flask.palletsprojects.com/)
[![Tests](https://img.shields.io/badge/Tests-36%20Passed-brightgreen.svg)]()
[![Security](https://img.shields.io/badge/Security-AES--256--GCM-cyan.svg)]()

> **An evidence-based, explainable cybersecurity web application that analyzes digital cover images, evaluates user operational priorities, and recommends the optimal image steganography algorithm using deterministic rule filtering, multi-criteria scoring, and machine learning.**

---

## 1. Project Overview

Digital image steganography hides secret messages within cover images. However, selecting an appropriate steganographic algorithm is fraught with trade-offs:
- **LSB (Least Significant Bit)** offers immense capacity and fast execution, but is vulnerable to statistical steganalysis (such as Chi-square PoV and RS tests) and is destroyed by lossy compression.
- **DCT (Discrete Cosine Transform)** mid-frequency coefficient quantization shields content from spatial-domain detectors and provides higher geometric stability, but has a constrained capacity.
- **DWT (Discrete Wavelet Transform)** embeds into horizontal detail subbands for multiresolution perceptual transparency, but requires precise floating-point QIM tuning.
- **Adaptive Edge/Texture Steganography** guides embedding into high-variance visual textures and edges where human sensitivity is lowest and natural noise masks modifications, yet requires complex spatial ranking.

**StegoSmart AI** resolves this decision dilemma. Instead of merely presenting a static name, it conducts multi-spectral image characterization (Canny edge density, Laplacian texture variance, Shannon entropy, channel moments) and calculates normalized scores across five user-configured priorities:
1. **Maximum Capacity**
2. **Better Image Quality (PSNR / SSIM)**
3. **Lower Detectability (Steganalysis Resistance)**
4. **Higher Robustness (Transform Stability)**
5. **Fast Computational Speed**

The system produces **natural-language, evidence-backed explanations** citing exact measurements, provides **Scikit-Learn Random Forest feature importances**, embeds and extracts messages with **AES-256-GCM** encryption and **CRC32** integrity, executes forensic **Chi-square / RS steganalysis**, and generates downloadable **audit PDF reports**.

---

## 2. System Architecture

```mermaid
flowchart TD
    A["User Input: Cover Image + Secret Message + Priorities + Optional Password"] --> B["Image Analysis Engine"]
    B --> C["Feature Extraction: Edge Density, Laplacian Variance, Entropy, Histogram"]
    B --> D["Capacity Calculation: LSB, DCT, DWT, Adaptive"]
    
    C --> E["Stage 1: Rule-Based Filtering Engine"]
    D --> E
    E -->|Eliminate ineligibles with explicit reasons| F["Eligible Methods Pool"]
    
    F --> G["Stage 2: Weighted Multi-Criteria Scoring"]
    G --> H["Dynamic Texture & Payload Modulation"]
    H --> I["Composite Recommendation Ranking (#1, #2, #3, #4)"]
    
    I --> J["Explainable AI (XAI) Natural Language Generator"]
    I --> K["Machine Learning Ensemble (Random Forest Predictor)"]
    
    I --> L["Embedding Engine: SSAI Framing + AES-256-GCM + CRC32"]
    L --> M["Stego Image (PNG)"]
    M --> N["Quality Metrics: MSE, PSNR, SSIM, Amplified 20x Diff Map"]
    M --> O["Steganalysis Inspector: Chi-Square PoVs, RS Analysis, Bit-Plane 0"]
    M --> P["Forensic PDF Report Generator (ReportLab)"]
    M --> Q["Extraction Engine: 100% Bit-Exact Recovery & Verification"]
```

---

## 3. Supported Steganography Algorithms

| Method | Domain | Usable Capacity (512x512) | PSNR Baseline | Steganalysis Resistance | Robustness | Speed Score |
|---|---|---|---|---|---|---|
| **LSB** | Spatial | ~98,240 Bytes | ~51–53 dB | Low (Chi-square/RS vulnerable) | Low (Lossless only) | 98/100 |
| **8x8 DCT** | Frequency | ~1,472 Bytes | ~44–46 dB | High (evades spatial Chi-square) | High (mid-freq stability) | 68/100 |
| **Haar DWT** | Wavelet | ~24,512 Bytes | ~43–45 dB | High (wavelet detail masking) | Moderate-High | 65/100 |
| **Adaptive** | Spatial Texture | ~49,088 Bytes | ~52–54 dB | Very High (avoids smooth zones) | Low-Moderate | 62/100 |

### Deterministic Reversible Framing Protocol (SSAI)
All methods employ a unified, standardized binary framing format:
```
[MAGIC: 4 bytes b"SSAI"]
[METHOD_ID: 1 byte (1=LSB, 2=DCT, 3=DWT, 4=Adaptive)]
[FLAGS: 1 byte (bit 0 = is_encrypted)]
[PAYLOAD_LEN: 4 bytes uint32 Big-Endian]
If encrypted:
  [SALT: 16 bytes PBKDF2 salt]
  [NONCE: 12 bytes AES-GCM nonce]
  [CIPHERTEXT + 16-byte AUTH TAG: PAYLOAD_LEN bytes]
Else:
  [PLAINTEXT: PAYLOAD_LEN bytes]
[CRC32: 4 bytes uint32 Big-Endian (calculated over payload)]
```

### Deterministic Adaptive Steganography Strategy
To allow extraction without requiring the original cover image:
1. Local texture energy is computed across the 6 Most Significant Bits (`pixel & 0xFC`).
2. Because 1-bit steganography strictly modifies only bit 0, the MSB texture ranking is strictly invariant before and after embedding (`stego & 0xFC == cover & 0xFC`).
3. Both embedder and extractor derive identical sorted pixel traversal indices via `np.argsort(-texture_score, kind='stable')`.

---

## 4. Project Folder Structure

```
stegosmart-ai/
├── app.py                      # Main Flask application & routes
├── config.py                   # Central configuration & paths
├── database.py                 # SQLite analysis history & audit trail
├── generate_samples.py         # Synthetic sample images generator
├── requirements.txt            # Python package dependencies
├── README.md                   # Complete system documentation
├── .gitignore                  # Git ignore rules
│
├── stego/                      # Steganography implementations
│   ├── __init__.py             # Method registry & capacity calculations
│   ├── lsb.py                  # Lossless LSB embedding & extraction
│   ├── dct.py                  # 8x8 block DCT coefficient QIM
│   ├── dwt.py                  # Haar wavelet LH subband steganography
│   └── adaptive.py             # MSB-invariant edge-adaptive steganography
│
├── analysis/                   # Image diagnostics & forensics
│   ├── __init__.py             # Analysis package exports
│   ├── image_analyzer.py       # Feature extraction (edges, variance, entropy)
│   ├── statistics.py           # Shannon entropy, correlation, skewness, kurtosis
│   ├── bitplane.py             # 8-bitplane decomposition & plane 0 visualizer
│   ├── steganalysis.py         # Chi-square PoV test & RS steganalysis
│   └── image_metrics.py        # MSE, PSNR, SSIM, 20x difference map generator
│
├── recommender/                # Explainable Recommendation Engine
│   ├── __init__.py             # End-to-end pipeline coordinator
│   ├── rule_engine.py          # Stage 1 rule-based filtering
│   ├── scoring.py              # Stage 2 weighted multi-criteria ranking
│   ├── explanations.py         # Natural-language XAI rationale synthesizer
│   └── ml_model.py             # Scikit-Learn Random Forest predictor & benchmark
│
├── security/                   # Cryptography & Upload Protection
│   ├── __init__.py
│   ├── encryption.py           # AES-256-GCM, PBKDF2, framing pack/unpack
│   └── validation.py           # Magic bytes, dimensions, path sanitization
│
├── reporting/                  # Audit Reporting
│   ├── __init__.py
│   └── pdf_report.py           # ReportLab professional PDF generator
│
├── templates/                  # Cyber-themed Jinja2 HTML templates
│   ├── base.html               # Responsive navigation, footer, dark theme
│   ├── index.html              # Home dashboard & algorithm breakdown
│   ├── analyze.html            # Upload, requirements, real-time XAI recommendation
│   ├── embed.html              # Embed results, PSNR/SSIM, difference map
│   ├── extract.html            # Extraction terminal, decryption, CRC verification
│   ├── inspector.html          # Forensic steganalysis laboratory
│   ├── benchmark.html          # ML studio & multi-method live benchmarks
│   └── history.html            # Persistent SQLite operation log
│
├── static/                     # Web assets
│   ├── css/style.css           # Custom dark cyber glassmorphism styling
│   └── js/app.js               # Drag-and-drop, counters, Chart.js wrappers
│
├── tests/                      # Automated unit & integration tests (36 tests)
│   ├── test_lsb.py             # LSB capacity, embedding, extraction
│   ├── test_dct.py             # DCT coefficient stability, round-trip
│   ├── test_dwt.py             # DWT wavelet QIM, round-trip
│   ├── test_adaptive.py        # Adaptive texture ranking, round-trip
│   ├── test_encryption.py      # AES-256-GCM, tampering, password check
│   ├── test_validation.py      # Upload security & path traversal checks
│   ├── test_recommender.py     # Rule engine, weights, XAI, ML model
│   ├── test_metrics.py         # MSE, PSNR, SSIM, steganalysis checks
│   └── test_app.py             # Flask route integration & end-to-end flows
│
├── data/                       # Database & ML model artifacts
├── uploads/                    # User uploaded cover images
│   └── samples/                # Pre-generated synthetic benchmark images
├── outputs/                    # Output stego images & difference maps
└── reports/                    # Generated audit PDF reports
```

---

## 5. Installation and Execution on Windows

### Prerequisites
- Python 3.10, 3.11, 3.12, or 3.14.
- Windows PowerShell or Command Prompt.

### Step 1: Navigate to Project Directory
```powershell
cd C:\Users\91738\.gemini\antigravity\scratch\stegosmart-ai
```

### Step 2: Install Dependencies
```powershell
pip install -r requirements.txt
```

### Step 3: Generate Test Sample Images & Train ML Model
```powershell
python generate_samples.py
python -c "from recommender.ml_model import train_and_save_model; train_and_save_model()"
```

### Step 4: Run the Automated Test Suite (36 Tests)
```powershell
python -m pytest tests/
```
*Expected result:* `36 passed in ~4.12s`.

### Step 5: Start the StegoSmart AI Web Application
```powershell
python app.py
```
Open your web browser and navigate to:
```
http://127.0.0.1:5000
```

---

## 6. Key Features Walkthrough

### A. Image Upload and Feature Extraction
- Drag-and-drop file upload with strict magic-bytes validation (PNG, BMP, JPG, WEBP).
- Instant 1-click test sample loader (`Natural Texture`, `Smooth Gradient`, `Geometric Edges`, `High Entropy`).
- Computes Shannon entropy, Canny edge density ratio, and Laplacian texture variance.
- Visualizes interactive RGB and Luminance histograms via Chart.js.

### B. User Priority Configuration & Stage 1 Rule Filtering
- Choose from 5 user priorities:
  - **Maximum Capacity**
  - **Better Image Quality (PSNR/SSIM)**
  - **Lower Detectability (Security)**
  - **Higher Robustness (Transformations)**
  - **Fast Execution Speed**
- Stage 1 Rule Engine checks image format (eliminating lossy formats), verifies payload vs usable capacity, and provides explicit disqualification reasons for excluded methods.

### C. Explainable Recommendation Engine (XAI)
- Calculates normalized composite scores (0–100) combining capacity, visual fidelity, detectability resistance, robustness, and speed.
- Dynamically modulates scores based on image features (e.g., Adaptive gets an edge-masking bonus when edge density exceeds 8%).
- Generates natural-language rationales answering:
  - *Why was the top method selected?*
  - *Which image features influenced the decision?*
  - *Which user priorities were satisfied?*
  - *What are its known limitations and forensic risks?*
  - *Why did each alternative rank lower?*

### D. Machine Learning Predictor
- Random Forest ensemble classifier and regressor trained on empirical steganographic benchmarks.
- Predicts recommended method class, confidence probability, and expected PSNR in dB.
- Displays interactive feature importances (e.g. `payload_ratio: 28.8%`, `weight_detectability: 13.3%`).

### E. Message Embedding & Quality Evaluation
- Embeds with user-chosen or recommended method.
- Optional authenticated AES-256-GCM encryption with PBKDF2-HMAC-SHA256 (100,000 iterations).
- Generates a **20x amplified difference map** highlighting exact modified pixels.
- Measures real **MSE**, **PSNR (dB)**, **SSIM**, and execution latency in milliseconds.
- Provides 1-click download of the lossless stego image.

### F. Message Extraction & Integrity Verification
- Auto-detects embedding algorithm from the SSAI binary header.
- Verifies CRC32 checksum over the payload.
- Decrypts ciphertext with provided password; rejects wrong passwords safely with `DecryptionError`.
- Copy plaintext to clipboard or download as `.txt`.

### G. Steganalysis Laboratory
- **Chi-Square PoV Test**: Detects artificial equalization between adjacent pixel pairs ($2k$ and $2k+1$).
- **RS Steganalysis (Fridrich et al.)**: Measures $R_M, S_M, R_{-M}, S_{-M}$ and estimates spatial LSB embedding rate.
- **Bit-Plane Decomposition**: Extracts and displays Bit-Plane 0 (LSB noise pattern) alongside Bit-Plane 7 (MSB visual structure).
- Categorizes findings into Clean, Borderline, or Suspicious with scientific disclaimers.

### H. Forensic PDF Reports
- Generates formal multi-page PDF audit reports using ReportLab.
- Contains metadata, image diagnostics, priority weights, ranked score tables, XAI rationales, and measured PSNR/SSIM metrics.

---

## 7. Forensic Disclaimers & Known Limitations

1. **Probabilistic Nature of Steganalysis:** Statistical anomalies (such as Chi-square PoV equalization) suggest potential steganographic content but do not constitute definitive proof. Synthetic noise, dithering, or gradient quantization in clean images can trigger false positives. Conversely, low-rate adaptive steganography confined to edges may evade spatial detectors.
2. **Reversibility Constraint:** High-fidelity steganography requires lossless image formats (PNG, BMP). Applying lossy JPEG compression will alter spatial least significant bits and DCT rounding, corrupting the payload.
3. **Capacity Constraints:** Frequency-domain methods (DCT and DWT) possess significantly smaller byte capacities than spatial LSB. Always verify image dimensions when embedding large files.

---

## 8. License & Academic Attribution
Developed for educational, cybersecurity, and digital forensics research. Built with Python, Flask, Pillow, NumPy, SciPy, PyWavelets, OpenCV, Scikit-Learn, and ReportLab.


Made by Durgesh Chaudhari