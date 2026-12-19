import os
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether, HRFlowable
)
from reportlab.pdfgen import canvas

class NumberedCanvas(canvas.Canvas):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_decorations(num_pages)
            super().showPage()
        super().save()

    def draw_page_decorations(self, page_count):
        self.saveState()
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#64748B"))
        
        # Header (Pages 2+)
        if self._pageNumber > 1:
            self.drawString(36, 11 * inch - 26, "StegoSmart AI — Presentation & Viva Guide for Faculty Review")
            self.setStrokeColor(colors.HexColor("#CBD5E1"))
            self.setLineWidth(0.5)
            self.line(36, 11 * inch - 30, 8.5 * inch - 36, 11 * inch - 30)
            
        # Footer
        footer_text = f"Page {self._pageNumber} of {page_count}"
        self.drawRightString(8.5 * inch - 36, 20, footer_text)
        self.drawString(36, 20, "CONFIDENTIAL & ACADEMIC — StegoSmart AI Final Year Capstone Project")
        self.setStrokeColor(colors.HexColor("#E2E8F0"))
        self.setLineWidth(0.5)
        self.line(36, 28, 8.5 * inch - 36, 28)
        self.restoreState()


def build_pdf(filename="StegoSmart_Presentation_Guide_for_Mam.pdf"):
    pdf_path = os.path.abspath(filename)
    doc = SimpleDocTemplate(
        pdf_path,
        pagesize=letter,
        leftMargin=36,
        rightMargin=36,
        topMargin=40,
        bottomMargin=38
    )

    styles = getSampleStyleSheet()

    # Custom Color Palette
    PRIMARY = colors.HexColor("#0F172A")    # Deep Slate
    AMBER = colors.HexColor("#D97706")      # Warm Amber Gold
    AMBER_BG = colors.HexColor("#FEF3C7")   # Light Amber Background
    MUTED = colors.HexColor("#475569")      # Neutral Text
    BORDER = colors.HexColor("#E2E8F0")     # Light Border
    ACCENT_BG = colors.HexColor("#F8FAFC")  # Off-white Card BG
    EMERALD = colors.HexColor("#059669")    # Success Green

    # Typography Styles
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=20,
        leading=24,
        textColor=PRIMARY
    )
    
    sub_title_style = ParagraphStyle(
        'DocSubTitle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=10,
        leading=14,
        textColor=AMBER
    )

    h1_style = ParagraphStyle(
        'SecHeading',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=12,
        leading=16,
        textColor=PRIMARY,
        spaceBefore=10,
        spaceAfter=4
    )

    body_style = ParagraphStyle(
        'BodyDark',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=8.5,
        leading=12,
        textColor=PRIMARY
    )

    body_muted = ParagraphStyle(
        'BodyMuted',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=8,
        leading=11.5,
        textColor=MUTED
    )

    quote_style = ParagraphStyle(
        'SpeechQuote',
        parent=styles['Normal'],
        fontName='Helvetica-Oblique',
        fontSize=8.5,
        leading=12.5,
        textColor=colors.HexColor("#1E293B")
    )

    qa_q = ParagraphStyle(
        'QAQuestion',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=9,
        leading=12.5,
        textColor=AMBER
    )

    qa_a = ParagraphStyle(
        'QAAnswer',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=8.5,
        leading=12,
        textColor=PRIMARY
    )

    step_title = ParagraphStyle(
        'StepTitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=9,
        leading=12,
        textColor=PRIMARY
    )

    story = []

    # Title Banner Block
    banner_data = [
        [
            Paragraph("<b>StegoSmart AI</b> — Faculty Viva & Demo Presentation Guide", title_style),
            Paragraph("<b>ACADEMIC REVIEW</b><br/>Final Year Project", ParagraphStyle('RBadge', parent=sub_title_style, alignment=2))
        ],
        [
            Paragraph("<b>A Clear, Simple-English Guide to Presenting Your Steganography & Steganalysis System</b>", sub_title_style),
            Paragraph("v2.4 &bull; 10 Algorithms &bull; 20 Metrics", ParagraphStyle('RMeta', parent=body_muted, alignment=2))
        ]
    ]
    banner_table = Table(banner_data, colWidths=[380, 160])
    banner_table.setStyle(TableStyle([
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 2),
        ('TOPPADDING', (0, 0), (-1, -1), 0),
        ('LEFTPADDING', (0, 0), (-1, -1), 0),
        ('RIGHTPADDING', (0, 0), (-1, -1), 0),
    ]))
    story.append(banner_table)
    story.append(Spacer(1, 4))
    story.append(HRFlowable(width="100%", thickness=1.5, color=AMBER, spaceBefore=4, spaceAfter=8))

    # SECTION 1: Introduction
    story.append(Paragraph("1. Introduction (Say this to start)", h1_style))
    speech_1 = (
        "&ldquo;Good morning / afternoon, Mam. My project is <b>StegoSmart: An Intelligent Steganography "
        "Method Selector and Image Steganalysis System</b>.<br/><br/>"
        "In cybersecurity, steganography is the practice of hiding secret information inside everyday files, "
        "like digital images, so that attackers or eavesdroppers don't even know a secret exists.<br/><br/>"
        "However, each steganography method has trade-offs: some give large capacity, some give high image quality, "
        "and some resist hacking and forensic detection. Choosing the wrong method leaves the secret vulnerable.<br/><br/>"
        "<b>StegoSmart solves this problem:</b> It analyzes the user's cover image and payload, uses a 2-stage "
        "recommendation engine powered by Machine Learning to pick the optimal algorithm among 10 academic techniques, "
        "embeds the data with AES-256 encryption, and tests its resistance against forensic attacks.&rdquo;"
    )
    quote_table = Table([[Paragraph(speech_1, quote_style)]], colWidths=[540])
    quote_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), AMBER_BG),
        ('BOX', (0, 0), (-1, -1), 1, AMBER),
        ('TOPPADDING', (0, 0), (-1, -1), 8),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
        ('LEFTPADDING', (0, 0), (-1, -1), 12),
        ('RIGHTPADDING', (0, 0), (-1, -1), 12),
    ]))
    story.append(quote_table)
    story.append(Spacer(1, 10))

    # SECTION 2: The 3-Step Workflow
    story.append(Paragraph("2. The 3-Step Workflow (Point to the screen)", h1_style))
    intro_2 = Paragraph("<i>&ldquo;Mam, our system works in 3 clear steps shown right here on the dashboard:&rdquo;</i>", body_muted)
    story.append(intro_2)
    story.append(Spacer(1, 4))

    steps_data = [
        [
            Paragraph("<b>STEP 1: Input &amp; Payload</b>", step_title),
            Paragraph("The user uploads any cover image (PNG, BMP, or TIFF) and provides secret text or even a secret image, protected by optional AES-256-GCM password encryption.", body_style)
        ],
        [
            Paragraph("<b>STEP 2: Intelligent Recommendation</b>", step_title),
            Paragraph("<b>Stage 1 (Rule Filtering):</b> Immediately eliminates methods that cannot fit the payload or are incompatible with the image format.<br/><b>Stage 2 (Multi-Criteria &amp; ML):</b> Evaluates image texture (edges, variance, entropy) and uses a trained <b>Random Forest classifier</b> to score and rank eligible methods across Capacity, Quality, Security, and Speed.", body_style)
        ],
        [
            Paragraph("<b>STEP 3: Safe Embedding &amp; Audit</b>", step_title),
            Paragraph("Embeds payload, verifies integrity using a <b>SHA-256 hash</b>, calculates visual fidelity (<b>PSNR &gt; 40 dB and SSIM &gt; 0.99</b>), tests resistance against Chi-Square and RS steganalysis, and generates a downloadable PDF audit report.", body_style)
        ]
    ]
    steps_table = Table(steps_data, colWidths=[150, 390])
    steps_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), ACCENT_BG),
        ('BOX', (0, 0), (-1, -1), 0.5, BORDER),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, BORDER),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('TOPPADDING', (0, 0), (-1, -1), 5),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
        ('LEFTPADDING', (0, 0), (-1, -1), 8),
        ('RIGHTPADDING', (0, 0), (-1, -1), 8),
        ('TEXTCOLOR', (0, 0), (0, -1), AMBER),
    ]))
    story.append(steps_table)
    story.append(Spacer(1, 10))

    # SECTION 3: The 10 Algorithms
    story.append(Paragraph("3. The 10 Algorithms (When Mam asks about methods)", h1_style))
    story.append(Paragraph("<i>&ldquo;Mam, our benchmark suite covers 10 algorithms (M1 to M10) across all major academic domains:&rdquo;</i>", body_muted))
    story.append(Spacer(1, 4))

    algo_data = [
        [Paragraph("<b>Domain &amp; Code</b>", step_title), Paragraph("<b>Algorithm Name</b>", step_title), Paragraph("<b>Key Technical Advantage &amp; Research Behavior</b>", step_title)],
        [Paragraph("<b>Spatial (M1)</b>", body_style), Paragraph("LSB Replacement (LSBR)", body_style), Paragraph("Replaces least significant bits directly. Maximum capacity (3.0 bpp) and near-zero latency.", body_muted)],
        [Paragraph("<b>Spatial (M2)</b>", body_style), Paragraph("LSB Matching (LSBM)", body_style), Paragraph("Modifies pixels by &plusmn;1 to preserve histogram symmetry against Chi-Square attacks.", body_muted)],
        [Paragraph("<b>Adaptive (M3)</b>", body_style), Paragraph("Adaptive Edge-Based LSB", body_style), Paragraph("Computes MSB Sobel gradients; embeds only into sharp textures, keeping flat areas clean.", body_muted)],
        [Paragraph("<b>Spatial (M4)</b>", body_style), Paragraph("Pixel Value Differencing (PVD)", body_style), Paragraph("Embeds into pixel-pair differences using Human Visual System (HVS) edge tolerance.", body_muted)],
        [Paragraph("<b>Spatial (M5)</b>", body_style), Paragraph("Optimal Pixel Adjustment (OPAP)", body_style), Paragraph("Applies mathematical error-minimization to LSB, reducing MSE by up to 40%.", body_muted)],
        [Paragraph("<b>Transform (M6)</b>", body_style), Paragraph("Discrete Cosine Transform (DCT)", body_style), Paragraph("Quantizes 8&times;8 mid-frequency coefficients. Immune to spatial PoV and RS statistical tests.", body_muted)],
        [Paragraph("<b>Transform (M7)</b>", body_style), Paragraph("Discrete Wavelet Transform (DWT)", body_style), Paragraph("Haar wavelet multiresolution decomposition; embeds into LH detail subband for robustness.", body_muted)],
        [Paragraph("<b>Transform (M8)</b>", body_style), Paragraph("Integer Wavelet Transform (IWT)", body_style), Paragraph("Lifting integer-to-integer mapping; eliminates floating-point rounding for 100% exact bit recovery.", body_muted)],
        [Paragraph("<b>Matrix (M9)</b>", body_style), Paragraph("Singular Value Decomposition (SVD)", body_style), Paragraph("Embeds in primary singular values of 4&times;4 blocks; provides high algebraic stability against noise.", body_muted)],
        [Paragraph("<b>State-of-Art (M10)</b>", ParagraphStyle('M10', parent=body_style, textColor=AMBER)), Paragraph("<b>WOW / S-UNIWARD</b>", body_style), Paragraph("<b>Peak Evasion (93/100):</b> Distortion-minimizing directional filters to evade rich-model ML steganalysis.", body_style)],
    ]
    algo_table = Table(algo_data, colWidths=[90, 160, 290])
    algo_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#0F172A")),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('BACKGROUND', (0, 1), (-1, -2), colors.white),
        ('BACKGROUND', (0, -1), (-1, -1), AMBER_BG),
        ('BOX', (0, 0), (-1, -1), 0.5, BORDER),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, BORDER),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('TOPPADDING', (0, 0), (-1, -1), 3),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
        ('LEFTPADDING', (0, 0), (-1, -1), 6),
        ('RIGHTPADDING', (0, 0), (-1, -1), 6),
    ]))
    story.append(algo_table)
    story.append(Spacer(1, 4))
    story.append(Paragraph("<i>Note: We also implemented a <b>10&times;20 Comparative Evaluation Matrix</b> evaluating all 10 algorithms across 20 academic metrics.</i>", body_muted))
    story.append(Spacer(1, 10))

    # SECTION 4: Live Demo Steps
    story.append(Paragraph("4. Live Demo Steps to Show Mam (Step-by-Step on Screen)", h1_style))
    demo_steps = [
        ("Step 1: Start Method Selection", "Click <b>'Start Method Selection &amp; Embed'</b> &rarr; Select sample image (<i>sample_natural_texture.png</i>) &rarr; Type secret message &rarr; Click <b>'Analyze Image &amp; Get Recommendation'</b>.<br/><i>Say to Mam:</i> &ldquo;Look, Mam, the system extracted 11 image features (entropy, edges, variance), filtered ineligible methods, and ranked #1 based on our priority.&rdquo;"),
        ("Step 2: Embed Payload", "Click <b>'Embed Payload Now'</b>.<br/><i>Say to Mam:</i> &ldquo;The secret is encrypted with AES-256 and embedded. PSNR is above 80 dB (invisible to human eyes), and a SHA-256 integrity hash is generated.&rdquo;"),
        ("Step 3: Extract & Verify", "Go to <b>Extract Message (/extract)</b> &rarr; Upload the stego image, keep Auto-Detect, enter password, click <b>Extract</b>.<br/><i>Say to Mam:</i> &ldquo;The payload is extracted with 100% bit-exact accuracy and the SHA-256 hash matches perfectly.&rdquo;"),
        ("Step 4: Steganalysis Inspector", "Go to <b>Steganalysis (/inspector)</b> &rarr; Run Chi-Square and RS inspector on standard LSB vs. DCT/UNIWARD.<br/><i>Say to Mam:</i> &ldquo;Standard LSB triggers a red alert on the Chi-Square test, while our frequency and adaptive methods show a clean green pass.&rdquo;")
    ]
    demo_table_data = [[Paragraph(f"<b>{d[0]}</b>", step_title), Paragraph(d[1], body_style)] for d in demo_steps]
    demo_table = Table(demo_table_data, colWidths=[130, 410])
    demo_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), ACCENT_BG),
        ('BOX', (0, 0), (-1, -1), 0.5, BORDER),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, BORDER),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('TOPPADDING', (0, 0), (-1, -1), 5),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
        ('LEFTPADDING', (0, 0), (-1, -1), 8),
        ('RIGHTPADDING', (0, 0), (-1, -1), 8),
    ]))
    story.append(demo_table)
    story.append(Spacer(1, 10))

    # SECTION 5: Quick Answers to Questions Mam Might Ask
    story.append(Paragraph("5. Quick Answers to Questions Mam Might Ask (Viva / Q&amp;A)", h1_style))
    
    qa_list = [
        ("Q: Why did you use Random Forest instead of other classifiers?",
         "&ldquo;Mam, in Table VII of the IEEE benchmark paper we referenced, 13 machine learning classifiers were evaluated. Random Forest achieved the highest F1-score (0.782) and AUC (0.844) while remaining fast and interpretable using TreeSHAP feature attributions.&rdquo;"),
        
        ("Q: What is PSNR and SSIM?",
         "&ldquo;<b>PSNR (Peak Signal-to-Noise Ratio)</b> measures the ratio between the original image and distortion introduced by embedding (higher is better; anything above 40 dB is invisible to human eyes).<br/><b>SSIM (Structural Similarity Index)</b> measures structural preservation between 0 and 1, where 1.0 means perfect identical structure.&rdquo;"),
         
        ("Q: How does the system ensure security?",
         "&ldquo;Two layers, Mam: first, <b>cryptographic security</b> using AES-256-GCM encryption with PBKDF2 key derivation. Second, <b>steganographic security</b> using frequency quantization and edge-adaptive embedding to evade statistical detection.&rdquo;"),
         
        ("Q: Can it hide a picture inside another picture?",
         "&ldquo;Yes, Mam! Our system supports full <b>Image-in-Image Steganography</b>, automatically converting and packing secret RGB images with SHA-256 validation upon extraction.&rdquo;")
    ]

    qa_data = []
    for q, a in qa_list:
        qa_data.append([Paragraph(q, qa_q)])
        qa_data.append([Paragraph(a, qa_a)])
    
    qa_table = Table(qa_data, colWidths=[540])
    qa_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.white),
        ('BOX', (0, 0), (-1, -1), 0.5, BORDER),
        ('LINEBELOW', (0, 1), (-1, 1), 0.5, BORDER),
        ('LINEBELOW', (0, 3), (-1, 3), 0.5, BORDER),
        ('LINEBELOW', (0, 5), (-1, 5), 0.5, BORDER),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('TOPPADDING', (0, 0), (-1, -1), 3),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ('LEFTPADDING', (0, 0), (-1, -1), 10),
        ('RIGHTPADDING', (0, 0), (-1, -1), 10),
    ]))
    story.append(qa_table)

    # Build PDF with dynamic 2-pass page numbering
    doc.build(story, canvasmaker=NumberedCanvas)
    print(f"Successfully generated PDF: {pdf_path}")
    return pdf_path

if __name__ == "__main__":
    build_pdf()
