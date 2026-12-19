"""
StegoSmart AI - Forensic and Recommendation PDF Report Generator
Generates comprehensive, multi-page professional PDF reports using ReportLab.
"""

import os
from datetime import datetime
from typing import Dict, Any, Optional

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable, KeepTogether
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle


class ForensicReportGenerator:
    """Generates formal PDF audit and recommendation reports for StegoSmart AI."""

    @classmethod
    def generate_pdf(
        cls,
        report_data: Dict[str, Any],
        output_pdf_path: str
    ) -> str:
        """
        Build and write a styled PDF report.
        """
        os.makedirs(os.path.dirname(os.path.abspath(output_pdf_path)), exist_ok=True)
        doc = SimpleDocTemplate(
            output_pdf_path,
            pagesize=letter,
            rightMargin=36,
            leftMargin=36,
            topMargin=36,
            bottomMargin=36
        )

        styles = getSampleStyleSheet()

        # Custom styling
        title_style = ParagraphStyle(
            "DocTitle",
            parent=styles["Heading1"],
            fontSize=22,
            leading=26,
            textColor=colors.HexColor("#0f172a"),
            fontName="Helvetica-Bold",
            spaceAfter=6
        )

        subtitle_style = ParagraphStyle(
            "DocSubTitle",
            parent=styles["Normal"],
            fontSize=10,
            leading=14,
            textColor=colors.HexColor("#64748b"),
            spaceAfter=12
        )

        h2_style = ParagraphStyle(
            "SectionH2",
            parent=styles["Heading2"],
            fontSize=13,
            leading=17,
            textColor=colors.HexColor("#1e293b"),
            fontName="Helvetica-Bold",
            spaceBefore=10,
            spaceAfter=6
        )

        body_style = ParagraphStyle(
            "BodyDark",
            parent=styles["Normal"],
            fontSize=9,
            leading=13,
            textColor=colors.HexColor("#334155")
        )

        callout_style = ParagraphStyle(
            "Callout",
            parent=styles["Normal"],
            fontSize=9,
            leading=13,
            textColor=colors.HexColor("#0369a1"),
            backColor=colors.HexColor("#f0f9ff"),
            borderColor=colors.HexColor("#bae6fd"),
            borderWidth=1,
            borderPadding=8,
            spaceBefore=6,
            spaceAfter=8
        )

        story = []

        # Header Title
        story.append(Paragraph("StegoSmart AI — Forensic & Recommendation Report", title_style))
        report_id = report_data.get("report_id", f"REP-{datetime.now().strftime('%Y%m%d-%H%M%S')}")
        gen_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")
        story.append(Paragraph(f"<b>Report ID:</b> {report_id} &nbsp;|&nbsp; <b>Generated:</b> {gen_time}", subtitle_style))
        story.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor("#0284c7"), spaceAfter=10))

        # 1. Image Metadata & Properties Table
        story.append(Paragraph("1. Cover Image Characterization", h2_style))
        meta = report_data.get("image_metadata", {})
        feat = report_data.get("image_features", {})

        meta_rows = [
            [
                Paragraph("<b>Filename:</b>", body_style), Paragraph(str(meta.get("filename", "N/A")), body_style),
                Paragraph("<b>Dimensions:</b>", body_style), Paragraph(f"{meta.get('width', 0)} x {meta.get('height', 0)}", body_style)
            ],
            [
                Paragraph("<b>Format:</b>", body_style), Paragraph(f"{meta.get('format', 'N/A')} ({'Lossless' if meta.get('is_lossless') else 'Lossy'})", body_style),
                Paragraph("<b>File Size:</b>", body_style), Paragraph(f"{meta.get('file_size_kb', 0)} KB", body_style)
            ],
            [
                Paragraph("<b>Edge Density:</b>", body_style), Paragraph(f"{feat.get('edge_density_pct', 0)}%", body_style),
                Paragraph("<b>Texture Variance:</b>", body_style), Paragraph(f"{feat.get('texture_variance', 0)}", body_style)
            ],
            [
                Paragraph("<b>Shannon Entropy:</b>", body_style), Paragraph(f"{feat.get('overall_entropy', 0)} bits", body_style),
                Paragraph("<b>Texture Class:</b>", body_style), Paragraph(str(feat.get("texture_complexity", "Normal")), body_style)
            ]
        ]

        t_meta = Table(meta_rows, colWidths=[110, 160, 110, 160])
        t_meta.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
            ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ]))
        story.append(t_meta)
        story.append(Spacer(1, 8))

        # 2. User Requirements & Priority Weights
        story.append(Paragraph("2. User Requirements and Priorities", h2_style))
        req = report_data.get("user_requirements", {})
        weights = report_data.get("weights", {})
        msg_len = report_data.get("payload_bytes", 0)

        req_text = (
            f"<b>Primary Priority:</b> {req.get('primary_priority', 'Quality').capitalize()} &nbsp;|&nbsp; "
            f"<b>Secondary Priority:</b> {req.get('secondary_priority', 'Detectability').capitalize()} &nbsp;|&nbsp; "
            f"<b>Payload Size:</b> {msg_len} bytes ({msg_len * 8} bits)<br/>"
            f"<b>Weights Applied:</b> Capacity: {weights.get('capacity', 0.2):.2f}, "
            f"Quality: {weights.get('quality', 0.2):.2f}, "
            f"Detectability: {weights.get('detectability', 0.2):.2f}, "
            f"Robustness: {weights.get('robustness', 0.2):.2f}, "
            f"Speed: {weights.get('speed', 0.2):.2f}"
        )
        story.append(Paragraph(req_text, body_style))
        story.append(Spacer(1, 8))

        # 3. Method Ranking and Scores Breakdown
        story.append(Paragraph("3. Multi-Criteria Method Ranking and Evaluation", h2_style))
        ranked = report_data.get("ranked_methods", [])

        rank_table_data = [
            ["Rank", "Method Name", "Capacity", "Quality", "Detectability", "Robustness", "Speed", "Composite"]
        ]

        for i, m in enumerate(ranked):
            cs = m.get("component_scores", {})
            rank_table_data.append([
                f"#{i+1}",
                m.get("method_name", ""),
                f"{cs.get('capacity', 0)}",
                f"{cs.get('quality', 0)}",
                f"{cs.get('detectability', 0)}",
                f"{cs.get('robustness', 0)}",
                f"{cs.get('speed', 0)}",
                f"<b>{m.get('composite_score', 0)}</b>"
            ])

        if len(rank_table_data) > 1:
            t_rank = Table(
                [[Paragraph(str(cell), body_style) for cell in row] for row in rank_table_data],
                colWidths=[35, 160, 50, 50, 65, 60, 45, 60]
            )
            t_rank.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('ALIGN', (1, 0), (1, -1), 'LEFT'),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                ('TOPPADDING', (0, 0), (-1, -1), 4),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ]))
            story.append(t_rank)
        story.append(Spacer(1, 8))

        # 4. Explainable Rationale
        expl = report_data.get("explanation", {})
        story.append(Paragraph("4. Explainable Recommendation Rationale", h2_style))
        story.append(Paragraph(f"<b>Top Recommendation:</b> {expl.get('summary', 'N/A')}", body_style))
        story.append(Spacer(1, 4))
        story.append(Paragraph(f"<b>Why Selected:</b> {expl.get('why_selected', 'N/A')}", body_style))
        story.append(Spacer(1, 4))
        story.append(Paragraph(f"<b>Limitations & Risks:</b> {expl.get('limitations_and_risks', 'N/A')}", callout_style))

        # Alternatives
        alts = expl.get("alternatives_comparison", [])
        if alts:
            alt_paras = ["<b>Alternatives Evaluation:</b>"]
            for a in alts:
                alt_paras.append(f"• <b>{a.get('method_name', 'Method')}:</b> {a.get('explanation', '')}")
            story.append(Paragraph("<br/>".join(alt_paras), body_style))
        story.append(Spacer(1, 8))

        # 5. Output Image Quality Measurements (if embedding occurred)
        metrics = report_data.get("quality_metrics")
        if metrics:
            story.append(Paragraph("5. Measured Stego Quality & Integrity", h2_style))
            q_text = (
                f"<b>PSNR:</b> {metrics.get('psnr_db', 'N/A')} dB &nbsp;|&nbsp; "
                f"<b>SSIM:</b> {metrics.get('ssim', 'N/A')} &nbsp;|&nbsp; "
                f"<b>MSE:</b> {metrics.get('mse', 'N/A')}<br/>"
                f"<b>Visual Distortion Verdict:</b> {metrics.get('verdict', 'Normal')}"
            )
            story.append(Paragraph(q_text, body_style))
            story.append(Spacer(1, 8))

        # 6. Steganalysis Findings (if run)
        steg_res = report_data.get("steganalysis")
        if steg_res:
            story.append(Paragraph("6. Steganalysis Forensic Diagnostics", h2_style))
            steg_text = (
                f"<b>Overall Forensic Verdict:</b> <b>{steg_res.get('overall_status', 'UNKNOWN')}</b><br/>"
                f"<b>Summary:</b> {steg_res.get('summary', '')}<br/>"
                f"<b>Chi-Square PoV Indicators:</b> Red: {steg_res.get('chi_square', {}).get('red', {}).get('interpretation', 'N/A')}<br/>"
                f"<b>RS Steganalysis:</b> {steg_res.get('rs_steganalysis', {}).get('interpretation', 'N/A')}"
            )
            story.append(Paragraph(steg_text, body_style))
            story.append(Spacer(1, 8))

        # 7. Scientific Caveats & Disclaimer
        story.append(Paragraph("7. Scientific Caveats and Limitations", h2_style))
        disclaimer = (
            "<b>Disclaimer:</b> StegoSmart AI provides educational and research diagnostics. "
            "No steganographic algorithm is mathematically undetectable under all adversarial conditions. "
            "Steganalysis results are probabilistic statistical tests and should be cross-verified with "
            "specialized digital forensics workflows."
        )
        story.append(Paragraph(disclaimer, body_style))

        # Build document
        doc.build(story)
        return output_pdf_path
