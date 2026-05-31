import json
import os
import tempfile
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from ..schemas import SharedContext
from ..logging_utils import setup_logging


class ReportAgent:
    def __init__(self):
        self.logger = setup_logging(Path(__file__).resolve().parent.parent / "aarta.log")

    class _NoCompressionCanvas(Canvas):
        def __init__(self, *args, **kwargs):
            kwargs.setdefault("pageCompression", 0)
            super().__init__(*args, **kwargs)

    def _write_pdf(self, ctx: SharedContext, report: dict, out_pdf: str) -> None:
        styles = getSampleStyleSheet()
        doc = SimpleDocTemplate(out_pdf, pagesize=letter, rightMargin=0.6 * inch, leftMargin=0.6 * inch, topMargin=0.6 * inch, bottomMargin=0.6 * inch)
        story = []
        story.append(Paragraph(f"AARTA Security Report - {ctx.scenario_id or 'ad-hoc'}", styles["Title"]))
        story.append(Spacer(1, 0.15 * inch))

        summary_rows = [
            ["Target", ctx.target],
            ["Scenario", ctx.scenario_id or "ad-hoc"],
            ["Variant", ctx.variant_name or "default"],
            ["Findings", str(len(report["findings"]))],
            ["Attack Chains", str(len(report["attack_chains"]))],
            ["Severity Assessments", str(len(report["severity_assessments"]))],
        ]

        story.append(Paragraph("Executive Summary", styles["Heading2"]))
        summary_table = Table(summary_rows, colWidths=[1.9 * inch, 4.8 * inch])
        summary_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
                    ("TEXTCOLOR", (0, 0), (-1, -1), colors.white),
                    ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#111827")),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#334155")),
                    ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                    ("FONTSIZE", (0, 0), (-1, -1), 9),
                    ("LEFTPADDING", (0, 0), (-1, -1), 8),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (-1, -1), 6),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        story.append(summary_table)
        story.append(Spacer(1, 0.2 * inch))

        story.append(Paragraph(f"Target: {ctx.target}", styles["Normal"]))
        if ctx.variant_name:
            story.append(Paragraph(f"Variant: {ctx.variant_name}", styles["Normal"]))
        story.append(Spacer(1, 0.15 * inch))

        findings_rows = [["ID", "Source", "Confidence"]]
        for finding in report["findings"]:
            findings_rows.append([finding["id"], finding["source"], f"{finding['confidence']:.2f}"])
        story.append(Paragraph("Findings", styles["Heading2"]))
        findings_table = Table(findings_rows, hAlign="LEFT", colWidths=[1.6 * inch, 1.8 * inch, 1.2 * inch])
        findings_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334155")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#94a3b8")),
                    ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#f8fafc")),
                ]
            )
        )
        story.append(findings_table)
        story.append(Spacer(1, 0.15 * inch))

        story.append(Paragraph("Attack Chains", styles["Heading2"]))
        for idx, chain in enumerate(report["attack_chains"], start=1):
            story.append(Paragraph(f"{idx}. {' -> '.join(chain['steps'])}", styles["BodyText"]))
        story.append(Spacer(1, 0.15 * inch))

        story.append(Paragraph("Severity", styles["Heading2"]))
        for severity in report["severity_assessments"]:
            story.append(Paragraph(f"CVSS {severity['cvss_base']}: {severity['justification']}", styles["BodyText"]))
        story.append(Spacer(1, 0.15 * inch))

        if report.get("gaps"):
            story.append(Paragraph("Gaps", styles["Heading2"]))
            for gap in report["gaps"]:
                story.append(Paragraph(" • " + gap, styles["BodyText"]))
        doc.build(story, canvasmaker=self._NoCompressionCanvas)

    def run(self, ctx: SharedContext, out_json: str = None, out_pdf: str = None) -> str:
        # Minimal OWASP-like JSON output
        if out_json is None:
            out_json = os.path.join(tempfile.gettempdir(), "aarta_report.json")
        if out_pdf is None:
            out_pdf = str(Path(out_json).with_suffix(".pdf"))
        report = {
            "target": ctx.target,
            "scenario_id": ctx.scenario_id,
            "variant_name": ctx.variant_name,
            "findings": [
                {"id": v.id, "source": v.source, "description": v.description, "confidence": v.confidence}
                for v in ctx.vuln_indicators
            ],
            "exploit_results": [r.model_dump() for r in ctx.exploit_results],
            "attack_chains": [ac.model_dump() for ac in ctx.attack_chains],
            "severity_assessments": [s.model_dump() for s in ctx.severity_assessments],
            "gaps": ctx.gaps,
        }
        with open(out_json, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        self._write_pdf(ctx, report, out_pdf)
        self.logger.info("Report written json=%s pdf=%s", out_json, out_pdf)
        return out_json
