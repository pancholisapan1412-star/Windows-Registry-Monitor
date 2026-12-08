
import os
import html
from pathlib import Path
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    KeepTogether
)


# ==========================================
# PROJECT CONFIGURATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parent.parent

REPORT_DIR = BASE_DIR / "reports"

REPORT_FILE = REPORT_DIR / "registry_security_report.pdf"


# ==========================================
# PDF REPORT GENERATOR
# ==========================================

def generate_pdf_report(
    alerts,
    total_changes=0,
    output_file=None
):

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    if output_file is None:
        output_file = REPORT_FILE

    output_file = Path(output_file)
    output_file.parent.mkdir(parents=True, exist_ok=True)

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontSize=20,
        alignment=TA_CENTER,
        spaceAfter=12
    )

    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontSize=13,
        spaceBefore=12,
        spaceAfter=8
    )

    normal_style = styles["BodyText"]

    small_style = ParagraphStyle(
        "SmallText",
        parent=normal_style,
        fontSize=8,
        leading=11
    )

    story = []

    # ======================================
    # REPORT HEADER
    # ======================================

    story.append(
        Paragraph(
            "WINDOWS REGISTRY SECURITY REPORT",
            title_style
        )
    )

    story.append(
        Paragraph(
            "Registry Monitoring and Suspicious Activity Analysis",
            styles["Italic"]
        )
    )

    story.append(Spacer(1, 15))

    generated_time = datetime.now().strftime(
        "%d-%m-%Y %H:%M:%S"
    )

    story.append(
        Paragraph(
            f"<b>Report Generated:</b> {generated_time}",
            normal_style
        )
    )

    story.append(Spacer(1, 15))

    # ======================================
    # EXECUTIVE SUMMARY
    # ======================================

    story.append(
        Paragraph("1. Executive Summary", heading_style)
    )

    risk_counts = {
        "LOW": 0,
        "MEDIUM": 0,
        "HIGH": 0,
        "CRITICAL": 0
    }

    for alert in alerts:

        risk = alert.get("risk_level", "UNKNOWN")

        if risk in risk_counts:
            risk_counts[risk] += 1

    summary_data = [
        ["Metric", "Result"],
        ["Total Registry Changes", str(total_changes)],
        ["Suspicious Alerts", str(len(alerts))],
        ["Medium Risk", str(risk_counts["MEDIUM"])],
        ["High Risk", str(risk_counts["HIGH"])],
        ["Critical Risk", str(risk_counts["CRITICAL"])]
    ]

    summary_table = Table(
        summary_data,
        colWidths=[3.2 * inch, 2.5 * inch]
    )

    summary_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263746")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("PADDING", (0, 0), (-1, -1), 8),
            ("ALIGN", (1, 1), (1, -1), "CENTER")
        ])
    )

    story.append(summary_table)

    story.append(Spacer(1, 18))

    # ======================================
    # SECURITY ALERT DETAILS
    # ======================================

    story.append(
        Paragraph("2. Security Alert Details", heading_style)
    )

    if not alerts:

        story.append(
            Paragraph(
                "No suspicious registry alerts were detected "
                "during this monitoring session.",
                normal_style
            )
        )

    else:

        alert_data = [[
            "Risk",
            "Target",
            "Value Name",
            "Change",
            "Reason"
        ]]

        for alert in alerts:

            reasons = alert.get("reasons", [])

            reason_text = "; ".join(
                str(reason) for reason in reasons
            )

            alert_data.append([
                Paragraph(
                    html.escape(str(alert.get("risk_level", "UNKNOWN"))),
                    small_style
                ),
                Paragraph(
                    html.escape(str(alert.get("target", ""))),
                    small_style
                ),
                Paragraph(
                    html.escape(str(alert.get("value_name", ""))),
                    small_style
                ),
                Paragraph(
                    html.escape(str(alert.get("change_type", ""))),
                    small_style
                ),
                Paragraph(
                    html.escape(reason_text),
                    small_style
                )
            ])

        alert_table = Table(
            alert_data,
            colWidths=[
                0.65 * inch,
                1.05 * inch,
                1.15 * inch,
                0.75 * inch,
                2.1 * inch
            ],
            repeatRows=1
        )

        alert_table.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263746")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 6)
            ])
        )

        story.append(alert_table)

    # ======================================
    # RECOMMENDATIONS
    # ======================================

    story.append(Spacer(1, 18))

    story.append(
        Paragraph("3. Recommended Investigation Actions", heading_style)
    )

    if alerts:

        for index, alert in enumerate(alerts, start=1):

            action = html.escape(
                str(alert.get("recommended_action", "Review this alert."))
            )

            target = html.escape(
                str(alert.get("target", "Unknown"))
            )

            value_name = html.escape(
                str(alert.get("value_name", "Unknown"))
            )

            story.append(
                KeepTogether([
                    Paragraph(
                        f"<b>{index}. {target} - {value_name}</b>",
                        normal_style
                    ),
                    Paragraph(action, small_style),
                    Spacer(1, 6)
                ])
            )

    else:

        story.append(
            Paragraph(
                "Continue routine registry monitoring and "
                "review future changes.",
                normal_style
            )
        )

    # ======================================
    # DISCLAIMER
    # ======================================

    story.append(Spacer(1, 20))

    story.append(
        Paragraph(
            "<b>Disclaimer:</b> Automated registry alerts are "
            "indicators for investigation, not proof of malicious "
            "activity. Verify changes using additional endpoint "
            "security evidence.",
            small_style
        )
    )

    # ======================================
    # BUILD PDF
    # ======================================

    document = SimpleDocTemplate(
        str(output_file),
        pagesize=A4,
        rightMargin=0.5 * inch,
        leftMargin=0.5 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch
    )

    document.build(story)

    print("\nPDF security report generated successfully!")
    print("Report location:", output_file)

    return output_file


# ==========================================
# MAIN EXECUTION
# ==========================================

if __name__ == "__main__":

    generate_pdf_report(
        alerts=[],
        total_changes=0
    )
