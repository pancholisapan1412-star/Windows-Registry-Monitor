
from pathlib import Path

from modules.pdf_report import generate_pdf_report


def test_pdf_with_alerts():

    test_alerts = [
        {
            "target": "HKCU_Run",
            "value_name": "SuspiciousApp",
            "change_type": "ADDED",
            "value_data": "C:\\Users\\Public\\update.exe",
            "risk_level": "HIGH",
            "reasons": ["Executable found in suspicious directory"],
            "recommended_action": "Investigate the executable."
        },
        {
            "target": "Windows_Winlogon",
            "value_name": "Shell",
            "change_type": "MODIFIED",
            "value_data": "unknown.exe",
            "risk_level": "CRITICAL",
            "reasons": ["Unexpected Winlogon Shell modification"],
            "recommended_action": "Investigate immediately."
        }
    ]

    report_path = generate_pdf_report(
        alerts=test_alerts,
        total_changes=3,
        output_file="reports/test_alert_report.pdf"
    )

    assert Path(report_path).exists()
    assert Path(report_path).stat().st_size > 0

    print("PASS: PDF with security alerts generated.")


def test_pdf_without_alerts():

    report_path = generate_pdf_report(
        alerts=[],
        total_changes=0,
        output_file="reports/test_empty_report.pdf"
    )

    assert Path(report_path).exists()
    assert Path(report_path).stat().st_size > 0

    print("PASS: Empty PDF report generated.")


if __name__ == "__main__":

    test_pdf_with_alerts()
    test_pdf_without_alerts()

    print("\nAll PDF report tests passed!")
