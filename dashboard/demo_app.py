
from flask import Flask, render_template
from datetime import datetime

app = Flask(__name__)

# Sample data only — no access to the user's registry

stats = {
    "total_scans": 24,
    "total_changes": 18,
    "suspicious_alerts": 7,
    "critical_alerts": 2
}

alerts = [
    {
        "name": "AutoAdminLogon",
        "location": "Winlogon",
        "risk": "CRITICAL",
        "status": "Investigate unauthorized modification"
    },
    {
        "name": "DisableAntiSpyware",
        "location": "Windows_Defender",
        "risk": "HIGH",
        "status": "Verify Defender configuration"
    },
    {
        "name": "SuspiciousStartup",
        "location": "HKCU_Run",
        "risk": "MEDIUM",
        "status": "Review startup application"
    },
    {
        "name": "PowerShellCommand",
        "location": "HKLM_Run",
        "risk": "HIGH",
        "status": "Investigate command execution"
    }
]


@app.route("/")
def dashboard():

    return render_template(
        "demo.html",
        stats=stats,
        alerts=alerts,
        current_time=datetime.now().strftime("%d-%m-%Y %H:%M:%S")
    )


if __name__ == "__main__":

    print("Starting Public Demo Dashboard...")
    print("Open: http://127.0.0.1:5001")

    app.run(
        host="127.0.0.1",
        port=5001,
        debug=False
    )
