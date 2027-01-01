from html import escape

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

from database import ROOT, save_alerts
from detector import detect_brute_force, detect_compromise
from parser import parse_log, parse_success

app = FastAPI()


@app.get("/", response_class=HTMLResponse)
def dashboard():
    events = parse_log(ROOT / "sample_logs" / "auth.log")
    alerts = save_alerts(detect_brute_force(events))
    successes = parse_success(ROOT / "sample_logs" / "auth.log")
    warnings = ""
    for item in detect_compromise(events, successes):
        warnings += f"<h2 style='color:#f87171'>CRITICAL: possible compromise of {escape(item['user'])} from {escape(item['ip'])}</h2>"

    rows = ""
    for _, ip, start, end in alerts:
        rows += f"<tr><td>{escape(ip)}</td><td>{start}</td><td>{end}</td></tr>"

    return f"""
    <html>
    <head>
        <title>Mini SIEM</title>
        <style>
            body {{ font-family: sans-serif; background: #111827; color: #eee; padding: 40px; }}
            table {{ border-collapse: collapse; width: 100%; }}
            th, td {{ border: 1px solid #374151; padding: 10px; text-align: left; }}
            th {{ background: #1f2937; }}
        </style>
    </head>
    <body>
        <h1>Mini SIEM Dashboard</h1>
        <p>Failed attempts: {len(events)} | Alerts: {len(alerts)}</p>
                {warnings}
        <table>
            <tr><th>IP</th><th>Start</th><th>End</th></tr>
            {rows}
        </table>
    </body>
    </html>
    """