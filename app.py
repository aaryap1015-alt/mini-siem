"""Mini SIEM dashboard - Aarya Patil.
Real data: Loghub OpenSSH logs. Run:
python3 -m uvicorn app:app --reload --port 8001
Then open http://127.0.0.1:8001
"""
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from detector import analyse

app = FastAPI(title="Mini SIEM - Aarya Patil")
COLOURS = {"CRITICAL": "#e5484d", "HIGH": "#f76b15", "MEDIUM": "#ffb224", "LOW": "#46a758"}
CACHE = {}


def report():
    if "data" not in CACHE:
        CACHE["data"] = analyse()
    return CACHE["data"]


@app.get("/", response_class=HTMLResponse)
def dashboard():
    r = report()
    peak = max(r["failed_by_hour"]) or 1
    hour_bars = "".join(
        f'<div class="hour"><span>{h:02d}:00</span>'
        f'<div class="track"><div class="fill" style="width:{round(100 * c / peak)}%"></div></div>'
        f'<b>{c:,}</b></div>'
        for h, c in enumerate(r["failed_by_hour"])
    )
    attackers = "".join(
        f"<tr><td>{a['ip']}</td><td>{a['failed']:,}</td><td>{a['usernames']}</td>"
        f'<td><div class="track"><div class="fill red" style="width:{a["risk"]}%"></div></div></td>'
        f"<td><b>{a['risk']}/100</b></td></tr>"
        for a in r["top_attackers"]
    )
    usernames = "".join(
        f"<tr><td>{u}</td><td>{c:,}</td></tr>" for u, c in r["top_usernames"]
    )
    alerts = "".join(
        f'<div class="alert" style="border-left:6px solid {COLOURS[sev]}">'
        f'<b style="color:{COLOURS[sev]}">{sev}</b> - <b>{rule}</b> '
        f'<span class="muted">{mitre}</span><br>{detail}</div>'
        for sev, rule, mitre, detail in r["alerts"][:15]
    )
    return f"""<!DOCTYPE html><html><head><title>Mini SIEM - Aarya Patil</title><style>
    body{{font-family:Arial,sans-serif;background:#0d1526;color:#e8eefc;margin:0;padding:28px}}
    h1{{margin:0}} h2{{margin-top:32px}} .muted{{color:#9db2d8}}
    .stats{{display:flex;gap:14px;margin:20px 0;flex-wrap:wrap}}
    .stat{{background:#16223d;padding:16px 22px;border-radius:14px}}
    .stat b{{font-size:28px;display:block}}
    .alert{{background:#16223d;border-radius:10px;padding:14px 16px;margin:10px 0;line-height:1.5}}
    table{{width:100%;border-collapse:collapse;background:#16223d;border-radius:12px;overflow:hidden}}
    td,th{{padding:10px 14px;text-align:left;border-bottom:1px solid #24365e}}
    .track{{background:#24365e;border-radius:8px;height:14px;width:220px}}
    .fill{{background:#4f8cff;border-radius:8px;height:14px}} .red{{background:#e5484d}}
    .hour{{display:flex;align-items:center;gap:12px;margin:5px 0}}
    .hour span{{width:52px;color:#9db2d8}} .hour .track{{flex:1;width:auto}}
    </style></head><body>
    <h1>Mini SIEM and Threat Detection Dashboard</h1>
    <p class="muted">Built by Aarya Patil, Aspiring SOC Analyst - real Loghub OpenSSH logs, 28.4 days from a real SSH server</p>
    <div class="stats">
      <div class="stat"><b>{r['total_lines']:,}</b>Log lines</div>
      <div class="stat"><b>{r['failed']:,}</b>Failed logins</div>
      <div class="stat"><b>{r['accepted']:,}</b>Successful logins</div>
      <div class="stat"><b>{r['unique_attacker_ips']:,}</b>Attacker IPs</div>
      <div class="stat"><b>{len(r['alerts'])}</b>Alerts</div>
      <div class="stat"><b>{r['peak_hour'][0]}:00</b>Peak attack hour</div>
    </div>
    <h2>Top 10 attacker IPs</h2>
    <table><tr><th>IP</th><th>Failed logins</th><th>Usernames tried</th><th>Risk</th><th>Score</th></tr>{attackers}</table>
    <h2>Failed logins by hour</h2>{hour_bars}
    <h2>Top targeted usernames</h2>
    <table><tr><th>Username</th><th>Attempts</th></tr>{usernames}</table>
    <h2>Alerts with MITRE ATT&amp;CK mapping (first 15 of {len(r['alerts'])})</h2>{alerts}
    </body></html>"""
