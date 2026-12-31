"""Generate an offline development report. Never embed raw case text."""
import json
from pathlib import Path
root=Path(__file__).resolve().parents[2]
legacy=json.loads((root/'docs/baseline.json').read_text())
pilot=json.loads((root/'docs/local-v2.json').read_text())
rows=[]
for key,label in [('instant','Instant rules'),('fallback','Fallback'),('forest_alert','Rebuilt forest')]:
    d=legacy[key]
    rows.append((label,len(d['benignAlerts']),16-len(d['missedScams']),d['ms'][1]))
c=pilot['counts']
rows.append(('Local pilot',c.get('safe -> SUSPICIOUS',0),c['scam -> SUSPICIOUS'],pilot['p50_95_99_ms'][1]))
def bar(n,total):
    assert type(n) is int and 0<=n<=total
    return f'<progress aria-label="{n} of {total}" max="{total}" value="{n}"></progress> {n}/{total}'
table=''.join(f'<tr><th scope="row">{k}</th><td>{bar(b,17)}</td><td>{bar(r,16)}</td><td>{float(t):.3f} ms</td></tr>' for k,b,r,t in rows)
html="""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'none'">
<title>CyberShield Admin • Offline lab</title><link rel="stylesheet" href="admin.css">
<header><strong>◈ &nbsp; CyberShield Admin</strong><span>OFFLINE LAB</span></header>
<main><small>RELEASE REVIEW &nbsp; / &nbsp; 01</small>
<h1>Release readiness</h1>
<section><article>Distribution<b>Blocked</b>Owner approval pending</article><article>Telemetry<b>Off</b>No usage collection</article><article>Browser<b>0.6 lab</b>Local site grants</article></section>
<h2>Verification desk</h2>
<details open><summary>Compatibility and privacy</summary><p>13 synthetic adapter layouts. Installed browser and live account checks pending. Voice input needs device verification. Never submit messages or recordings here.</p></details>
<details><summary>Approval controls</summary><p>Staging requires separate active analyst and reviewer accounts and increasing version numbers. Production identity and signed publication are disconnected. No live audit feed.</p></details>
<h2>Detection quality</h2><p>Offline benchmark results. No live user or device data.</p>
<section><article>Release status<b>Blocked</b>Independent review required</article>
<article>Scenarios<b>39</b>Synthetic messages</article>
<article>Telemetry<b>Off</b>No installation counts</article></section>
<h2>Accuracy lab</h2>
<div tabindex="0" role="region" aria-label="Scrollable comparison"><table>
<thead><tr><th>Detector</th><th>Benign warnings ↓</th><th>Scams warned ↑</th><th>p95 compute</th></tr></thead>
<tbody>"""+table+"""</tbody></table></div>
<p>Warnings include suspicious results. 11 routine notices, 6 benign abstentions. Zero confirmed scam labels. Timing excludes browser operations. This comparison uses development data seen during tuning.</p>
<h2>Acceptance review</h2>
<section><article>URL recall<b>68.96%</b>6,119 of 8,873 phishing groups</article><article>URL false alerts<b>4.71%</b>296 of 6,288 legitimate groups</article><article>Text false alerts<b>40.23%</b>138 of 343 synthetic notices</article></section>
<p>PhreshPhish holdout and separate synthetic SMS generator test. Neither model cleared the gates. No customer events.</p>
<h2>Earlier URL diagnostics</h2><p>PhiUSIIL · held-out domains. 3,732 of 6,196 phishing cases detected. 185 false alerts on 13,064 legitimate cases. Research only.</p><p>Second source · Character logistic regression detected 441 of 1,142 phishing domains. 149 false alerts on 1,201 legitimate domains. Different test populations. Model rejected.</p><h2>Review queue</h2>
<details open><summary>Model registry · Pilot 1</summary><p>40 synthetic training examples. Seven margin checks. Calibration and independent review pending. No approved model.</p></details>
<details><summary>Threat intelligence · No active feeds</summary><p>Only ephemeral test keys have been used. No deployed indicators or rollback service.</p></details>
<details><summary>Security and distribution · Hold</summary><p>Identity services, device tests, store review, license clearance and network traces are outstanding. No release action is available.</p></details>
<details><summary>Adoption, taxonomy and feedback · Disabled</summary><p>No events, identifiers or feedback collected. Active devices, version distribution and production error rates are unknown.</p></details>
</main></html>"""
html=html.replace("style-src 'self'", "style-src 'self'; script-src 'self'; connect-src 'self'")
html=html.replace('<main>', '''<aside><button id="menu" aria-expanded="true">☰   Workspace</button>
<nav><a href="#summary">Overview</a><a href="#quality">AI models</a><a href="#data">Dataset review</a><a href="#issues">Feedback</a><a href="#review">Threat intelligence</a><a href="#review">Updates &amp; releases</a><a href="#health">Security &amp; privacy</a><a href="#health">Audit &amp; roles</a><a href="#settings">Settings</a></nav></aside>
<main id="summary"><div id="connection" role="status">Loading local evidence…</div>''')
html=html.replace('<h2>Detection quality', '''<section id="health"><article>Local audit events<b id="audit">Unavailable</b>Staging only</article><article>Active administrators<b id="roles">Unavailable</b>No identities exposed</article><article>Latest approval<b id="approvedVersion">Unavailable</b>Publication disabled</article></section>
<h2 id="data">Dataset review</h2><p id="counts">Waiting for inventory</p>
<h2 id="issues">Feedback</h2><details><summary>Remote intake disabled</summary><p>No submitted records available. On-device feedback cannot be accessed here. No automatic training.</p></details>
<h2 id="quality">Detection quality''').replace('<h2>Review queue','<h2 id="review">Review queue').replace('<b>0.6 lab</b>','<b id="extension">Unavailable</b>').replace('</main>','''<h2 id="settings">Settings</h2><button id="refresh">Refresh evidence</button> <button id="contrast">Increase text size</button></main><script src="nav.js"></script>''')
Path(__file__).with_name('index.html').write_text(html+'\n')
