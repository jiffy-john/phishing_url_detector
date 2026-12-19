from flask import Flask, render_template, request
import sqlite3, os, re, ipaddress, pickle
from urllib.parse import urlparse

app = Flask(__name__)
DB_PATH = os.path.join('data', 'scans.db')
MODEL_PATH = os.path.join('model', 'url_model.pkl')

SUSPICIOUS_KEYWORDS = ['login','verify','verification','account','secure','update','bank','password','signin','confirm','wallet','paypal','free','bonus','urgent','claim']

with open(MODEL_PATH, 'rb') as f:
    model = pickle.load(f)

def init_db():
    os.makedirs('data', exist_ok=True)
    con = sqlite3.connect(DB_PATH)
    con.execute('''CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        url TEXT NOT NULL,
        classification TEXT NOT NULL,
        risk_score INTEGER NOT NULL,
        reasons TEXT,
        scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )''')
    con.commit(); con.close()

def analyze_url(url):
    reasons=[]; score=0
    raw=url.strip()
    if not re.match(r'^https?://', raw, re.I): raw='http://' + raw
    p=urlparse(raw); host=p.hostname or ''
    length=len(raw)
    if length > 75: score += 15; reasons.append('URL is unusually long.')
    elif length > 55: score += 8; reasons.append('URL is relatively long.')
    if '@' in raw: score += 20; reasons.append('URL contains an @ symbol, which can obscure the real destination.')
    try: ipaddress.ip_address(host); score += 25; reasons.append('Host is an IP address instead of a normal domain name.')
    except ValueError: pass
    labels=host.split('.') if host else []
    if len(labels) >= 4: score += 15; reasons.append('URL contains multiple subdomains.')
    if p.scheme.lower() != 'https': score += 10; reasons.append('HTTPS is not being used.')
    lower=raw.lower()
    found=[k for k in SUSPICIOUS_KEYWORDS if k in lower]
    if found:
        score += min(25, 5*len(found)); reasons.append('Suspicious keywords detected: ' + ', '.join(found[:6]) + (', ...' if len(found)>6 else '') + '.')
    if re.search(r'%[0-9a-f]{2}', raw, re.I): score += 5; reasons.append('Encoded characters are present in the URL.')
    if raw.count('-') >= 4: score += 5; reasons.append('Domain/URL contains many hyphens.')
    score=min(100,score)
    try:
        pred=model.predict([raw])[0]
        probs=model.predict_proba([raw])[0]
        ml_label=str(pred); ml_conf=max(probs)*100
    except Exception:
        ml_label='Suspicious'; ml_conf=0
    # Combine transparent heuristic risk with ML result.
    if ml_label.lower() == 'phishing': score=max(score,70)
    elif ml_label.lower() == 'suspicious': score=max(score,40)
    if score >= 70: classification='Phishing'
    elif score >= 35: classification='Suspicious'
    else: classification='Safe'
    if not reasons: reasons.append('No obvious suspicious URL patterns were detected.')
    return classification, score, reasons, ml_label, ml_conf

def save_scan(url, classification, score, reasons):
    con=sqlite3.connect(DB_PATH)
    con.execute('INSERT INTO scans(url,classification,risk_score,reasons) VALUES (?,?,?,?)',(url,classification,score,' '.join(reasons)))
    con.commit(); con.close()

def recent_scans(limit=10):
    con=sqlite3.connect(DB_PATH); con.row_factory=sqlite3.Row
    rows=con.execute('SELECT * FROM scans ORDER BY id DESC LIMIT ?', (limit,)).fetchall(); con.close(); return rows

@app.route('/', methods=['GET','POST'])
def index():
    result=None
    if request.method=='POST':
        url=request.form.get('url','').strip()
        if url:
            result=analyze_url(url)
            classification,score,reasons,ml_label,ml_conf=result
            save_scan(url,classification,score,reasons)
            result={'url':url,'classification':classification,'score':score,'reasons':reasons,'ml_label':ml_label,'ml_conf':round(ml_conf,1)}
    return render_template('index.html', result=result, scans=recent_scans())

@app.route('/dashboard')
def dashboard():
    return render_template('dashboard.html', scans=recent_scans(50))

if __name__=='__main__':
    init_db()
    app.run(debug=True)
