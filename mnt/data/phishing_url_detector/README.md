# Phishing URL Detector

A Flask cybersecurity project that combines URL heuristics with a scikit-learn character TF-IDF + Logistic Regression classifier. It stores every scan in SQLite and provides a dashboard.

## Features
- URL length analysis
- `@` symbol detection
- IP-address host detection
- Multiple-subdomain detection
- HTTPS check
- Suspicious keyword detection
- Character n-gram ML classifier: Safe / Suspicious / Phishing
- 0–100 risk score
- Human-readable reasons
- SQLite scan history
- Responsive Bootstrap interface
- Dashboard of recent scans

## Setup
```bash
python -m venv venv
# Windows: venv\\Scripts\\activate
# Linux/macOS: source venv/bin/activate
pip install -r requirements.txt
python train_model.py
python app.py
```
Open `http://127.0.0.1:5000`.

## Important
The included dataset is intentionally small and educational. It is not suitable for production phishing detection. For a real system, train on a large, current, validated dataset and add DNS, certificate, redirect, reputation, and hosting signals with appropriate privacy and security controls.

## Project structure
- `app.py` — Flask application, analysis, scoring, database
- `train_model.py` — model training and evaluation
- `model/url_model.pkl` — generated trained model
- `templates/` — HTML templates
- `static/style.css` — cybersecurity-themed styling
- `data/scans.db` — generated SQLite database
- `requirements.txt` — Python dependencies
