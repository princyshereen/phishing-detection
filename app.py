from flask import Flask, render_template, request, jsonify
from testing import analyze_url, analyze_message, PHISHING_THRESHOLD

app = Flask(__name__)

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/api/analyze/url', methods=['POST'])
def api_analyze_url():
    data = request.json
    url = data.get('url', '')
    if not url:
        return jsonify({'error': 'No URL provided'}), 400
    
    score, reasons = analyze_url(url)
    status = "PHISHING" if score >= PHISHING_THRESHOLD else "SAFE"
    
    return jsonify({
        'score': score,
        'status': status,
        'reasons': reasons
    })

@app.route('/api/analyze/message', methods=['POST'])
def api_analyze_message():
    data = request.json
    message = data.get('message', '')
    if not message:
        return jsonify({'error': 'No message provided'}), 400
    
    score, reasons = analyze_message(message)
    status = "PHISHING" if score >= PHISHING_THRESHOLD else "SAFE"
    
    return jsonify({
        'score': score,
        'status': status,
        'reasons': reasons
    })

@app.route('/api/analyze/combined', methods=['POST'])
def api_analyze_combined():
    data = request.json
    url = data.get('url', '')
    message = data.get('message', '')
    
    if not url or not message:
        return jsonify({'error': 'URL and message are required'}), 400
    
    u_score, u_reasons = analyze_url(url)
    m_score, m_reasons = analyze_message(message)
    
    total_score = u_score + m_score
    all_reasons = u_reasons + m_reasons
    status = "PHISHING" if total_score >= PHISHING_THRESHOLD else "SAFE"
    
    return jsonify({
        'score': total_score,
        'status': status,
        'reasons': all_reasons
    })

if __name__ == '__main__':
    app.run(debug=True)
