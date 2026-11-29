from flask import Flask, request, jsonify
from flask_cors import CORS
import pickle
from datetime import datetime
import logging

app = Flask(__name__)
CORS(app)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Load model and vectorizer
try:
    with open('model.pkl', 'rb') as f:
        model = pickle.load(f)

    with open('vectorizer.pkl', 'rb') as f:
        vectorizer = pickle.load(f)

    logger.info("Model and vectorizer loaded successfully")

except Exception as e:
    logger.error("Model loading failed: %s", e)
    model = None
    vectorizer = None


# Detection statistics
stats = {
    'total_checks': 0,
    'scams_detected': 0,
    'safe_messages': 0,
    'last_check': None
}


# Extract threat indicators
def extract_threats(message, probability):
    threats = []
    msg_lower = message.lower()

    # Detect actual requests to share an OTP
    otp_words = ["otp", "one time password", "one-time password"]
    request_words = [
        "share", "send", "provide", "disclose",
        "enter", "submit", "reply with", "give"
    ]
    safe_otp_phrases = [
        "never share", "do not share", "don't share",
        "never disclose", "do not disclose"
    ]

    if (
        any(word in msg_lower for word in otp_words)
        and any(word in msg_lower for word in request_words)
        and not any(phrase in msg_lower for phrase in safe_otp_phrases)
    ):
        threats.append("OTP Request")

    # Urgency indicators
    if any(word in msg_lower for word in [
        "urgent", "immediately", "act now",
        "expires today", "right away", "within 24 hours"
    ]):
        threats.append("Urgency Tactic")

    # Identity verification: avoid ordinary delivery confirmations
    identity_phrases = [
        "verify your identity",
        "confirm your identity",
        "verify account ownership",
        "authenticate your account",
        "verify your personal details",
        "confirm your personal information"
    ]
    if any(phrase in msg_lower for phrase in identity_phrases):
        threats.append("Identity Verification")

    # Suspicious URLs
    if any(url in msg_lower for url in [
        "bit.ly", "tinyurl", "goo.gl", "ow.ly"
    ]):
        threats.append("Suspicious URL")

    # Prize scam indicators
    if any(phrase in msg_lower for phrase in [
        "congratulations", "won a prize",
        "claim your prize", "lottery winner"
    ]):
        threats.append("Prize Scam")

    # Financial request indicators
    if any(phrase in msg_lower for phrase in [
        "bank account", "credit card",
        "payment details", "send money",
        "share your card details"
    ]):
        threats.append("Financial Request")

    return threats[:3]


# Get prediction probabilities
def get_threat_probabilities(message):
    msg_vec = vectorizer.transform([message])

    prediction = model.predict(msg_vec)[0]
    probabilities = model.predict_proba(msg_vec)[0]

    class_probabilities = dict(zip(model.classes_, probabilities))

    safe_probability = float(class_probabilities.get(0, 0.0))
    suspicious_probability = float(class_probabilities.get(1, 0.0))
    scam_probability = float(class_probabilities.get(2, 0.0))

    threat_probability = suspicious_probability + scam_probability

    return (
        int(prediction),
        safe_probability,
        suspicious_probability,
        scam_probability,
        threat_probability
    )


# Health endpoint
@app.route('/health', methods=['GET'])
def health():
    return jsonify({
        'status': 'online',
        'model_loaded': model is not None,
        'vectorizer_loaded': vectorizer is not None,
        'timestamp': datetime.now().isoformat()
    }), 200


# Main detection endpoint
@app.route('/detect', methods=['POST'])
def detect():

    if model is None or vectorizer is None:
        return jsonify({'error': 'Model or vectorizer not loaded'}), 500

    try:
        data = request.get_json(silent=True)

        if not data or 'message' not in data:
            return jsonify({'error': 'Missing "message" field'}), 400

        message = str(data.get('message', '')).strip()

        if len(message) < 3:
            return jsonify({'error': 'Message too short'}), 400

        if len(message) > 1000:
            return jsonify({'error': 'Message too long'}), 400

        (
            prediction,
            safe_probability,
            suspicious_probability,
            scam_probability,
            threat_probability
        ) = get_threat_probabilities(message)

        matches_training_patterns = threat_probability >= 0.6

        if prediction == 2:
            risk_level = 'scam'
        elif prediction == 1:
            risk_level = 'suspicious'
        else:
            risk_level = 'safe'

        threats = extract_threats(message, threat_probability)

        stats['total_checks'] += 1

        if risk_level != 'safe':
            stats['scams_detected'] += 1
        else:
            stats['safe_messages'] += 1

        stats['last_check'] = datetime.now().isoformat()

        result = {
            'prediction': prediction,
            'confidence': float(threat_probability),
            'risk_level': risk_level,
            'threats': threats,
            'matches_training_patterns': bool(matches_training_patterns),
            'check_id': f"CHK_{stats['total_checks']:06d}",
            'timestamp': datetime.now().isoformat()
        }

        return jsonify(result), 200

    except Exception as e:
        logger.exception("Error in detection")
        return jsonify({'error': f'Server error: {str(e)}'}), 500


# Statistics endpoint
@app.route('/stats', methods=['GET'])
def get_stats():
    return jsonify({
        'total_checks': stats['total_checks'],
        'scams_detected': stats['scams_detected'],
        'safe_messages': stats['safe_messages'],
        'last_check': stats['last_check']
    }), 200


# Model testing endpoint
@app.route('/test', methods=['POST'])
def test_model():

    if model is None or vectorizer is None:
        return jsonify({'error': 'Model or vectorizer not loaded'}), 500

    test_cases = {
        'scams': [
            'Your OTP is 123456. Never share this',
            'Verify your account immediately',
            'Congratulations! You won 50000 rupees'
        ],
        'safe': [
            'Meeting scheduled for tomorrow',
            'How are you doing today?',
            'Your order has been shipped'
        ]
    }

    results = {
        'scams_correct': 0,
        'safe_correct': 0
    }

    for msg in test_cases['scams']:
        (
            prediction,
            safe_probability,
            suspicious_probability,
            scam_probability,
            threat_probability
        ) = get_threat_probabilities(msg)

        if threat_probability >= 0.4:
            results['scams_correct'] += 1

    for msg in test_cases['safe']:
        (
            prediction,
            safe_probability,
            suspicious_probability,
            scam_probability,
            threat_probability
        ) = get_threat_probabilities(msg)

        if threat_probability < 0.4:
            results['safe_correct'] += 1

    total_correct = results['scams_correct'] + results['safe_correct']

    return jsonify({
        'test_results': results,
        'accuracy': total_correct / 6,
        'total_correct': total_correct,
        'timestamp': datetime.now().isoformat()
    }), 200


# API information
@app.route('/', methods=['GET'])
def info():
    return jsonify({
        'service': 'Cyber Shield ML Backend',
        'version': '3.0',
        'endpoints': {
            '/health': 'Server health',
            '/detect': 'Detect scam (POST)',
            '/stats': 'Detection statistics',
            '/test': 'Test model (POST)'
        }
    }), 200


if __name__ == '__main__':
    print("CYBER SHIELD BACKEND API")
    print("Model:", "Loaded" if model is not None else "NOT LOADED")
    print("Vectorizer:", "Loaded" if vectorizer is not None else "NOT LOADED")

    if model is not None and vectorizer is not None:
        app.run(host='0.0.0.0', port=5000, debug=False)
    else:
        print("Generate model.pkl and vectorizer.pkl before starting.")
