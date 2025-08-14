from flask import Flask, render_template, request, jsonify
from ecdsa import SigningKey, VerifyingKey, SECP256k1
import base64

app = Flask(__name__)

# --- Routing untuk Halaman Web ---
@app.route('/')
def home():
    return render_template('index.html')

@app.route('/generate')
def generate_page():
    return render_template('generate.html')

@app.route('/sign')
def sign_page():
    return render_template('sign.html')

@app.route('/verify')
def verify_page():
    return render_template('verify.html')

# --- Endpoint API (Sekarang di dalam aplikasi yang sama) ---
@app.route('/api/generate-key', methods=['GET'])
def generate_key_pair():
    private_key = SigningKey.generate(curve=SECP256k1)
    public_key = private_key.get_verifying_key()
    
    private_key_b64 = base64.b64encode(private_key.to_string()).decode('utf-8')
    public_key_b64 = base64.b64encode(public_key.to_string()).decode('utf-8')
    
    return jsonify({
        'private_key': private_key_b64,
        'public_key': public_key_b64
    })

@app.route('/api/sign', methods=['POST'])
def sign_data():
    data = request.json.get('data')
    private_key_b64 = request.json.get('private_key')

    if not data or not private_key_b64:
        return jsonify({'error': 'Data and private_key are required'}), 400

    try:
        private_key = SigningKey.from_string(base64.b64decode(private_key_b64), curve=SECP256k1)
        signature = private_key.sign(data.encode('utf-8'))
        
        return jsonify({
            'data': data,
            'signature': base64.b64encode(signature).decode('utf-8')
        })
    except Exception as e:
        return jsonify({'error': f'Failed to sign data: {str(e)}'}), 500

@app.route('/api/verify', methods=['POST'])
def verify_signature():
    data = request.json.get('data')
    signature_b64 = request.json.get('signature')
    public_key_b64 = request.json.get('public_key')

    if not data or not signature_b64 or not public_key_b64:
        return jsonify({'error': 'Data, signature, and public_key are required'}), 400

    try:
        verifying_key = VerifyingKey.from_string(base64.b64decode(public_key_b64), curve=SECP256k1)
        signature = base64.b64decode(signature_b64)
        is_valid = verifying_key.verify(signature, data.encode('utf-8'))
        
        return jsonify({
            'data': data,
            'signature_is_valid': is_valid
        })
    except Exception as e:
        return jsonify({
            'data': data,
            'signature_is_valid': False,
            'error': f'Verification failed: {str(e)}'
        })

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)