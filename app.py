import argparse
import base64
import datetime as dt
import json
from common import serve

def decode_part(value):
    padded = value + '=' * (-len(value) % 4)
    return json.loads(base64.urlsafe_b64decode(padded.encode()).decode('utf-8'))

def analyze(values):
    token = values.get('token', '').strip()
    parts = token.split('.')
    if len(parts) != 3: return {'error': 'A JWT should contain exactly three dot-separated parts.'}
    try:
        header = decode_part(parts[0]); payload = decode_part(parts[1])
    except Exception as exc:
        return {'error': f'Unable to decode JSON parts: {exc}'}
    warnings = []
    if str(header.get('alg', '')).lower() == 'none': warnings.append('The token declares alg=none; reject this unless an explicitly unsigned design is intended.')
    if not header.get('typ'): warnings.append('The typ header is absent; verify the expected token type.')
    now = dt.datetime.now(dt.timezone.utc).timestamp()
    if isinstance(payload.get('exp'), (int, float)) and payload['exp'] < now: warnings.append('The exp claim is in the past.')
    if 'exp' not in payload: warnings.append('No exp claim is present; review token lifetime policy.')
    for claim in ('sub', 'iss', 'aud'):
        if claim not in payload: warnings.append(f'Missing commonly reviewed claim: {claim}.')
    return {'header': header, 'payload': payload, 'signature_present': bool(parts[2]), 'warnings': warnings, 'note': 'This tool decodes only. It does not verify signatures, fetch keys, or forge tokens.'}

def main():
    parser = argparse.ArgumentParser(description='Decode JWT claims offline without verifying or modifying the token.')
    parser.add_argument('token', nargs='?'); parser.add_argument('--web', action='store_true'); parser.add_argument('--port', type=int, default=8084)
    args = parser.parse_args()
    if args.web: serve('JWT Decoder and Claims Inspector', [('token','JWT','textarea','Paste a test token; do not paste a production credential')], analyze, args.port)
    elif args.token: print(json.dumps(analyze({'token':args.token}), indent=2))
    else: parser.print_help()

if __name__ == '__main__': main()
