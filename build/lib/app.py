__version__ = "0.3.0"
import argparse
import base64
import datetime as dt
import json
from common import serve

def decode_part(value):
    if not value or len(value)>65536: raise ValueError('JWT part is empty or too large')
    if any(char not in 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-=' for char in value): raise ValueError('JWT part contains invalid Base64URL characters')
    if '=' in value.rstrip('='): raise ValueError('JWT padding must appear only at the end')
    padded=value+'='*(-len(value)%4); decoded=base64.b64decode(padded.encode(), altchars=b'-_', validate=True)
    if len(decoded)>65536: raise ValueError('JWT JSON part is too large')
    result=json.loads(decoded.decode('utf-8'))
    if not isinstance(result,dict): raise ValueError('JWT header and payload must be JSON objects')
    return result

def analyze(values):
    token=values.get('token','').strip()
    if len(token)>200000: return {'error':'JWT exceeds the 200 KB safety limit'}
    parts=token.split('.')
    if len(parts)!=3 or not all(parts): return {'error':'JWT must contain three non-empty dot-separated parts'}
    try: header=decode_part(parts[0]); payload=decode_part(parts[1])
    except Exception as exc: return {'error':f'unable to decode JWT JSON: {type(exc).__name__}'}
    warnings=[]; alg=header.get('alg')
    if not isinstance(alg,str) or not alg: warnings.append('The alg header is missing or not a string.')
    elif alg.casefold()=='none': warnings.append('The token declares alg=none; reject unsigned tokens unless explicitly designed.')
    if not header.get('typ'): warnings.append('The typ header is absent; verify the expected token type.')
    if any(key in header for key in ('jku','jwk','x5u','x5c')): warnings.append('The header contains a key reference or certificate material; validate trust policy before using it.')
    if 'crit' in header and not isinstance(header['crit'], list): warnings.append('The crit header must be an array when present.')
    now=dt.datetime.now(dt.timezone.utc).timestamp()
    for claim in ('exp','nbf','iat'):
        if claim in payload and not isinstance(payload[claim],(int,float)): warnings.append(f'{claim} should be a numeric date claim.')
    if isinstance(payload.get('exp'),(int,float)) and payload['exp']<now: warnings.append('The exp claim is in the past.')
    if 'exp' not in payload: warnings.append('No exp claim is present; review token lifetime policy.')
    for claim in ('sub','iss','aud'):
        if claim not in payload: warnings.append(f'Missing commonly reviewed claim: {claim}.')
    return {'header':header,'payload':payload,'signature_present':bool(parts[2]),'warnings':warnings,'note':'Decode-only mode. No signature verification, key fetching, network access, or token modification occurs.'}

def main():
    parser=argparse.ArgumentParser(description='Decode JWT claims offline without verifying or modifying the token.')
    parser.add_argument('token',nargs='?'); parser.add_argument('--web',action='store_true'); parser.add_argument('--port',type=int,default=8084)
    parser.add_argument('--version',action='version',version=__version__)
    args=parser.parse_args()
    if args.web: serve('JWT Decoder and Claims Inspector',[('token','JWT','textarea','Paste a test token; do not paste a production credential')],analyze,args.port)
    elif args.token: print(json.dumps(analyze({'token':args.token}),indent=2))
    else: parser.print_help()
if __name__=='__main__': main()
