import base64
import json
import unittest
from app import analyze

def enc(value):
    return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip('=')

class TestJWTEdgeCases(unittest.TestCase):
    def test_flags_unsigned_token(self):
        token = enc({'alg':'none','typ':'JWT'}) + '.' + enc({'sub':'demo','iss':'issuer','aud':'audience','exp':4102444800}) + '.x'
        result = analyze({'token':token})
        self.assertTrue(any('alg=none' in warning for warning in result['warnings']))
        self.assertIn('signature_present', result)

if __name__ == '__main__': unittest.main()
