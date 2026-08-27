import base64
import json
import unittest
from app import analyze

def enc(value):
    return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip('=')

class TestJWT(unittest.TestCase):
    def test_flags_missing_exp(self):
        token = enc({'alg':'HS256','typ':'JWT'}) + '.' + enc({'sub':'demo'}) + '.signature'
        result = analyze({'token': token})
        self.assertTrue(any('exp' in warning for warning in result['warnings']))

if __name__ == '__main__': unittest.main()
