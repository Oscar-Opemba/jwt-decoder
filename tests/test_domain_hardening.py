import unittest

import app


class TestJwtDomainHardening(unittest.TestCase):
    def test_invalid_base64url_is_rejected(self):
        result = app.analyze({'token': '%%% .%%% .sig'.replace(' ', '')})
        self.assertIn('error', result)

    def test_external_key_references_are_flagged(self):
        result = app.analyze({'token': 'eyJhbGciOiJub25lIiwidHlwIjoiSldUIiwiamt1IjoiaHR0cHM6Ly9leGFtcGxlLmNvbS9rZXlzIn0.eyJzdWIiOiIxIn0.sig'})
        self.assertTrue(any('key reference' in warning for warning in result['warnings']))


if __name__ == '__main__': unittest.main()
