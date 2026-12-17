from pathlib import Path
from io import BytesIO
import unittest

from app import create_app


class QRShieldTests(unittest.TestCase):
    def setUp(self):
        self.client = create_app().test_client()

    def check_url(self, address, profile='University fees (demo)'):
        return self.client.post('/url', data={'url':address, 'profile':profile})

    def test_match_and_substitution(self):
        self.assertIn(b'Exact destination match', self.check_url('https://example.org/fees').data)
        for address in ('https://example.net/fees','https://example.org/fees?a=1',
                        'http://example.org/fees','https://example.org:8443/fees'):
            page = self.check_url(address)
            self.assertIn(b'Destination mismatch', page.data)
            self.assertIn(b'data-verdict="Dangerous"', page.data)

    def test_bad_requests(self):
        self.assertEqual(self.check_url('https://example.org', 'missing').status_code, 400)
        self.assertEqual(self.check_url('file:///test').status_code, 400)
        self.assertEqual(self.client.post('/scan', data={'image':(BytesIO(bytes(5400000)), 'a.png')}).status_code, 413)

    def test_notes_and_escaping(self):
        page = self.check_url('http://paypal.example.org/login?to=https://example.net/<i>', '')
        for value in (b'familiar brand', b'another address', b'unencrypted', b'account access', b'&lt;i&gt;'):
            self.assertIn(value, page.data)
        self.assertNotIn(b'<i>', page.data)
        self.assertIn(b'resembles', self.check_url('https://paypa1.org', '').data)

    def test_batch(self):
        files = [(BytesIO(Path('demo', f).read_bytes()), f)
                 for f in ('fees.png','substitution.png','plain-text.png')]
        page = self.client.post('/scan', data={'image':files,'profile':'University fees (demo)'})
        self.assertEqual(page.status_code, 200)
        self.assertEqual(page.data.count(b'data-verdict='), 2)
        self.assertIn(b'Destination mismatch', page.data)
        self.assertIn(b'Exact destination match', page.data)
        self.assertIn(b'plain-text.png', page.data)
