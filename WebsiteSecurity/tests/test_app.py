import unittest
from unittest.mock import MagicMock, patch

from app import app


class WebsiteSecurityAppTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_home_page_renders(self):
        response = self.client.get('/')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Website Security Analyzer', response.data)

    @patch('app.socket.gethostbyname', return_value='93.184.216.34')
    @patch('app.requests.get')
    def test_scan_route_returns_report(self, mock_get, mock_gethostbyname):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.headers = {
            'Server': 'nginx',
            'Strict-Transport-Security': 'max-age=31536000',
            'X-Frame-Options': 'DENY'
        }
        mock_get.return_value = mock_response

        response = self.client.post('/scan', data={'url': 'example.com'})

        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Security Report', response.data)
        self.assertIn(b'LOW', response.data)


if __name__ == '__main__':
    unittest.main()
