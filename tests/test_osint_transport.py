import unittest
from unittest.mock import patch, MagicMock
from email.message import Message
from urllib.error import HTTPError
from scripts.agentic_ai.enrichment.http_client import lookup_hash, NoRedirect

class TransportTests(unittest.TestCase):
    def test_redirect(self):
        self.assertIsNone(NoRedirect().redirect_request(None,None,302,"",{}, "https://example.org"))
        with patch("scripts.agentic_ai.enrichment.http_client.build_opener") as opener:
            opener.return_value.open.side_effect=HTTPError("https://hashlookup.circl.lu",302,"redirect",{},None)
            self.assertEqual(lookup_hash("md5","a"*32),(302,b""))
    def test_response_limits(self):
        with patch("scripts.agentic_ai.enrichment.http_client.build_opener") as opener:
            response=opener.return_value.open.return_value.__enter__.return_value
            response.geturl.return_value="https://hashlookup.circl.lu/lookup/md5/"+"a"*32
            response.headers=Message()
            response.headers["Content-Type"]="application/json"
            response.read.return_value=b"x"*262145
            with self.assertRaises(ValueError):
                lookup_hash("md5","a"*32)
            response.read.assert_called_with(262145)
            response.headers.replace_header("Content-Type","text/html")
            with self.assertRaises(ValueError):
                lookup_hash("md5","a"*32)
