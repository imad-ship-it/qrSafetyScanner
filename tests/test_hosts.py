import unittest

from detection import assess


class HostParsingTests(unittest.TestCase):
    def test_browser_hostname_is_used_for_display_and_rules(self):
        for spelling in ("faß.example", "fa%C3%9F.example", "xn--fa-hia.example"):
            with self.subTest(spelling=spelling):
                url = f"https://{spelling}/menu"
                result = assess(url)
                self.assertEqual(result["url"], url)
                self.assertEqual(result["host"], "xn--fa-hia.example")
                self.assertIn("The host uses an internationalized domain name.", result["reasons"])
        self.assertEqual(assess("https://fass.example")["host"], "fass.example")

    def test_browser_canonicalizes_numeric_addresses(self):
        for spelling, canonical in (
            ("192.0.2.1", "192.0.2.1"),
            ("3221225985", "192.0.2.1"),
            ("[2001:0db8:0000::1]", "[2001:db8::1]"),
        ):
            with self.subTest(spelling=spelling):
                result = assess(f"https://{spelling}")
                self.assertEqual(result["host"], canonical)
                self.assertIn("The address uses a numeric IP host.", result["reasons"])

    def test_normalization_preserves_authority_signals(self):
        result = assess("https://guest@EXAMPLE%2EORG:8443/menu")
        self.assertEqual(result["host"], "example.org")
        self.assertEqual(result["verdict"], "Dangerous")
        self.assertEqual(assess("https://example.org:443/@me")["reasons"], [])
        dotted = assess("https://BIT.LY./sample")
        self.assertEqual(dotted["host"], "bit.ly.")
        self.assertEqual(dotted["reasons"], assess("https://bit.ly/sample")["reasons"])

    def test_invalid_inputs_do_not_get_a_verdict(self):
        for url in ("https:///menu", "https://[2001:db8::1", "https://bad%2Fhost.example",
                    "https://256.256.256.256", "https://example.org:99999",
                    "https://bad..example", "file://example.org", "plain text"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                assess(url)
