"""End-to-end upload regressions; the camera-like images here are generated in memory."""

from io import BytesIO
import unittest

from PIL import Image, ImageChops, ImageFilter, ImageOps
import zxingcpp

from app import create_app


EXAMPLE_URL = "https://example.org/menu"


def qr_image(payload, **encoding):
    code = zxingcpp.create_barcode(payload, zxingcpp.BarcodeFormat.QRCode, **encoding)
    pixels = code.to_image(scale=8)
    return Image.frombytes("L", (pixels.shape[1], pixels.shape[0]), bytes(pixels))


class UploadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = create_app().test_client()

    def upload(self, image, file_format="PNG", **save_options):
        stream = BytesIO()
        image.save(stream, file_format, **save_options)
        stream.seek(0)
        return self.client.post("/scan", data={"image": (stream, f"qr.{file_format.lower()}")})

    def assert_url(self, response, url=EXAMPLE_URL):
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertIn(url, response.get_data(as_text=True))

    def test_transparent_png(self):
        mask = ImageOps.invert(qr_image(EXAMPLE_URL))
        rgba = Image.new("RGBA", mask.size, color="black")
        rgba.putalpha(mask)
        # Two palette entries have identical RGB values. Only tRNS distinguishes them.
        palette = mask.point(lambda alpha: int(alpha > 0)).convert("P")
        palette.putpalette([0, 0, 0] * 256)
        palette.info["transparency"] = 0
        for image in (rgba, palette):
            with self.subTest(mode=image.mode):
                self.assert_url(self.upload(image))

    def test_charset_aware_url(self):
        url = "https://example.org/caf\u00e9"
        # ISO-8859-1 bytes differ from the UTF-8 representation of this URL.
        self.assert_url(self.upload(qr_image(url.encode("latin-1"), eci=3)), url)
        self.assert_url(self.upload(qr_image(url, eci=26)), url)

    def test_explicit_binary_payload(self):
        # ECI 899 marks the bytes as binary even when they can be printed as a URL.
        image = qr_image(EXAMPLE_URL.encode("ascii"), eci=899)
        response = self.upload(image)
        self.assertEqual(response.status_code, 400)
        self.assertIn("binary", response.get_data(as_text=True))

    def test_generated_camera_conditions(self):
        qr = qr_image(EXAMPLE_URL)
        tilted = qr.transform(
            qr.size, Image.Transform.PERSPECTIVE,
            (1.04, 0.05, -8, -0.04, 1.03, 4, 0.0003, 0.0001),
            Image.Resampling.BILINEAR, fillcolor=255,
        ).rotate(9, Image.Resampling.BICUBIC, expand=True, fillcolor=255)
        light = Image.linear_gradient("L").resize(qr.size).point(lambda x: 150 + x * 90 // 255)
        dim = ImageChops.multiply(qr, light).resize(
            (qr.width // 2, qr.height // 2), Image.Resampling.BILINEAR
        ).filter(ImageFilter.GaussianBlur(radius=0.6))
        for condition, image in (("tilt and rotation", tilted), ("uneven light and blur", dim)):
            with self.subTest(condition=condition):
                self.assert_url(self.upload(image, "JPEG", quality=45))

    def test_blank_and_multiple_codes(self):
        first = qr_image(EXAMPLE_URL)
        second = qr_image("https://example.org/two")
        page = Image.new("L", (first.width + second.width, max(first.height, second.height)), 255)
        self.assertEqual(self.upload(page).status_code, 400)
        page.paste(first, (0, 0))
        page.paste(second, (first.width, 0))
        response = self.upload(page)
        self.assertEqual(response.status_code, 400)
        self.assertIn("Multiple QR codes", response.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
