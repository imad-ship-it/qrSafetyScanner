from io import BytesIO
import json
from pathlib import Path
from inspection import inspect_link

from flask import Flask, Request, current_app, render_template, request
from PIL import Image, UnidentifiedImageError
import zxingcpp

from detection import assess
from classifier import hybrid, load_model


class MemoryUploadRequest(Request):
    def _get_file_stream(self, total_content_length, content_type, filename=None, content_length=None):
        return BytesIO()


def create_app(model=None):
    app = Flask(__name__)
    app.request_class = MemoryUploadRequest
    app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024 + 64 * 1024
    app.config["URL_MODEL"] = load_model() if model is None else model
    app.config["DESTINATIONS"] = json.loads(Path(__file__).with_name("destinations.json").read_text(encoding="utf8"))
    benchmark = Path(__file__).parent / "evaluation/benchmark.json"
    app.jinja_env.globals["benchmark"] = json.loads(benchmark.read_text()) if benchmark.exists() else None
    app.after_request(private_response)
    app.register_error_handler(413, too_large)
    app.add_url_rule("/", view_func=index)
    app.add_url_rule("/scan", view_func=scan, methods=["POST"])
    app.add_url_rule("/url", view_func=scan_url, methods=["POST"])
    return app


def private_response(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(self), microphone=()"
    response.headers["Content-Security-Policy"] = "default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'"
    return response


def too_large(_error):
    return render_template("index.html", error="Choose an image under 5 MiB."), 413


def index():
    return render_template("index.html")


def grayscale_for_scan(image):
    if not image.has_transparency_data:
        return image.convert("L")
    layer = image.convert("RGBA")
    background = Image.new("L", image.size, color=255)
    background.paste(layer.convert("L"), mask=layer.getchannel("A"))
    return background


def analyze(payload):
    result = hybrid(assess(payload), current_app.config["URL_MODEL"])
    result.update(inspect_link(result))
    selected = request.form.get("profile")
    if selected:
        expected = current_app.config["DESTINATIONS"].get(selected)
        if not expected:
            raise ValueError("Unknown destination profile.")
        result.update(profile=selected, expected=expected, matches=payload == expected)
        if not result["matches"]:
            result["reasons"].append("The address differs from the registered destination. Do not continue.")
            result["verdict"] = "Dangerous"
    return result


def scan_url():
    payload = request.form.get("url", "").strip()
    try:
        if len(payload) > 4096:
            raise ValueError("Use an address up to 4096 characters.")
        result = analyze(payload)
    except ValueError as error:
        return render_template("index.html", error=str(error)), 400
    return render_template("index.html", result=result)


def decode(upload):
    try:
        if not upload:
            raise ValueError("Choose a QR image first.")
        data = upload.read()
        if len(data) > 5 * 1024 * 1024:
            raise ValueError("Choose an image under 5 MiB.")
        with Image.open(BytesIO(data), formats=["PNG", "JPEG"]) as image:
            if image.width * image.height > 12_000_000:
                raise ValueError("Choose an image under 12 megapixels.")
            symbols = zxingcpp.read_barcodes(
                grayscale_for_scan(image),
                formats=zxingcpp.BarcodeFormat.QRCode,
                text_mode=zxingcpp.TextMode.Plain,
            )
        if not symbols:
            raise ValueError("No QR code found. Try a clearer image with the whole code visible.")
        if len(symbols) > 1:
            raise ValueError("Multiple QR codes found. Crop the image to one code.")
        symbol = symbols[0]
        if symbol.content_type != zxingcpp.ContentType.Text:
            raise ValueError("This QR code contains unsupported binary or structured data.")
        payload = symbol.text
        if "\ufffd" in payload:
            raise ValueError("The QR code text encoding could not be read reliably.")
        return analyze(payload)
    except (UnidentifiedImageError, OSError, SyntaxError, Image.DecompressionBombError):
        raise ValueError("Choose a readable PNG or JPEG image.") from None


def scan():
    uploads = request.files.getlist("image")
    if not 1 <= len(uploads) <= 8:
        return render_template("index.html", error="Choose one to eight images."), 400
    results, errors = [], []
    for upload in uploads:
        try:
            results.append(dict(decode(upload), filename=upload.filename))
        except ValueError as error:
            errors.append(f"{upload.filename} — {error}")
    return render_template("index.html", results=results, error=" ".join(errors)), 200 if results else 400
