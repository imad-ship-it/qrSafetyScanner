"""End-to-end evaluation on labeled images and controlled destination substitutions."""
from io import BytesIO
import json
from pathlib import Path
from time import perf_counter
import numpy as np
import qrcode
from PIL import Image, ImageFilter
from app import create_app
from classifier import load_model
from benchmark import prepare
from train import qr_check, ScanPage, write_json


def substitutions(client):
    results = {}
    for mode in ('clean', 'tilted', 'blurred'):
        counts = dict(attempts=0, decoded=0, matches=0, mismatches=0)
        times = []
        for index in range(20):
            path = f'/fees/{index}'
            expected = 'https://example.org' + path
            client.application.config['DESTINATIONS']['Synthetic'] = expected
            for address in [expected, 'https://example.net'+path, expected+'?ref=changed']:
                image = qrcode.make(address).convert('L')
                if mode == 'tilted':
                    image = image.rotate(17, Image.Resampling.BICUBIC, expand=True, fillcolor=255)
                if mode == 'blurred':
                    image = image.resize((145,145)).filter(ImageFilter.GaussianBlur(.9))
                buf = BytesIO()
                image.save(buf, 'JPEG', quality=55)
                buf.seek(0)
                start = perf_counter()
                response = client.post('/scan', data={'image':(buf,'code.jpg'), 'profile':'Synthetic'})
                times.append((perf_counter()-start)*1000)
                counts['attempts'] += 1
                page = ScanPage()
                page.feed(response.get_data(as_text=True))
                if page.url != address:
                    continue
                counts['decoded'] += 1
                if expected == address:
                    counts['matches'] += int(b'Exact destination match' in response.data)
                else:
                    counts['mismatches'] += int(b'Destination mismatch' in response.data and page.verdict=='Dangerous')
        results[mode] = dict(**counts, median_ms=round(float(np.median(times)),2),
                             p95_ms=round(float(np.percentile(times,95)),2))
    return results


if __name__ == '__main__':
    tests = prepare()[-1]
    model = load_model()
    client = create_app().test_client()
    report = {k:qr_check(rows, model, client=client, per_class=100) for k,rows in tests.items()}
    report['controlled'] = substitutions(client)
    write_json(Path('evaluation/workflow.json'),report)
    print(json.dumps(report,indent=2))
