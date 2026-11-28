import json
import math
import re
from pathlib import Path

MODEL = Path(__file__).with_name("model.json")


def features(host):
    host = host.removesuffix(".").removeprefix("www.")
    labels = host.split(".")
    return {
        "host length": len(host),
        "host digits": sum(c.isdigit() for c in host),
        "host hyphens": host.count("-"),
        "domain labels": host.count(".") + 1,
        "longest label": max(map(len, labels)),
        "longest digit run": max(map(len, re.findall(r"[0-9]+", host)), default=0),
        "distinct host characters": len(set(host)),
        "longest consonant run": max(map(len, re.findall(r"[b-df-hj-np-tv-z]+", host)), default=0),
    }


def hybrid(result, model):
    values = features(result["host"])
    logit = model["intercept"] + sum(model["weights"][k] * math.log1p(v) for k, v in values.items())
    risk = 1 / (1 + math.exp(-max(-60, min(60, logit))))
    baseline = result["verdict"]
    ml_verdict = "Safe"
    if model["high"] is not None and risk >= model["high"]:
        ml_verdict = "Dangerous"
    elif risk >= model["threshold"]:
        ml_verdict = "Suspicious"
    verdict = ml_verdict if baseline == "Safe" or ml_verdict == "Dangerous" else baseline
    reasons = list(result["reasons"])
    if verdict != baseline:
        effects = {k: model["weights"][k] * (math.log1p(v) - model["centers"][k])
                   for k, v in values.items()}
        for name in sorted(effects, key=effects.get, reverse=True)[:2]:
            if effects[name] > 0:
                reasons.append(f"The model raised its score for {name} ({values[name]}).")
    return dict(result, verdict=verdict, baseline=baseline, ml_verdict=ml_verdict, risk=round(100 * risk, 1),
                reasons=reasons)


def load_model():
    return json.loads(MODEL.read_text())
