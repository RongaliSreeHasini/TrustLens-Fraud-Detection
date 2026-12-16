"""Lightweight lexical Machine Learning URL risk classifier.

Uses scikit-learn LogisticRegression when available, with a deterministic
pure-Python logistic regression fallback if optional ML packages are absent.
"""

from __future__ import annotations

import math
from typing import Any

try:
    import numpy as np
    from sklearn.linear_model import LogisticRegression
    from sklearn.preprocessing import StandardScaler

    _HAS_SKLEARN = True
except ImportError:  # pragma: no cover
    np = None
    LogisticRegression = None
    StandardScaler = None
    _HAS_SKLEARN = False

from backend.analyzer.heuristics import (
    PHISHING_KEYWORDS,
    SUSPICIOUS_TLDS,
    URL_SHORTENERS,
    shannon_entropy,
)
from backend.analyzer.url_validator import ParsedURL, validate_and_parse_url


FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "subdomain_count",
    "hyphen_count",
    "digit_ratio",
    "domain_entropy",
    "has_ip",
    "has_at_symbol",
    "is_shortener",
    "suspicious_tld",
    "punycode",
    "host_keyword_count",
    "path_keyword_count",
    "non_https_explicit",
]

# Representative lexical benchmark corpus (1 = phishing/fraudulent pattern, 0 = benign pattern).
# Used solely to calibrate lexical structural weights; never treated as ground truth reputation.
_TRAINING_CORPUS: list[tuple[str, int]] = [
    # Benign patterns (0)
    ("https://www.wikipedia.org/wiki/Computer_security", 0),
    ("https://docs.python.org/3/library/urllib.parse.html", 0),
    ("https://github.com/pallets/flask", 0),
    ("https://developer.mozilla.org/en-US/docs/Web/Security", 0),
    ("https://www.nytimes.com/section/technology", 0),
    ("https://openai.com/research", 0),
    ("https://www.bbc.com/news/technology", 0),
    ("https://stackoverflow.com/questions/tagged/python", 0),
    ("https://www.amazon.com/dp/B09G9FPHY6", 0),
    ("https://accounts.google.com/ServiceLogin", 0),
    ("https://www.paypal.com/us/home", 0),
    ("https://www.microsoft.com/en-us/security", 0),
    ("https://stripe.com/docs/api", 0),
    ("https://www.cloudflare.com/learning/security/what-is-https/", 0),
    # Phishing / deceptive lexical patterns (1)
    ("http://paypal-verify-account-login.xyz/auth/confirm", 1),
    ("http://198.51.100.42/secure/banking/login.php", 1),
    ("https://secure.login.apple.com.verify-session.top/unlock", 1),
    ("http://micros0ft-support-alert.click/password/reset", 1),
    ("https://bit.ly/claim-urgent-wallet-bonus", 1),
    ("https://amaz0n-billing-update.icu/signin/verify", 1),
    ("http://xn--pple-43d.com/icloud/recover-account", 1),
    ("https://login-chase-security-check.tk/kyc/otp", 1),
    ("http://www.google.com@evil-login-portal.xyz/signin", 1),
    ("https://airdrop-metamask-claim-reward.buzz/wallet/connect", 1),
    ("http://dhl-parcel-invoice-download.top/file.exe", 1),
    ("https://netflix-payment-suspended-update.cfd/billing", 1),
    ("http://webmail-credential-verify-2026.work/login", 1),
    ("https://tinyurl.com/urgent-bank-verify-now", 1),
]


def extract_lexical_features(parsed: ParsedURL, explicit_non_https: bool = False) -> list[float]:
    """Convert a ParsedURL into a deterministic numerical feature vector."""
    url = parsed.normalized_url
    host = parsed.hostname
    sub_count = len([s for s in parsed.subdomain.split(".") if s])
    digit_count = sum(ch.isdigit() for ch in host)
    digit_ratio = digit_count / max(1, len(host))
    entropy = shannon_entropy(parsed.domain_label)

    host_text = f"{parsed.subdomain}.{parsed.domain_label}".lower()
    path_text = f"{parsed.path} {parsed.query}".lower()
    host_kw_count = sum(1 for kw in PHISHING_KEYWORDS if kw in host_text)
    path_kw_count = sum(1 for kw in PHISHING_KEYWORDS if kw in path_text)

    return [
        float(len(url)),
        float(len(host)),
        float(sub_count),
        float(host.count("-")),
        float(digit_ratio),
        float(entropy),
        1.0 if parsed.is_ip else 0.0,
        1.0 if ("@" in parsed.netloc or "@" in parsed.path) else 0.0,
        1.0 if (parsed.registered_domain in URL_SHORTENERS or host in URL_SHORTENERS) else 0.0,
        1.0 if parsed.suffix.lower() in SUSPICIOUS_TLDS else 0.0,
        1.0 if "xn--" in host else 0.0,
        float(host_kw_count),
        float(path_kw_count),
        1.0 if explicit_non_https else 0.0,
    ]


class _LexicalModelWrapper:
    """Singleton wrapper around scikit-learn or pure-Python logistic regression."""

    def __init__(self) -> None:
        self.backend = "scikit-learn LogisticRegression" if _HAS_SKLEARN else "Pure-Python Logistic Regression"
        self._scaler = None
        self._clf = None
        self._means: list[float] = []
        self._stds: list[float] = []
        self._weights: list[float] = []
        self._bias: float = 0.0
        self._fit()

    def _fit(self) -> None:
        rows: list[list[float]] = []
        labels: list[int] = []
        for raw_url, label in _TRAINING_CORPUS:
            parsed = validate_and_parse_url(raw_url)
            non_https = parsed.explicit_scheme and parsed.scheme != "https"
            rows.append(extract_lexical_features(parsed, explicit_non_https=non_https))
            labels.append(label)

        if _HAS_SKLEARN:
            x_arr = np.array(rows, dtype=float)
            y_arr = np.array(labels, dtype=int)
            self._scaler = StandardScaler()
            x_scaled = self._scaler.fit_transform(x_arr)
            self._clf = LogisticRegression(C=1.0, max_iter=500, random_state=42)
            self._clf.fit(x_scaled, y_arr)
            self._weights = [float(w) for w in self._clf.coef_[0]]
            self._bias = float(self._clf.intercept_[0])
            self._means = [float(m) for m in self._scaler.mean_]
            self._stds = [float(s) if s > 1e-9 else 1.0 for s in self._scaler.scale_]
        else:
            self._fit_pure_python(rows, labels)

    def _fit_pure_python(self, rows: list[list[float]], labels: list[int]) -> None:
        n_samples = len(rows)
        n_features = len(rows[0])
        means = [sum(row[j] for row in rows) / n_samples for j in range(n_features)]
        stds = []
        for j in range(n_features):
            var = sum((row[j] - means[j]) ** 2 for row in rows) / n_samples
            stds.append(math.sqrt(var) if var > 1e-9 else 1.0)

        scaled = [[(row[j] - means[j]) / stds[j] for j in range(n_features)] for row in rows]
        weights = [0.0] * n_features
        bias = 0.0
        lr = 0.15
        reg = 0.02

        for _ in range(400):
            grad_w = [0.0] * n_features
            grad_b = 0.0
            for x_row, y_val in zip(scaled, labels):
                z = sum(w * x for w, x in zip(weights, x_row)) + bias
                z = max(-30.0, min(30.0, z))
                pred = 1.0 / (1.0 + math.exp(-z))
                err = pred - y_val
                grad_b += err
                for j in range(n_features):
                    grad_w[j] += err * x_row[j]
            bias -= lr * (grad_b / n_samples)
            for j in range(n_features):
                weights[j] -= lr * ((grad_w[j] / n_samples) + reg * weights[j])

        self._means = means
        self._stds = stds
        self._weights = weights
        self._bias = bias

    def predict(self, features: list[float]) -> dict[str, Any]:
        if _HAS_SKLEARN and self._scaler is not None and self._clf is not None:
            x_arr = np.array([features], dtype=float)
            x_scaled = self._scaler.transform(x_arr)
            prob = float(self._clf.predict_proba(x_scaled)[0][1])
            scaled_vec = [float(v) for v in x_scaled[0]]
        else:
            scaled_vec = [
                (val - mean) / std for val, mean, std in zip(features, self._means, self._stds)
            ]
            z = sum(w * x for w, x in zip(self._weights, scaled_vec)) + self._bias
            z = max(-30.0, min(30.0, z))
            prob = 1.0 / (1.0 + math.exp(-z))

        contributions = [
            (FEATURE_NAMES[i], round(self._weights[i] * scaled_vec[i], 3))
            for i in range(len(FEATURE_NAMES))
        ]
        top_positive = [
            name.replace("_", " ")
            for name, score in sorted(contributions, key=lambda item: item[1], reverse=True)
            if score > 0.15
        ][:3]

        return {
            "probability": round(prob, 4),
            "confidence_pct": round(prob * 100, 1),
            "model_backend": self.backend,
            "top_signals": top_positive,
        }


_MODEL_INSTANCE: _LexicalModelWrapper | None = None


def _get_model() -> _LexicalModelWrapper:
    global _MODEL_INSTANCE
    if _MODEL_INSTANCE is None:
        _MODEL_INSTANCE = _LexicalModelWrapper()
    return _MODEL_INSTANCE


def run_ml_classification(parsed: ParsedURL) -> dict[str, Any]:
    """Compute lexical ML phishing-similarity probability and bounded score contribution."""
    explicit_non_https = parsed.explicit_scheme and parsed.scheme != "https"
    features = extract_lexical_features(parsed, explicit_non_https=explicit_non_https)
    prediction = _get_model().predict(features)
    prob = prediction["probability"]

    # Bounded contribution (0 to 18 points) so ML supplements transparent rules.
    if prob >= 0.80:
        ml_points = 18
        status = "danger"
    elif prob >= 0.55:
        ml_points = 10
        status = "warning"
    elif prob >= 0.35:
        ml_points = 4
        status = "verified"
    else:
        ml_points = 0
        status = "verified"

    return {
        "status": status,
        "probability": prob,
        "confidence_pct": prediction["confidence_pct"],
        "ml_points": ml_points,
        "model_backend": prediction["model_backend"],
        "top_signals": prediction["top_signals"],
        "note": (
            "Lexical ML estimates statistical similarity to known phishing URL structures "
            "and cannot inspect page content or guarantee legitimacy."
        ),
    }
