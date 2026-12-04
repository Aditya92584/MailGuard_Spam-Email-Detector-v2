import re
import numpy as np
from scipy.sparse import csr_matrix, hstack
from sklearn.feature_extraction.text import TfidfVectorizer

URGENCY_WORDS = [
    "urgent", "verify", "suspended", "password", "otp",
    "account", "click here", "winner", "limited time", "kyc"
]

def extract_tabular_features(texts):
    rows = []
    for text in texts:
        t = text if isinstance(text, str) else ""
        low = t.lower()
        url_count = len(re.findall(r"https?://\S+|www\.\S+", low))
        ip_url = int(bool(re.search(r"https?://\d+\.\d+\.\d+\.\d+", low)))
        urgency_hits = sum(1 for w in URGENCY_WORDS if w in low)
        upper_ratio = sum(1 for c in t if c.isupper()) / max(len(t), 1)
        rows.append([url_count, ip_url, urgency_hits, upper_ratio])
    return csr_matrix(np.array(rows, dtype=np.float32))

class HybridEmailVectorizer:
    def __init__(self):
        self.tfidf = TfidfVectorizer(
            max_features=12000,
            ngram_range=(1, 2),
            stop_words="english",
            dtype=np.float32
        )

    def fit_transform(self, texts):
        x_text = self.tfidf.fit_transform(texts)
        x_tab = extract_tabular_features(texts)
        return hstack([x_text, x_tab]).tocsr()

    def transform(self, texts):
        x_text = self.tfidf.transform(texts)
        x_tab = extract_tabular_features(texts)
        return hstack([x_text, x_tab]).tocsr()
