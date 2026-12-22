import re
from contextlib import asynccontextmanager
from pathlib import Path
import joblib
from fastapi import FastAPI, HTTPException, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "artifacts" / "model.joblib"
VECTORIZER_PATH = BASE_DIR / "artifacts" / "vectorizer.joblib"
STATIC_DIR = BASE_DIR / "static"

RED_FLAG_PATTERNS: dict[str, str] = {
    "ip_based_url": r"https?://\d{1,3}(?:\.\d{1,3}){3}(?:/|\b|:)",
    "url_shortener": r"\b(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|is\.gd|buff\.ly)\b",
    "contains_url": r"https?://\S+|www\.\S+",
    "urgency_language": r"\b(?:urgent|urgently|verify|suspended|suspend|24 hours|immediately|action required|expires?)\b",
    "credential_or_otp_request": r"\b(?:password|passcode|otp|pin|cvv|login|sign in|account|kyc|ssn)\b",
}

PROMO_OR_THREAT_CUES = re.compile(
    r"\b(?:free|offer|discount|sale|win|winner|prize|cash|bonus|earn|urgent|verify|suspended|password|otp|pin|login|kyc|click|http|www)\b",
    flags=re.IGNORECASE,
)

TRANSACTIONAL_CUES = re.compile(
    r"\b(?:order|shipped|shipping|delivery|delivered|package|tracking|invoice|receipt|payment|booking|ticket|transaction|debit|credit|card)\b",
    flags=re.IGNORECASE,
)

HIGH_RISK_PHISH_CUES = re.compile(
    r"\b(?:password|passcode|otp|pin|cvv|verify|suspended|suspend|urgent|immediately|24 hours|kyc|sign in|login)\b",
    flags=re.IGNORECASE,
)

ml_state: dict[str, object] = {}


@asynccontextmanager
async def lifespan(app: FastAPI):
    if not MODEL_PATH.exists() or not VECTORIZER_PATH.exists():
        raise RuntimeError(
            f"Missing artifacts in '{BASE_DIR / 'artifacts'}'. Train and save model.joblib and vectorizer.joblib first."
        )
    ml_state["vectorizer"] = joblib.load(VECTORIZER_PATH)
    ml_state["model"] = joblib.load(MODEL_PATH)
    yield
    ml_state.clear()


app = FastAPI(
    title="MailGuard - 3-Class Email Threat API",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/api/status")
def status_check():
    model = ml_state.get("model")
    classes = [str(c) for c in model.classes_] if model is not None else []
    return {
        "status": "ok",
        "classes": classes,
        "review_threshold": {"min": 0.40, "max": 0.65},
    }

class EmailPredictRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=50000)


class SignalAnalysis(BaseModel):
    text_length: int
    uppercase_pct: float
    exclamation_count: int
    url_count: int
    digit_count: int


class EmailPredictResponse(BaseModel):
    prediction: str
    final_decision: str
    needs_review: bool
    review_band: str
    phishing_probability: float
    confidence: float
    threat_score: float
    probabilities: dict[str, float]
    signals: SignalAnalysis
    red_flags: list[str]
    explanation: str


def normalize_email_text(text: str) -> str:
    cleaned = text.replace("•", " ")
    cleaned = re.sub(r"([a-zA-Z0-9])([.,!?:;])([a-zA-Z])", r"\1\2 \3", cleaned)
    cleaned = re.sub(r"([a-zA-Z]):([a-zA-Z])", r"\1: \2", cleaned)
    cleaned = re.sub(r"[ \t]+", " ", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()


def compute_signals(text: str) -> SignalAnalysis:
    length = len(text)
    upper_count = sum(1 for c in text if c.isupper())
    upper_pct = round((upper_count / max(length, 1)) * 100, 1)
    exclamations = text.count("!")
    urls = len(re.findall(r"https?://\S+|www\.\S+", text, flags=re.IGNORECASE))
    digits = sum(1 for c in text if c.isdigit())
    return SignalAnalysis(
        text_length=length,
        uppercase_pct=upper_pct,
        exclamation_count=exclamations,
        url_count=urls,
        digit_count=digits,
    )


def detect_red_flags(text: str) -> list[str]:
    return [
        name
        for name, pattern in RED_FLAG_PATTERNS.items()
        if re.search(pattern, text, flags=re.IGNORECASE)
    ]


@app.get("/health")
def health_check():
    model = ml_state.get("model")
    classes = [str(c) for c in model.classes_] if model is not None else []
    return {
        "status": "ok",
        "classes": classes,
        "review_threshold": {"min": 0.40, "max": 0.65},
    }


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return Response(status_code=204)


@app.post("/predict", response_model=EmailPredictResponse)
def predict_email(payload: EmailPredictRequest):
    vectorizer = ml_state.get("vectorizer")
    model = ml_state.get("model")
    if vectorizer is None or model is None:
        raise HTTPException(status_code=503, detail="Model artifacts are not loaded.")

    raw_text = payload.text.strip()
    if not raw_text:
        raise HTTPException(status_code=400, detail="Email content cannot be empty.")

    normalized_text = normalize_email_text(raw_text)
    features = vectorizer.transform([normalized_text])
    probs = model.predict_proba(features)[0]

    class_probs = {
        str(cls).lower(): round(float(prob), 4)
        for cls, prob in zip(model.classes_, probs)
    }
    for key in ("ham", "spam", "phishing"):
        class_probs.setdefault(key, 0.0)

    ham_p = class_probs["ham"]
    spam_p = class_probs["spam"]
    phishing_p = class_probs["phishing"]

    has_url = bool(re.search(r"https?://\S+|www\.\S+", normalized_text, flags=re.IGNORECASE))
    is_transactional_no_link = (
        not has_url
        and TRANSACTIONAL_CUES.search(normalized_text) is not None
        and HIGH_RISK_PHISH_CUES.search(normalized_text) is None
    )

    predicted_label = max(class_probs, key=class_probs.get)
    confidence = round(class_probs[predicted_label] * 100, 2)

    if is_transactional_no_link:
        threat_score = round(min(100.0, (phishing_p * 55.0) + (spam_p * 20.0)), 2)
    else:
        threat_score = round(min(100.0, (phishing_p * 100.0) + (spam_p * 35.0)), 2)

    sorted_probs = sorted(class_probs.values(), reverse=True)
    margin = sorted_probs[0] - sorted_probs[1] if len(sorted_probs) > 1 else 1.0

    is_short_clean_text = (
        len(normalized_text) < 45
        and not has_url
        and PROMO_OR_THREAT_CUES.search(normalized_text) is None
        and HIGH_RISK_PHISH_CUES.search(normalized_text) is None
        and phishing_p < 0.40
    )
    is_transactional_review = (
        is_transactional_no_link
        and predicted_label == "phishing"
        and phishing_p < 0.75
    )

    if is_short_clean_text:
        predicted_label = "ham"
        needs_review = False
        final_decision = "SAFE · Legitimate Email"
        threat_score = round(min(threat_score, 15.0), 2)
        class_probs = {
            "ham": 0.92,
            "spam": round(min(spam_p, 0.05), 4),
            "phishing": round(min(phishing_p, 0.03), 4),
        }
        total_p = sum(class_probs.values())
        class_probs = {k: round(v / total_p, 4) for k, v in class_probs.items()}
        confidence = round(class_probs["ham"] * 100, 2)
        explanation = (
            f"Message is short ({len(normalized_text)} chars) with no links, promotional offers, "
            f"or urgent/credential cues. Treated as a normal short message."
        )
    elif is_transactional_review:
        needs_review = True
        final_decision = "TRANSACTIONAL CHECK · Verify Sender"
        explanation = (
            f"This reads like a transactional/account alert without links or urgent/credential prompts, "
            f"but phishing probability is {phishing_p * 100:.1f}% (threat score {threat_score:.1f}%). "
            f"Confirm the sender address or official app/statement before acting."
        )
    else:
        needs_review = (
            (0.40 <= phishing_p <= 0.65)
            or (margin < 0.30 and predicted_label != "ham")
            or (predicted_label == "ham" and confidence < 75.0 and threat_score > 25.0)
        )
        if needs_review:
            final_decision = "UNCERTAIN REVIEW · Check"
            explanation = (
                f"Model favored {predicted_label.upper()} ({confidence:.1f}% probability), "
                f"but class probabilities are close or threat score ({threat_score:.1f}%) warrants caution. "
                f"Manual review is recommended."
            )
        elif predicted_label == "phishing":
            final_decision = "HIGH RISK · Phishing Detected"
            explanation = (
                f"Model classified this as PHISHING ({confidence:.1f}% probability) with a "
                f"threat score of {threat_score:.1f}%. Avoid sharing passwords or acting on urgent prompts."
            )
        elif predicted_label == "spam":
            final_decision = "PROMOTIONAL / SPAM · Caution"
            explanation = (
                f"Model classified this as SPAM ({confidence:.1f}% probability) with a "
                f"threat score of {threat_score:.1f}%."
            )
        else:
            final_decision = "SAFE · Legitimate Email"
            explanation = (
                f"Model classified this as HAM ({confidence:.1f}% probability) with a "
                f"threat score of {threat_score:.1f}%."
            )

    return EmailPredictResponse(
        prediction=predicted_label,
        final_decision=final_decision,
        needs_review=needs_review,
        review_band="0.40-0.65",
        phishing_probability=round(phishing_p, 4),
        confidence=confidence,
        threat_score=threat_score,
        probabilities=class_probs,
        signals=compute_signals(raw_text),
        red_flags=detect_red_flags(normalized_text),
        explanation=explanation,
    )


STATIC_DIR.mkdir(exist_ok=True)
app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="static")
