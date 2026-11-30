
"""
SENTINEL AI - EMAIL module
Mirrors the WhatsApp/SMS engine architecture:
- AI/ML: 10 classifiers, TF-IDF, selected model, classification + model score
- Cybersecurity: Email-specific transparent rule engine + anomaly detector
- Final score: 50% AI/ML + 50% Cybersecurity
- Separate SQLite scan history for Email

Dataset is synthetic/demo data unless independently verified.
Model scores are confidence-like estimates, not calibrated real-world probabilities.
Anomaly detection means unusual relative to training emails, not malicious by itself.
"""

from __future__ import annotations
from .cybersecurity import analyze_cybersecurity_message
from .rules_email import analyze_email_security

import os
import re
import json
import sqlite3
import logging

from pathlib import Path
from datetime import datetime, timezone
from typing import Any

import joblib
import numpy as np
import pandas as pd

from sklearn.base import clone
from sklearn.calibration import CalibratedClassifierCV
from sklearn.decomposition import TruncatedSVD
from sklearn.ensemble import (
    ExtraTreesClassifier,
    IsolationForest,
    RandomForestClassifier,
)
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import (
    LogisticRegression,
    SGDClassifier,
    PassiveAggressiveClassifier,
)
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import (
    train_test_split,
    StratifiedKFold,
    cross_val_score,
)
from sklearn.naive_bayes import (
    MultinomialNB,
    ComplementNB,
    BernoulliNB,
)
from sklearn.svm import LinearSVC
from sklearn.tree import DecisionTreeClassifier


# ==========================================================
# PATHS
# ==========================================================

BASE_DIR = Path(__file__).resolve().parent
PROJECT_DIR = BASE_DIR.parent

DATASET_PATH = Path(os.getenv(
    "EMAIL_DATASET",
    PROJECT_DIR / "datasets" / "email_dataset.csv"
))

MODEL_DIR = BASE_DIR / "models"
MODEL_PATH = MODEL_DIR / "email_aiml_model.joblib"
METRICS_PATH = MODEL_DIR / "email_model_comparison.json"
DB_PATH = BASE_DIR / "email_history.db"

logger = logging.getLogger("sentinel.email")


# ==========================================================
# LABELS
# ==========================================================

MALICIOUS_LABELS = {
    "malicious", "phishing", "spam", "fraud",
    "scam", "yes", "true", "1", "unsafe"
}

BENIGN_LABELS = {
    "benign", "ham", "legitimate", "normal",
    "safe", "no", "false", "0", "not spam",
    "non spam", "nonspam"
}


def _normalise_label(value: Any) -> str:
    cleaned = (
        str(value)
        .strip()
        .lower()
        .replace("_", " ")
        .replace("-", " ")
    )

    if cleaned in MALICIOUS_LABELS:
        return "Malicious"

    if cleaned in BENIGN_LABELS:
        return "Benign"

    raise ValueError(
        f"Unknown Email label: {value!r}. "
        "Expected Malicious/Benign or equivalent."
    )


# ==========================================================
# DATASET LOADING
# ==========================================================

REQUIRED_COLUMNS = {
    "sender_email",
    "subject",
    "message",
    "label",
}


def _load_email_dataset(path: Path) -> pd.DataFrame:
    encodings = ["utf-8-sig", "utf-8", "latin1"]
    delimiters = [",", "\t", ";", "|"]

    for encoding in encodings:
        for delimiter in delimiters:
            try:
                df = pd.read_csv(
                    path,
                    sep=delimiter,
                    encoding=encoding,
                    engine="python",
                    skipinitialspace=True,
                    on_bad_lines="error",
                )

                df.columns = (
                    df.columns.astype(str)
                    .str.strip()
                    .str.replace("\ufeff", "", regex=False)
                )

                if REQUIRED_COLUMNS.issubset(set(df.columns)):
                    print(
                        f"Email dataset loaded. "
                        f"Encoding={encoding}; "
                        f"delimiter={delimiter!r}; "
                        f"rows={len(df)}"
                    )
                    return df

            except Exception:
                continue

    raise ValueError(
        "Email dataset format/columns not recognized. "
        "Required columns: sender_email, subject, message, label."
    )


# ==========================================================
# MODEL INPUT
# ==========================================================

def _build_email_text(
    sender_email: Any,
    sender_domain: Any,
    subject: Any,
    message: Any,
) -> str:
    sender = str(sender_email or "").strip()
    domain = str(sender_domain or "").strip()
    subject = str(subject or "").strip()
    body = str(message or "").strip()

    return (
        f"Sender Email: {sender}\n"
        f"Sender Domain: {domain}\n"
        f"Subject: {subject}\n"
        f"Email Message: {body}"
    )

# ==========================================================
# 10 AI/ML MODELS
# ==========================================================

def _make_models():
    return {
        "Logistic Regression": LogisticRegression(
            max_iter=1500,
            class_weight="balanced",
        ),

        "Multinomial Naive Bayes": MultinomialNB(alpha=0.5),

        "Complement Naive Bayes": ComplementNB(alpha=0.5),

        "Bernoulli Naive Bayes": BernoulliNB(alpha=0.5),

        "Random Forest": RandomForestClassifier(
            n_estimators=250,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1,
        ),

        "Extra Trees": ExtraTreesClassifier(
            n_estimators=250,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1,
        ),

        "Decision Tree": DecisionTreeClassifier(
            class_weight="balanced",
            random_state=42,
            max_depth=30,
        ),

        "SGD Log-Loss": SGDClassifier(
            loss="log_loss",
            max_iter=2000,
            class_weight="balanced",
            random_state=42,
        ),

        "Calibrated Linear SVC": CalibratedClassifierCV(
            LinearSVC(
                class_weight="balanced",
                random_state=42,
            ),
            cv=3,
        ),

        "Calibrated Passive Aggressive": CalibratedClassifierCV(
            PassiveAggressiveClassifier(
                class_weight="balanced",
                random_state=42,
                max_iter=2000,
            ),
            cv=3,
        ),
    }


# ==========================================================
# TRAIN AND SELECT BEST MODEL
# ==========================================================

def train_and_select_email_model(
    dataset_path: str | Path = DATASET_PATH,
) -> dict:

    path = Path(dataset_path)

    if not path.exists():
        raise FileNotFoundError(
            f"Email dataset not found: {path}. "
            "Place email_dataset.csv inside the datasets folder "
            "or set EMAIL_DATASET."
        )

    df = _load_email_dataset(path)

    df = df.dropna(
        subset=["sender_email", "subject", "message", "label"]
    ).copy()

    for column in ["sender_email", "subject", "message"]:
        df[column] = df[column].astype(str).str.strip()

    df = df[
        (df["message"].str.len() > 0)
        | (df["subject"].str.len() > 0)
    ].copy()

    df["target"] = df["label"].map(_normalise_label)

    if (
        df["target"].nunique() != 2
        or df["target"].value_counts().min() < 5
    ):
        raise ValueError(
            "Need at least 5 samples of both "
            "Malicious and Benign labels."
        )

    # Only sender, subject and body are used as model features.
    # suspicious_reason, threat_category and evidence_source
    # are metadata and must not be used as model inputs.

    X = np.array([
    _build_email_text(
        sender,
        sender.split("@")[-1] if "@" in sender else "",
        subject,
        message,
    )
    for sender, subject, message in zip(
        df["sender_email"],
        df["subject"],
        df["message"],
    )
])

    y = df["target"].values

    x_train, x_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y,
    )

    vectorizer = TfidfVectorizer(
        lowercase=True,
        strip_accents="unicode",
        ngram_range=(1, 2),
        min_df=1,
        max_features=30000,
        sublinear_tf=True,
        token_pattern=r"(?u)\b\w+\b",
    )

    x_train_vec = vectorizer.fit_transform(x_train)
    x_test_vec = vectorizer.transform(x_test)

    cv = StratifiedKFold(
        n_splits=5,
        shuffle=True,
        random_state=42,
    )

    results = []
    fitted = {}

    for name, estimator in _make_models().items():
        try:
            scores = cross_val_score(
                estimator,
                x_train_vec,
                y_train,
                cv=cv,
                scoring="f1_macro",
                n_jobs=None,
            )

            # Fit on training split only for holdout evaluation.
            model = clone(estimator).fit(
                x_train_vec,
                y_train,
            )

            predictions = model.predict(x_test_vec)

            row = {
                "model": name,

                "cv_macro_f1_mean": round(
                    float(scores.mean()), 4
                ),

                "cv_macro_f1_std": round(
                    float(scores.std()), 4
                ),

                "holdout_accuracy": round(
                    float(accuracy_score(y_test, predictions)), 4
                ),

                "holdout_precision_macro": round(
                    float(precision_score(
                        y_test,
                        predictions,
                        average="macro",
                        zero_division=0,
                    )), 4
                ),

                "holdout_recall_macro": round(
                    float(recall_score(
                        y_test,
                        predictions,
                        average="macro",
                        zero_division=0,
                    )), 4
                ),

                "holdout_macro_f1": round(
                    float(f1_score(
                        y_test,
                        predictions,
                        average="macro",
                        zero_division=0,
                    )), 4
                ),
            }

            results.append(row)
            fitted[name] = model

        except Exception as exc:
            logger.exception("Could not train %s", name)

            results.append({
                "model": name,
                "error": str(exc),
            })

    valid = [
        row for row in results
        if "error" not in row
    ]

    if not valid:
        raise RuntimeError(
            "None of the 10 candidate Email models "
            "trained successfully."
        )

    best_row = max(
        valid,
        key=lambda row: row["cv_macro_f1_mean"],
    )

    best_name = best_row["model"]

    # Refit the selected model on all labelled data.
    best_model = clone(_make_models()[best_name])

    full_vectorizer = TfidfVectorizer(
        lowercase=True,
        strip_accents="unicode",
        ngram_range=(1, 2),
        min_df=1,
        max_features=30000,
        sublinear_tf=True,
        token_pattern=r"(?u)\b\w+\b",
    )

    full_vec = full_vectorizer.fit_transform(X)

    best_model.fit(full_vec, y)

    # Separate anomaly detection component.
    svd_components = min(
        100,
        full_vec.shape[1] - 1,
        full_vec.shape[0] - 1,
    )

    if svd_components < 2:
        raise ValueError(
            "Not enough email text features for anomaly detection. "
            "Add more varied training emails."
        )

    svd = TruncatedSVD(
        n_components=svd_components,
        random_state=42,
    )

    train_reduced = svd.fit_transform(full_vec)

    anomaly_detector = IsolationForest(
        n_estimators=200,
        contamination="auto",
        random_state=42,
    ).fit(train_reduced)

    MODEL_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    bundle = {
        "vectorizer": full_vectorizer,
        "model": best_model,
        "model_name": best_name,
        "svd": svd,
        "anomaly_detector": anomaly_detector,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "classes": list(best_model.classes_),
        "feature_columns": [
            "sender_email",
            "subject",
            "message",
        ],
        "target_column": "label",
    }

    joblib.dump(bundle, MODEL_PATH)

    metrics = {
        "selected_model": best_name,
        "selection_metric": "5-fold cross-validation macro-F1",
        "dataset_rows": int(len(df)),
        "train_rows": int(len(x_train)),
        "holdout_rows": int(len(x_test)),
        "target_column": "label",
        "feature_columns": [
            "sender_email",
            "subject",
            "message",
        ],
        "warning": (
            "Synthetic dataset; scores are prototype diagnostics, "
            "not real-world validation."
        ),
        "model_comparison": sorted(
            valid,
            key=lambda row: row["cv_macro_f1_mean"],
            reverse=True,
        ),
        "failed_models": [
            row for row in results
            if "error" in row
        ],
    }

    METRICS_PATH.write_text(
        json.dumps(metrics, indent=2),
        encoding="utf-8",
    )

    return metrics


# ==========================================================
# LOAD MODEL
# ==========================================================

def _load_bundle():
    if not MODEL_PATH.exists():
        train_and_select_email_model()

    return joblib.load(MODEL_PATH)


# ==========================================================
# AI/ML PREDICTION
# ==========================================================

def _probability_for_malicious(
    bundle,
    sender_email: str,
    sender_domain: str,
    subject: str,
    message: str,
) -> tuple[float, str]:

    email_text = _build_email_text(
        sender_email,
        sender_domain,
        subject,
        message,
    )

    vec = bundle["vectorizer"].transform([email_text])
    model = bundle["model"]

    probabilities = model.predict_proba(vec)[0]
    classes = list(model.classes_)

    if "Malicious" in classes:
        index = classes.index("Malicious")
    else:
        index = int(np.argmax(probabilities))

    predicted_label = str(model.predict(vec)[0])

    return (
        float(probabilities[index] * 100),
        predicted_label,
    )

# ==========================================================
# ANOMALY DETECTION
# ==========================================================

def _anomaly_score(
    bundle,
    sender_email: str,
    sender_domain: str,
    subject: str,
    message: str,
) -> dict:

    email_text = _build_email_text(
        sender_email,
        sender_domain,
        subject,
        message,
    )

    vec = bundle["vectorizer"].transform([email_text])
    reduced = bundle["svd"].transform(vec)

    detector = bundle["anomaly_detector"]

    raw = float(detector.decision_function(reduced)[0])
    is_outlier = int(detector.predict(reduced)[0]) == -1

    score = 15.0 if is_outlier else 0.0

    return {
        "is_unusual": is_outlier,
        "anomaly_score": round(score, 2),
        "explanation": (
            "Email differs from the patterns in the training dataset."
            if is_outlier
            else "No strong email-pattern anomaly detected."
        ),
        "raw_detector_value": round(raw, 5),
    }

# ==========================================================
# EMAIL INTELLIGENCE
# ==========================================================

def _email_intelligence(sender_email: str) -> dict:

    if not sender_email:
        return {
            "status": "not_provided",
            "reputation": "unknown",
        }

    return {
        "status": "provider_not_configured",
        "reputation": "unknown",
        "sender_email": sender_email,
        "note": (
            "No verified sender-reputation provider is configured. "
            "This is not a safe/unsafe verdict."
        ),
    }


def _url_intelligence(urls: list[str]) -> dict:

    if not urls:
        return {
            "status": "no_url_found",
            "items": [],
        }

    return {
        "status": "provider_not_configured",
        "items": [
            {
                "url": url,
                "reputation": "unknown",
                "note": (
                    "No live URL reputation provider is configured."
                ),
            }
            for url in urls
        ],
    }


# ==========================================================
# SQLITE INVESTIGATION HISTORY
# ==========================================================

def _save_investigation(payload: dict) -> int:

    DB_PATH.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with sqlite3.connect(DB_PATH) as con:

        con.execute("""
            CREATE TABLE IF NOT EXISTS investigations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                sender_email TEXT,
                subject TEXT,
                message TEXT NOT NULL,
                final_score REAL NOT NULL,
                verdict TEXT NOT NULL,
                report_json TEXT NOT NULL
            )
        """)

        cur = con.execute(
            """
            INSERT INTO investigations(
                created_at,
                sender_email,
                subject,
                message,
                final_score,
                verdict,
                report_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                datetime.now(timezone.utc).isoformat(),
                payload.get("sender_email"),
                payload.get("subject"),
                payload["message"],
                payload["final_threat_score"],
                payload["verdict"],
                json.dumps(payload, ensure_ascii=False),
            ),
        )

        return int(cur.lastrowid)


def get_email_investigation_count(
    sender_email: str | None,
) -> int:

    if not sender_email or not DB_PATH.exists():
        return 0

    with sqlite3.connect(DB_PATH) as con:

        row = con.execute(
            """
            SELECT COUNT(*)
            FROM investigations
            WHERE sender_email = ?
            """,
            (str(sender_email),),
        ).fetchone()

    return int(row[0]) if row else 0


# ==========================================================
# MAIN EMAIL ANALYSIS
# ==========================================================

def analyze_email_message(
    email_address: str,
    message: str,
    subject: str = "",
    sender_domain: str = "",
) -> dict:

    email_address = (email_address or "").strip()
    subject = (subject or "").strip()
    message = (message or "").strip()

    extracted_domain = (
        email_address.rsplit("@", 1)[-1].lower()
        if "@" in email_address
        else ""
    )

    sender_domain = (
        sender_domain.strip().lower()
        or extracted_domain
    )

    if not email_address:
        raise ValueError("Sender email address is empty.")

    if sender_domain != extracted_domain:
        raise ValueError(
            "Sender domain does not match the sender email address."
        )

    if not message and not subject:
        raise ValueError(
            "Email subject and message cannot both be empty."
        )

    if len(message) + len(subject) > 20000:
        raise ValueError(
            "Email content exceeds the 20,000-character limit."
        )

    bundle = _load_bundle()

    # AI/ML engine.
    ai_score, predicted_label = _probability_for_malicious(
        bundle,
        email_address,
        sender_domain,
        subject,
        message,
    )

    # Email-specific cybersecurity rules.
    email_rules = analyze_email_security(
        email_address,
        f"{subject}\n{message}",
    )

    # Shared cybersecurity rules.
    general_rules = analyze_cybersecurity_message(
        f"{subject}\n{message}"
    )

    anomaly = _anomaly_score(
        bundle,
        email_address,
        sender_domain,
        subject,
        message,
    )

    # Combine findings from both cybersecurity engines.
    findings = (
        email_rules.get("findings", [])
        + general_rules.get("findings", [])
    )

    # Avoid double-counting identical findings.
    unique_findings = []
    seen_findings = set()

    for item in findings:
        key = (
            str(item.get("indicator", "")).strip().lower(),
            str(item.get("category", "")).strip().lower(),
        )

        if key not in seen_findings:
            seen_findings.add(key)
            unique_findings.append(item)

    email_rule_score = float(
        email_rules.get("score", 0)
    )

    general_rule_score = float(
        general_rules.get("score", 0)
    )

    # Use the stronger rule score rather than adding two
    # potentially overlapping rule-engine scores.
    combined_rule_score = max(
        email_rule_score,
        general_rule_score,
    )

    # Cybersecurity = 85% rule indicators + 15% anomaly signal.
    cyber_score = min(
        100.0,
        0.85 * combined_rule_score
        + 0.15 * anomaly["anomaly_score"],
    )

    # Final threat score = 50% AI/ML + 50% Cybersecurity.
    final_score = round(
        0.50 * ai_score + 0.50 * cyber_score,
        2,
    )

    verdict = (
        "High Risk" if final_score >= 75
        else "Medium Risk" if final_score >= 40
        else "Low Risk"
    )

    ai_reasons = [
        (
            f"The selected ML model classifies the email as "
            f"{predicted_label} based on learned text patterns."
        ),
        (
            f"Selected model: {bundle['model_name']}. "
            "Its score is a confidence-like estimate, "
            "not a calibrated real-world probability."
        ),
    ]

    cybersecurity_reasons = [
        item.get("reason", "")
        for item in unique_findings
        if item.get("reason")
    ]

    cybersecurity_reasons.extend(
        email_rules.get("reasons", [])
    )

    if anomaly["is_unusual"]:
        cybersecurity_reasons.append(
            anomaly["explanation"]
        )

    if not cybersecurity_reasons:
        cybersecurity_reasons.append(
            "No configured cybersecurity rule was triggered."
        )

    # Remove duplicate explanation strings.
    cybersecurity_reasons = list(
        dict.fromkeys(cybersecurity_reasons)
    )

    urls = list(dict.fromkeys(
        email_rules.get("urls", [])
        + general_rules.get("urls", [])
    ))

    sender_info = _email_intelligence(email_address)
    url_info = _url_intelligence(urls)

    report = {
        "success": True,
        "module": "email",

        "sender_email": email_address,
        "sender_domain": sender_domain,
        "subject": subject,

        "final_threat_score": final_score,
        "threat_percentage": final_score,
        "verdict": verdict,

        "score_method": "50% AI/ML + 50% Cybersecurity",

        "engine_scores": {
            "aiml_threat_score": round(ai_score, 2),
            "cybersecurity_threat_score": round(
                cyber_score, 2
            ),
            "weights": {
                "aiml": 0.5,
                "cybersecurity": 0.5,
            },
        },

        "aiml_engine": {
            "prediction": predicted_label,
            "threat_category": (
                "Malicious"
                if predicted_label == "Malicious"
                else "Benign"
            ),
            "selected_model": bundle["model_name"],
            "confidence_score": round(ai_score, 2),
            "reasons": ai_reasons,
        },

        "cybersecurity_engine": {
            "rule_score": round(
                combined_rule_score, 2
            ),
            "email_rule_score": round(
                email_rule_score, 2
            ),
            "general_rule_score": round(
                general_rule_score, 2
            ),
            "cybersecurity_threat_score": round(
                cyber_score, 2
            ),
            "risk_level": email_rules.get(
                "risk_level", "Unknown"
            ),
            "classification": email_rules.get(
                "classification", "Unknown"
            ),
            "total_rules_triggered": len(
                unique_findings
            ),
            "detected_categories": list(dict.fromkeys(
                email_rules.get("detected_categories", [])
                + general_rules.get("detected_categories", [])
            )),
            "anomaly": anomaly,
            "findings": unique_findings,
            "reasons": cybersecurity_reasons,
            "urls_found": urls,
        },

        "sender_intelligence": sender_info,
        "url_intelligence": url_info,

        "recommended_actions": (
            [
                "Do not reply, click links, open attachments, or share passwords or OTPs.",
                "Verify the sender using an independently obtained official contact channel.",
                "Do not provide banking or personal information in response to unexpected emails.",
                "Report the email to your organization's security team or email provider if suspicious.",
            ]
            if final_score >= 40
            else [
                "Do not share passwords, OTPs, or sensitive information.",
                "Verify unexpected requests through an official communication channel.",
                "Be cautious with links and attachments, even in emails classified as low risk.",
            ]
        ),

        "disclaimer": (
            "Prototype risk score based on training data and configured "
            "rules. It is not proof that an email or sender is malicious. "
            "Sender and URL reputation providers are not configured."
        ),

        "model_metadata": {
            "trained_at": bundle.get("trained_at"),
            "dataset_path": str(DATASET_PATH),
            "selected_model": bundle["model_name"],
        },
    }

    before = get_email_investigation_count(
        email_address
    )

    report["sender_activity"] = {
        "sentinel_investigation_count_before_this_scan": before,
        "sentinel_investigation_count_including_this_scan": (
            before + 1
        ),
        "note": (
            "This counts SENTINEL email investigations only. "
            "It is not the sender's actual email activity."
        ),
    }

    report["investigation_id"] = _save_investigation(
        {
            **report,
            "message": message,
        }
    )

    return report


# ==========================================================
# MODEL COMPARISON
# ==========================================================

def get_email_model_comparison() -> dict:

    if not METRICS_PATH.exists():
        return train_and_select_email_model()

    return json.loads(
        METRICS_PATH.read_text(
            encoding="utf-8"
        )
    )
