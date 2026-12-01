
import json
import re
import ipaddress
import logging
from pathlib import Path
from urllib.parse import urlparse
from typing import Any

import joblib
import numpy as np
import pandas as pd

from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import (
    train_test_split,
    StratifiedKFold,
    cross_val_score
)
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix
)

from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.svm import LinearSVC
from sklearn.ensemble import (
    RandomForestClassifier,
    ExtraTreesClassifier,
    GradientBoostingClassifier,
    AdaBoostClassifier
)
from sklearn.tree import DecisionTreeClassifier
from sklearn.naive_bayes import MultinomialNB, ComplementNB


# ==========================================================
# SENTINEL AI - WEBSITE URL ANALYSIS
# AI/ML MODEL + CYBERSECURITY ENGINE
# ==========================================================

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("SENTINEL_URL")


# ==========================================================
# PATH CONFIGURATION
# ==========================================================

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_DIR = BACKEND_DIR.parent

DATASET_FILENAME = "sentinel_ai_website_dataset_500.csv"

DATASET_CANDIDATES = [
    PROJECT_DIR / "datasets" / DATASET_FILENAME,
    PROJECT_DIR / "datasets" / "website" / DATASET_FILENAME,
    BACKEND_DIR / "datasets" / DATASET_FILENAME,
    BACKEND_DIR / "datasets" / "website" / DATASET_FILENAME,
]

DATASET_PATH = next(
    (path for path in DATASET_CANDIDATES if path.exists()),
    DATASET_CANDIDATES[0]
)

MODEL_DIR = BACKEND_DIR / "models"
MODEL_DIR.mkdir(parents=True, exist_ok=True)

MODEL_PATH = MODEL_DIR / "website_url_model.joblib"
COMPARISON_PATH = MODEL_DIR / "website_model_comparison.json"


# ==========================================================
# DATASET CONFIGURATION
# ==========================================================

REQUIRED_COLUMNS = [
    "url",
    "requested_information",
    "page_spam_indicators",
    "label",
]

OPTIONAL_FEATURE_COLUMNS = [
    "protocol",
    "hostname",
    "url_length",
    "has_ip_address",
    "subdomain_count",
    "suspicious_keyword_count",
    "has_at_symbol",
    "has_hyphen_in_hostname",
    "uses_shortener_pattern",
]

LABELS = ["Benign", "Suspicious", "Malicious"]

LABEL_RISK_VALUES = {
    "benign": 0,
    "suspicious": 60,
    "malicious": 100,
}


# ==========================================================
# WEBSITE INFORMATION OPTIONS
# Must match Website.vue exactly
# ==========================================================

ALLOWED_INFORMATION = {
    "Username / Email Address",
    "Password / Login Credentials",
    "OTP / Verification Code",
    "Mobile Number",
    "Personal Information",
    "Bank Account Details",
    "Debit / Credit Card Details",
    "UPI ID / Payment Information",
    "Identity Documents (Aadhaar / PAN)",
    "File Download / Application Installation",
    "Browser Permissions (Camera / Microphone / Location)",
    "Other / Not Sure",
}


# ==========================================================
# CYBERSECURITY ENGINE IMPORT
# ==========================================================

try:
    from rules_url import analyze_website_security
except ImportError:
    try:
        from backend.rules_url import analyze_website_security
    except ImportError:
        analyze_website_security = None


# ==========================================================
# FEATURE EXTRACTION
# ==========================================================

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "verification",
    "secure", "update", "account", "password",
    "wallet", "banking", "otp", "reward",
    "prize", "claim", "refund", "free",
    "urgent", "suspended", "unlock",
    "payment", "authenticate"
]

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "cutt.ly",
    "rb.gy",
    "is.gd",
    "rebrand.ly",
    "ow.ly",
    "shorturl.at",
}


def _clean_text(value: Any) -> str:
    if value is None:
        return ""

    if isinstance(value, (list, tuple, set)):
        return " ".join(str(item) for item in value)

    if isinstance(value, (float, np.floating)) and np.isnan(value):
        return ""

    return str(value).strip()


def _normalise_label(label: Any) -> str:
    value = _clean_text(label).lower()

    mapping = {
        "benign": "Benign",
        "safe": "Benign",
        "legitimate": "Benign",
        "normal": "Benign",

        "suspicious": "Suspicious",
        "potentially malicious": "Suspicious",
        "potentially suspicious": "Suspicious",

        "malicious": "Malicious",
        "phishing": "Malicious",
        "spam": "Malicious",
        "fraudulent": "Malicious",
    }

    if value not in mapping:
        raise ValueError(
            f"Unsupported dataset label: {label}. "
            "Use Benign, Suspicious or Malicious."
        )

    return mapping[value]


def _is_ip_address(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _extract_url_features(url: str) -> dict[str, Any]:
    url = _clean_text(url)

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "https://" + url

    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    labels = hostname.split(".") if hostname else []

    is_ip = _is_ip_address(hostname)

    return {
        "protocol": parsed.scheme.lower(),
        "hostname": hostname,
        "url_length": len(url),
        "has_ip_address": int(is_ip),
        "subdomain_count": max(0, len(labels) - 2),
        "suspicious_keyword_count": sum(
            1 for keyword in SUSPICIOUS_KEYWORDS
            if keyword in url.lower()
        ),
        "has_at_symbol": int("@" in url),
        "has_hyphen_in_hostname": int("-" in hostname),
        "uses_shortener_pattern": int(hostname in SHORTENER_DOMAINS),
    }


def _length_bucket(value: Any) -> str:
    try:
        number = float(value)
    except (TypeError, ValueError):
        number = 0

    if number < 30:
        return "short"
    if number < 75:
        return "medium"
    if number < 150:
        return "long"

    return "very_long"


def _number_bucket(value: Any) -> str:
    try:
        number = int(float(value))
    except (TypeError, ValueError):
        number = 0

    if number <= 0:
        return "zero"
    if number <= 2:
        return "low"
    if number <= 5:
        return "medium"

    return "high"


def _row_to_feature_text(row: dict[str, Any]) -> str:
    """
    Convert URL and website indicators into one text representation.

    The same feature extraction function is used during training
    and live prediction.
    """

    url = _clean_text(row.get("url"))

    extracted = _extract_url_features(url)

    features = {}

    for key, derived_value in extracted.items():
        supplied_value = row.get(key)

        if supplied_value is None or _clean_text(supplied_value) == "":
            features[key] = derived_value
        else:
            features[key] = supplied_value

    requested_information = _clean_text(
        row.get("requested_information")
    )

    page_spam_indicators = _clean_text(
        row.get("page_spam_indicators")
    )

    tokens = [
        url,
        requested_information,
        page_spam_indicators,

        f"protocol_{features['protocol']}",
        f"hostname_{features['hostname']}",

        f"url_length_{_length_bucket(features['url_length'])}",
        f"ip_address_{features['has_ip_address']}",
        f"subdomains_{_number_bucket(features['subdomain_count'])}",
        f"suspicious_keywords_{_number_bucket(features['suspicious_keyword_count'])}",

        f"at_symbol_{features['has_at_symbol']}",
        f"hyphen_{features['has_hyphen_in_hostname']}",
        f"shortener_{features['uses_shortener_pattern']}",
    ]

    return " ".join(
        _clean_text(token).lower()
        for token in tokens
        if _clean_text(token)
    )


# ==========================================================
# MODEL DEFINITIONS
# ==========================================================

def _get_models() -> dict[str, Any]:
    return {
        "Logistic Regression": LogisticRegression(
            max_iter=2000,
            class_weight="balanced",
            random_state=42
        ),

        "Linear SVM": LinearSVC(
            class_weight="balanced",
            random_state=42,
            max_iter=5000
        ),

        "Random Forest": RandomForestClassifier(
            n_estimators=200,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1
        ),

        "Extra Trees": ExtraTreesClassifier(
            n_estimators=200,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1
        ),

        "Decision Tree": DecisionTreeClassifier(
            class_weight="balanced",
            random_state=42
        ),

        "Gradient Boosting": GradientBoostingClassifier(
            n_estimators=100,
            learning_rate=0.08,
            max_depth=3,
            random_state=42
        ),

        "AdaBoost": AdaBoostClassifier(
            n_estimators=100,
            learning_rate=0.5,
            random_state=42
        ),

        "SGD Classifier": SGDClassifier(
            loss="modified_huber",
            class_weight="balanced",
            max_iter=2000,
            random_state=42
        ),

        "Multinomial Naive Bayes": MultinomialNB(
            alpha=0.5
        ),

        "Complement Naive Bayes": ComplementNB(
            alpha=0.5
        ),
    }


def _build_pipeline(classifier: Any) -> Pipeline:
    return Pipeline([
        (
            "tfidf",
            TfidfVectorizer(
                lowercase=True,
                strip_accents="unicode",
                analyzer="char",
                ngram_range=(2, 5),
                max_features=5000,
                sublinear_tf=True,
                min_df=1,
            )
        ),
        ("classifier", classifier)
    ])


# ==========================================================
# DATASET LOADING
# ==========================================================

def load_website_dataset() -> pd.DataFrame:

    if not DATASET_PATH.exists():
        raise FileNotFoundError(
            f"Website dataset not found: {DATASET_PATH}\n"
            f"Place {DATASET_FILENAME} in the project's datasets folder."
        )

    df = pd.read_csv(DATASET_PATH)

    df.columns = [
        str(column).strip().lower()
        for column in df.columns
    ]

    missing_columns = [
        column for column in REQUIRED_COLUMNS
        if column not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            "Website dataset is missing required columns: "
            + ", ".join(missing_columns)
        )

    df = df.copy()

    df["url"] = df["url"].apply(_clean_text)

    df["requested_information"] = (
        df["requested_information"].apply(_clean_text)
    )

    df["page_spam_indicators"] = (
        df["page_spam_indicators"].apply(_clean_text)
    )

    df = df[
        (df["url"] != "")
        & (df["label"].notna())
    ].copy()

    df["label"] = df["label"].apply(_normalise_label)

    for column in OPTIONAL_FEATURE_COLUMNS:
        if column not in df.columns:
            df[column] = None

    if df["label"].nunique() < 2:
        raise ValueError(
            "The website dataset must contain at least two different labels."
        )

    return df.reset_index(drop=True)


# ==========================================================
# MODEL COMPARISON AND TRAINING
# ==========================================================

def train_and_select_url_model() -> dict[str, Any]:

    logger.info("Starting SENTINEL AI Website model training.")

    df = load_website_dataset()

    X = [
        _row_to_feature_text(row)
        for row in df.to_dict(orient="records")
    ]

    y = df["label"].to_numpy()

    class_counts = df["label"].value_counts()

    if class_counts.min() < 2:
        raise ValueError(
            "Each label must have at least two dataset rows."
        )

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y
    )

    minimum_class_count = pd.Series(y_train).value_counts().min()
    cv_splits = min(5, int(minimum_class_count))

    if cv_splits < 2:
        raise ValueError(
            "Not enough training examples per class for cross-validation."
        )

    cv = StratifiedKFold(
        n_splits=cv_splits,
        shuffle=True,
        random_state=42
    )

    comparison_results = []
    best_model_name = None
    best_cv_score = -1
    best_test_predictions = None

    models = _get_models()

    for model_name, classifier in models.items():

        logger.info("Training model: %s", model_name)

        pipeline = _build_pipeline(classifier)

        try:
            cv_scores = cross_val_score(
                pipeline,
                X_train,
                y_train,
                cv=cv,
                scoring="f1_macro",
                n_jobs=1,
                error_score="raise"
            )

            pipeline.fit(X_train, y_train)

            predictions = pipeline.predict(X_test)

            accuracy = accuracy_score(y_test, predictions)

            precision = precision_score(
                y_test,
                predictions,
                average="macro",
                zero_division=0
            )

            recall = recall_score(
                y_test,
                predictions,
                average="macro",
                zero_division=0
            )

            f1 = f1_score(
                y_test,
                predictions,
                average="macro",
                zero_division=0
            )

            mean_cv_score = float(np.mean(cv_scores))

            result = {
                "model": model_name,
                "accuracy": round(float(accuracy) * 100, 2),
                "precision": round(float(precision) * 100, 2),
                "recall": round(float(recall) * 100, 2),
                "f1_score": round(float(f1) * 100, 2),
                "cross_validation_f1": round(
                    mean_cv_score * 100, 2
                ),
                "cv_std": round(
                    float(np.std(cv_scores)) * 100, 2
                ),
                "status": "Success"
            }

            comparison_results.append(result)

            if mean_cv_score > best_cv_score:
                best_cv_score = mean_cv_score
                best_model_name = model_name
                best_test_predictions = predictions

        except Exception as exc:
            logger.exception(
                "Model training failed: %s",
                model_name
            )

            comparison_results.append({
                "model": model_name,
                "accuracy": 0,
                "precision": 0,
                "recall": 0,
                "f1_score": 0,
                "cross_validation_f1": 0,
                "cv_std": 0,
                "status": "Failed",
                "error": str(exc)
            })

    if best_model_name is None:
        raise RuntimeError(
            "All website ML models failed during training."
        )

    # ------------------------------------------------------
    # FINAL EVALUATION OF SELECTED MODEL
    # ------------------------------------------------------

    report = classification_report(
        y_test,
        best_test_predictions,
        output_dict=True,
        zero_division=0
    )

    matrix = confusion_matrix(
        y_test,
        best_test_predictions,
        labels=LABELS
    )

    # ------------------------------------------------------
    # RETRAIN SELECTED MODEL USING COMPLETE DATASET
    # ------------------------------------------------------

    final_model = _build_pipeline(
        _get_models()[best_model_name]
    )

    final_model.fit(X, y)

    joblib.dump(final_model, MODEL_PATH)

    # ------------------------------------------------------
    # SAVE MODEL COMPARISON
    # ------------------------------------------------------

    comparison_results.sort(
        key=lambda item: item["cross_validation_f1"],
        reverse=True
    )

    comparison_data = {
        "module": "SENTINEL AI Website URL Security",
        "dataset": str(DATASET_PATH),
        "dataset_rows": int(len(df)),
        "class_distribution": {
            str(key): int(value)
            for key, value in df["label"].value_counts().items()
        },
        "models_tested": len(models),
        "selected_model": best_model_name,
        "selection_metric": "Stratified cross-validation macro F1",
        "cross_validation_folds": cv_splits,
        "selected_model_cv_f1": round(
            best_cv_score * 100, 2
        ),
        "test_metrics": {
            "accuracy": round(
                accuracy_score(y_test, best_test_predictions) * 100, 2
            ),
            "precision": round(
                precision_score(
                    y_test,
                    best_test_predictions,
                    average="macro",
                    zero_division=0
                ) * 100, 2
            ),
            "recall": round(
                recall_score(
                    y_test,
                    best_test_predictions,
                    average="macro",
                    zero_division=0
                ) * 100, 2
            ),
            "f1_score": round(
                f1_score(
                    y_test,
                    best_test_predictions,
                    average="macro",
                    zero_division=0
                ) * 100, 2
            ),
        },
        "classification_report": report,
        "confusion_matrix_labels": LABELS,
        "confusion_matrix": matrix.tolist(),
        "model_comparison": comparison_results,
        "model_path": str(MODEL_PATH),
    }

    with open(COMPARISON_PATH, "w", encoding="utf-8") as file:
        json.dump(
            comparison_data,
            file,
            indent=4,
            ensure_ascii=False
        )

    logger.info(
        "Selected website model: %s",
        best_model_name
    )

    return {
        "success": True,
        "module": "Website URL Security",
        "dataset_rows": len(df),
        "models_tested": len(models),
        "selected_model": best_model_name,
        "cross_validation_f1": round(
            best_cv_score * 100, 2
        ),
        "test_metrics": comparison_data["test_metrics"],
        "model_comparison": comparison_results,
        "model_path": str(MODEL_PATH),
        "comparison_path": str(COMPARISON_PATH),
    }


# ==========================================================
# MODEL LOADING
# ==========================================================

def load_url_model():

    if not MODEL_PATH.exists():
        logger.info(
            "Website model does not exist. Training model now."
        )
        train_and_select_url_model()

    return joblib.load(MODEL_PATH)


def get_url_model_comparison() -> dict[str, Any]:

    if not COMPARISON_PATH.exists():
        train_and_select_url_model()

    with open(COMPARISON_PATH, "r", encoding="utf-8") as file:
        return json.load(file)


# ==========================================================
# AI/ML PREDICTION
# ==========================================================

def _get_prediction_probabilities(
    model: Pipeline,
    feature_text: str
) -> dict[str, float]:

    classifier = model.named_steps["classifier"]

    classes = list(classifier.classes_)

    if hasattr(model, "predict_proba"):
        probabilities = model.predict_proba([feature_text])[0]

    elif hasattr(model, "decision_function"):
        decision = np.asarray(
            model.decision_function([feature_text])
        )

        if decision.ndim == 1:
            decision = np.column_stack([
                -decision,
                decision
            ])

        decision = decision - np.max(
            decision,
            axis=1,
            keepdims=True
        )

        exp_values = np.exp(decision)

        probabilities = (
            exp_values / exp_values.sum(axis=1, keepdims=True)
        )[0]

    else:
        predicted = model.predict([feature_text])[0]

        return {
            label: 100.0 if label == predicted else 0.0
            for label in classes
        }

    return {
        str(label): round(float(probability) * 100, 2)
        for label, probability in zip(classes, probabilities)
    }


def _calculate_ai_risk(
    probabilities: dict[str, float]
) -> float:

    risk = 0.0

    for label, probability in probabilities.items():
        risk_value = LABEL_RISK_VALUES.get(
            label.lower(),
            60
        )

        risk += (probability / 100.0) * risk_value

    return round(min(max(risk, 0), 100), 2)


# ==========================================================
# REQUESTED INFORMATION VALIDATION
# ==========================================================

def _validate_requested_information(
    requested_information: Any
) -> list[str]:

    if not isinstance(requested_information, list):
        raise ValueError(
            "Requested information must be a list."
        )

    if not 1 <= len(requested_information) <= 3:
        raise ValueError(
            "Please select between 1 and 3 information types."
        )

    cleaned_information = [
        _clean_text(item)
        for item in requested_information
    ]

    if any(not item for item in cleaned_information):
        raise ValueError(
            "Invalid information type selected."
        )

    if len(set(cleaned_information)) != len(cleaned_information):
        raise ValueError(
            "Duplicate information types are not allowed."
        )

    invalid_information = [
        item
        for item in cleaned_information
        if item not in ALLOWED_INFORMATION
    ]

    if invalid_information:
        raise ValueError(
            "Unsupported information types: "
            + ", ".join(invalid_information)
        )

    return cleaned_information


# ==========================================================
# MAIN WEBSITE URL ANALYSIS
# ==========================================================

def analyze_website_url(
    url: str,
    requested_information: list[str] | None = None,
    additional_details: str = ""
) -> dict[str, Any]:

    url = _clean_text(url)
    additional_details = _clean_text(additional_details)

    if not url:
        raise ValueError("Website URL cannot be empty.")

    # Validate the information selected by the user.
    requested_information = _validate_requested_information(
        requested_information
    )

    row = {
        "url": url,
        "requested_information": requested_information,
        "page_spam_indicators": additional_details,
    }

    row.update(_extract_url_features(url))

    feature_text = _row_to_feature_text(row)

    # ------------------------------------------------------
    # AI/ML ANALYSIS
    # ------------------------------------------------------

    model = load_url_model()

    predicted_label = str(
        model.predict([feature_text])[0]
    )

    probabilities = _get_prediction_probabilities(
        model,
        feature_text
    )

    ai_ml_score = _calculate_ai_risk(probabilities)

    selected_model = "Unknown"

    try:
        comparison = get_url_model_comparison()

        selected_model = comparison.get(
            "selected_model",
            "Unknown"
        )

    except Exception:
        logger.exception(
            "Could not load website model metadata."
        )

    # ------------------------------------------------------
    # CYBERSECURITY ANALYSIS
    # ------------------------------------------------------

    if analyze_website_security is None:
        raise ImportError(
            "Could not import analyze_website_security from "
            "rules_url.py. Check that rules_url.py is "
            "inside the backend folder."
        )

    cybersecurity_result = analyze_website_security(
        url=url,
        requested_information=requested_information,
        additional_details=additional_details
    )

    cybersecurity_score = float(
        cybersecurity_result.get(
            "cybersecurity_threat_score",
            cybersecurity_result.get("score", 0)
        )
    )

    # Keep cybersecurity score within the 0-100 range.
    cybersecurity_score = min(
        max(cybersecurity_score, 0),
        100
    )

    # ------------------------------------------------------
    # FINAL COMBINED SCORE
    # 50% AI/ML + 50% CYBERSECURITY
    # ------------------------------------------------------

    final_threat_score = round(
        (ai_ml_score * 0.50)
        + (cybersecurity_score * 0.50),
        2
    )

    if final_threat_score >= 75:
        risk_level = "High Risk"
        classification = "Malicious"

    elif final_threat_score >= 40:
        risk_level = "Medium Risk"
        classification = "Suspicious"

    else:
        risk_level = "Low Risk"
        classification = "Benign"

    # ------------------------------------------------------
    # COMBINED EXPLANATIONS
    # ------------------------------------------------------

    ai_reason = (
        f"The selected AI/ML model ({selected_model}) predicted "
        f"{predicted_label} with an estimated risk score of "
        f"{ai_ml_score}%."
    )

    cyber_reasons = cybersecurity_result.get(
        "reasons",
        ["No configured cybersecurity rules were triggered."]
    )

    if isinstance(cyber_reasons, str):
        cyber_reasons = [cyber_reasons]
    elif not isinstance(cyber_reasons, list):
        cyber_reasons = list(cyber_reasons)

    all_reasons = list(dict.fromkeys(
        [ai_reason] + cyber_reasons
    ))

    recommended_actions = cybersecurity_result.get(
        "recommended_actions",
        []
    )

    if isinstance(recommended_actions, str):
        recommended_actions = [recommended_actions]

    if final_threat_score >= 75:
        recommended_actions = list(dict.fromkeys(
            recommended_actions + [
                "Do not enter sensitive information on this website.",
                "Avoid downloading files from this website.",
                "Verify the domain using an official source."
            ]
        ))

    elif final_threat_score >= 40:
        recommended_actions = list(dict.fromkeys(
            recommended_actions + [
                "Verify the website before sharing personal information.",
                "Do not provide OTPs, passwords or banking credentials."
            ]
        ))

    # ------------------------------------------------------
    # FINAL RESPONSE
    # ------------------------------------------------------

    return {
        "success": True,
        "module": "website",

        "url": url,
        "domain": cybersecurity_result.get(
            "domain",
            row["hostname"]
        ),

        "selected_model": selected_model,
        "predicted_label": predicted_label,
        "model_probabilities": probabilities,

        "aiml_engine": (
            "SENTINEL AI Website Machine Learning Engine"
        ),

        "cybersecurity_engine": (
            "SENTINEL AI Website Cybersecurity Engine"
        ),

        "ai_ml_score": ai_ml_score,
        "cybersecurity_score": cybersecurity_score,

        "engine_scores": {
            "ai_ml": ai_ml_score,
            "cybersecurity": cybersecurity_score,
        },

        "score_weights": {
            "ai_ml": 50,
            "cybersecurity": 50,
        },

        "final_threat_score": final_threat_score,
        "threat_score": final_threat_score,
        "overall_score": final_threat_score,

        "risk_level": risk_level,
        "classification": classification,
        "verdict": classification,

        "ai_ml_reason": ai_reason,
        "cybersecurity_reason": cyber_reasons,
        "reasons": all_reasons,

        "findings": cybersecurity_result.get(
            "findings",
            []
        ),

        "detected_categories": cybersecurity_result.get(
            "detected_categories",
            []
        ),

        "requested_information": requested_information,

        "url_features": row,

        "recommended_actions": recommended_actions,

        "disclaimer": (
            "The AI/ML score is a model-derived risk estimate, "
            "not a calibrated probability. The cybersecurity score "
            "is based on configured heuristic rules. User-reported "
            "information requests are not independently verified. "
            "A low score does not prove that a website is safe."
        )
    }


# ==========================================================
# COMPATIBILITY ALIASES
# ==========================================================

def train_and_select_model():
    return train_and_select_url_model()


def get_model_comparison():
    return get_url_model_comparison()


def analyze_url(
    url: str,
    requested_information: list[str] | None = None,
    additional_details: str = ""
):
    return analyze_website_url(
        url,
        requested_information,
        additional_details
    )
