"""ML layer: the learned URL model used by the fused risk engine.

The model, its fusion weights and thresholds are produced by
``nexus_sentinel.training`` (domain-separated train/validation/test) and saved
in ``data/models``. Run ``python scripts/train_risk_engine.py`` to retrain.

If scikit-learn or the dataset is missing, a small synthetic Naive Bayes model
is shown for information only, and the verdict uses the rule score.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from functools import lru_cache
import hashlib
import json
import logging
import math
import os
from pathlib import Path
import random
import threading

from nexus_sentinel import risk_engine
from nexus_sentinel.risk_model import FEATURE_INDEX, FEATURE_NAMES, feature_row

_LOGGER = logging.getLogger(__name__)
_ENGINE_ARTIFACT_PATH = Path(__file__).resolve().parent.parent / "data" / "models" / "url_risk_engine.joblib"
_ENGINE_REPORT_PATH = _ENGINE_ARTIFACT_PATH.with_name("url_risk_engine_report.json")
_MODEL_HISTORY_PATH = _ENGINE_ARTIFACT_PATH.with_name("url_risk_engine_history.json")
_ENGINE_LOCK = threading.Lock()


@dataclass(frozen=True)
class _EngineBundle:
    model: object
    kind: str
    params: risk_engine.FusionParameters
    report: dict[str, object]
    explainer: object | None


def engine_paths() -> tuple[Path, Path]:
    return _ENGINE_ARTIFACT_PATH, _ENGINE_REPORT_PATH


def _engine_disabled() -> bool:
    return os.environ.get("NEXUS_SENTINEL_URL_MODEL", "1").strip() == "0"


@lru_cache(maxsize=1)
def _get_engine() -> _EngineBundle | None:
    if _engine_disabled():
        return None
    try:
        import joblib  # noqa: F401
        import numpy  # noqa: F401
        import sklearn  # noqa: F401
    except Exception:
        return None
    with _ENGINE_LOCK:
        bundle = _load_engine()
        if bundle is None and os.environ.get("NEXUS_SENTINEL_AUTO_TRAIN", "1").strip() != "0":
            dataset_paths = _resolve_dataset_paths()
            if dataset_paths:
                try:
                    train_and_save(dataset_paths)
                    bundle = _load_engine()
                except Exception:  # pragma: no cover - training failure falls back to rules
                    _LOGGER.exception("Training the URL risk engine failed; using rules only")
        return bundle


def _load_engine() -> _EngineBundle | None:
    import joblib

    if not (_ENGINE_ARTIFACT_PATH.exists() and _ENGINE_REPORT_PATH.exists()):
        return None
    try:
        report = json.loads(_ENGINE_REPORT_PATH.read_text(encoding="utf-8"))
        artifact = joblib.load(_ENGINE_ARTIFACT_PATH)
    except Exception:
        return None
    params = risk_engine.FusionParameters.from_report(report)
    if (
        params is None
        or not isinstance(artifact, dict)
        or artifact.get("feature_names") != list(FEATURE_NAMES)
        or report.get("engine_version") != risk_engine.ENGINE_VERSION
    ):
        return None
    dataset_paths = _resolve_dataset_paths()
    if dataset_paths and report.get("dataset_signature") not in (None, _dataset_signature(dataset_paths)):
        return None  # dataset changed: retrain
    model = _single_threaded(artifact["model"])
    kind = str(artifact.get("kind"))
    explainer = None
    if kind != "logistic_regression":
        try:
            import shap

            explainer = shap.TreeExplainer(model)
        except Exception:
            explainer = None
    return _EngineBundle(model=model, kind=kind, params=params, report=report, explainer=explainer)


def train_and_save(dataset_paths: list[Path] | None = None, progress=None) -> dict[str, object]:
    import joblib

    from nexus_sentinel.training import train_engine

    dataset_paths = dataset_paths or _resolve_dataset_paths()
    artifact, report = train_engine(dataset_paths, progress=progress or (lambda message: _LOGGER.info(message)))
    report["dataset_signature"] = _dataset_signature(dataset_paths)
    report["dataset_version"] = report["dataset_signature"]["signature_hash"]
    report["dataset_names"] = [path.stem for path in dataset_paths]
    report["training_source"] = _build_training_source_label(dataset_paths)
    _ENGINE_ARTIFACT_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(artifact, _ENGINE_ARTIFACT_PATH)
    _ENGINE_REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    _append_report_history(report)
    _get_engine.cache_clear()
    return report


def update_report(extra: dict[str, object]) -> None:
    """Merge evaluation results (external sets, adversarial suite) into the report."""
    report = json.loads(_ENGINE_REPORT_PATH.read_text(encoding="utf-8"))
    report.update(extra)
    _ENGINE_REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    _get_engine.cache_clear()


def fusion_parameters() -> risk_engine.FusionParameters | None:
    bundle = _get_engine()
    if bundle is None:
        return None
    # Expert weights learned from analyst reviews, when adopted (re-read when the file changes).
    from nexus_sentinel.weight_learning import active_weights

    learned = active_weights(model_id=engine_model_id())
    return replace(bundle.params, expert_weights=learned) if learned else bundle.params


def engine_model_id() -> str | None:
    """Identifies the trained URL model; learned expert weights are tied to it."""
    bundle = _get_engine()
    return str(bundle.report.get("trained_at")) if bundle and bundle.report.get("trained_at") else None


def url_model_output(url: str, explain: bool = True) -> dict[str, object] | None:
    """Margin (log-odds) of the learned URL model and per-feature contributions."""
    bundle = _get_engine()
    if bundle is None:
        return None
    import numpy as np

    from nexus_sentinel.training import model_margin

    values = feature_row(url)
    matrix = np.asarray([values], dtype=float)
    margin = float(model_margin(bundle.model, bundle.kind, matrix)[0])
    contributions: list[dict[str, object]] = []
    if explain:
        raw = _explain_row(bundle, matrix)
        if raw is not None:
            for name, value, contribution in zip(FEATURE_NAMES, values, raw):
                if abs(float(contribution)) < 1e-6:
                    continue
                spec = FEATURE_INDEX[name]
                contributions.append(
                    {
                        "feature": name,
                        "label": spec.label,
                        "description": spec.description,
                        "value": round(float(value), 4),
                        "contribution": round(float(contribution), 4),
                    }
                )
    return {
        "margin": margin,
        "contributions": contributions,
        "kind": bundle.kind,
        "features": {name: round(float(value), 4) for name, value in zip(FEATURE_NAMES, values)},
    }


def _explain_row(bundle: _EngineBundle, matrix):
    import numpy as np

    if bundle.kind == "logistic_regression":
        scaler, linear = bundle.model[0], bundle.model[-1]
        return ((matrix - scaler.mean_) / scaler.scale_ * linear.coef_[0])[0]
    if bundle.explainer is None:
        return None
    try:
        values = bundle.explainer.shap_values(matrix)
    except Exception:
        return None
    values = np.asarray(values[-1] if isinstance(values, list) else values, dtype=float)
    return (values[0, :, -1] if values.ndim == 3 else values[0]).tolist()


def build_ml_analysis(
    extracted_features: dict[str, object],
    content_analysis: dict[str, object],
    redirect_analysis: dict[str, object],
    url_model: dict[str, object] | None = None,
) -> dict[str, object]:
    vector = _feature_vector(extracted_features, content_analysis, redirect_analysis)
    feature_vector = build_feature_vector_row(extracted_features, content_analysis, redirect_analysis)
    bundle = _get_engine() if url_model else None
    if bundle is None or url_model is None:
        return _build_fallback_ml_analysis(vector, feature_vector)

    params = bundle.params
    # URL-only probability on the calibrated (validation-fitted) scale.
    probability = risk_engine.sigmoid(params.intercept + params.url_model_weight * float(url_model["margin"]))
    contributions = sorted(url_model.get("contributions", []), key=lambda item: -abs(float(item["contribution"])))
    top = contributions[:5]
    strongest = max((abs(float(item["contribution"])) for item in top), default=0.0)
    report = bundle.report
    return {
        "status": "available",
        "model_name": str(report.get("model_name")),
        "model_version": str(report.get("engine_version")),
        "trained_at": report.get("trained_at"),
        "dataset_version": str(report.get("dataset_version", "unknown")),
        "calibration_method": "logistic fusion fitted on the validation split",
        "prediction_probability": round(probability * 100, 1),
        "predicted_classification": _classify_probability(
            probability, {"safe": params.suspicious_threshold, "phishing": params.phishing_threshold}
        ),
        "confidence_label": _confidence_label(probability),
        "explanation_method": "linear" if bundle.kind == "logistic_regression" else "shap",
        "shap_status": "available" if top else "unavailable",
        "feature_vector": dict(url_model.get("features") or {}),
        "top_signals": [
            {
                "feature": item["feature"],
                "label": item["label"],
                "description": item["description"],
                "direction": "raises risk" if float(item["contribution"]) >= 0 else "lowers risk",
                "strength": round(abs(float(item["contribution"])), 4),
                "strength_pct": round(abs(float(item["contribution"])) / strongest * 100, 1) if strongest else 0.0,
            }
            for item in top
        ],
        "global_top_features": list(report.get("global_top_features", [])),
        "training_source": report.get("training_source"),
        "training_samples": sum(int(split["samples"]) for split in report.get("split_sizes", {}).values()),
        "decision_thresholds": {"safe": params.suspicious_threshold, "phishing": params.phishing_threshold},
        "notes": (
            "This is the learned URL model on its own (hostname and path only). The final verdict combines it "
            "with brand-impersonation, page, redirect and infrastructure evidence in the risk engine."
        ),
    }


def get_model_report() -> dict[str, object]:
    bundle = _get_engine()
    dataset_paths = _resolve_dataset_paths()
    history = _read_report_history()
    if bundle is not None:
        report = dict(bundle.report)
        test = report.get("test", {})
        phishing_level = test.get("phishing_level", {})
        suspicious = test.get("suspicious_or_worse", {})
        sizes = report.get("split_sizes", {})
        report.update(
            {
                "status": "available",
                "model_version": report.get("engine_version"),
                "dataset_path": str(dataset_paths[0]) if dataset_paths else None,
                "dataset_paths": [str(path) for path in dataset_paths],
                "dataset_count": len(dataset_paths),
                "training_samples": sum(int(item["samples"]) for item in sizes.values()),
                "calibration_method": "logistic fusion fitted on the validation split",
                "decision_thresholds": {
                    "safe": report.get("fusion", {}).get("thresholds", {}).get("suspicious"),
                    "phishing": report.get("fusion", {}).get("thresholds", {}).get("phishing"),
                },
                # Summary in the shape the dashboard expects: the untouched test split.
                "evaluation": {
                    "precision": suspicious.get("precision"),
                    "recall": suspicious.get("recall"),
                    "f1_score": suspicious.get("f1"),
                    "accuracy": _accuracy(suspicious),
                    "roc_auc": test.get("roc_auc"),
                    "average_precision": test.get("average_precision"),
                    "brier": test.get("brier"),
                    "ece": test.get("ece"),
                    "false_positive_rate": suspicious.get("false_positive_rate"),
                    "phishing_level": phishing_level,
                    "confusion_matrix": [[suspicious.get("tn", 0), suspicious.get("fp", 0)], [suspicious.get("fn", 0), suspicious.get("tp", 0)]],
                    "train_samples": sizes.get("train", {}).get("samples"),
                    "test_samples": sizes.get("test", {}).get("samples"),
                },
                "history": history,
                "history_count": len(history),
            }
        )
        from nexus_sentinel.weight_learning import status as review_learning_status

        report["review_learning"] = review_learning_status()
        return report

    return {
        "status": "fallback",
        "model_name": "SyntheticGaussianNaiveBayes",
        "model_version": "fallback",
        "training_source": "synthetic fallback",
        "training_samples": 850,
        "trained_at": None,
        "dataset_path": str(_resolve_dataset_path()),
        "dataset_paths": [str(path) for path in dataset_paths],
        "dataset_version": "synthetic-fallback",
        "dataset_count": len(dataset_paths),
        "dataset_names": [path.stem for path in dataset_paths],
        "calibration_method": "none",
        "candidate_models": [],
        "decision_thresholds": dict(_RISK_THRESHOLDS),
        "global_top_features": [],
        "evaluation": {},
        "history": history,
        "history_count": len(history),
    }


def _accuracy(metrics: dict[str, object]) -> float | None:
    total = sum(int(metrics.get(key, 0) or 0) for key in ("tp", "fp", "fn", "tn"))
    if not total:
        return None
    return round((int(metrics.get("tp", 0)) + int(metrics.get("tn", 0))) / total, 4)


def _append_report_history(report_payload: dict[str, object]) -> None:
    history = _read_report_history()
    test = report_payload.get("test", {})
    history.append(
        {
            "model_name": report_payload.get("model_name"),
            "model_version": report_payload.get("engine_version"),
            "trained_at": report_payload.get("trained_at"),
            "dataset_version": report_payload.get("dataset_version"),
            "training_source": report_payload.get("training_source"),
            "evaluation": {
                "precision": test.get("suspicious_or_worse", {}).get("precision"),
                "recall": test.get("suspicious_or_worse", {}).get("recall"),
                "f1_score": test.get("suspicious_or_worse", {}).get("f1"),
                "roc_auc": test.get("roc_auc"),
            },
        }
    )
    _MODEL_HISTORY_PATH.parent.mkdir(parents=True, exist_ok=True)
    _MODEL_HISTORY_PATH.write_text(json.dumps(history[-10:], indent=2), encoding="utf-8")


_FEATURE_SPECS = (
    (
        "url_length",
        "Link length",
        "Longer links can hide the real destination inside extra text.",
        lambda features, _content, _redirect: min(
            float(features.get("url_length", 0)) / 120.0, 1.0
        ),
    ),
    (
        "no_https",
        "No HTTPS",
        "Pages without HTTPS can expose anything you type, including passwords.",
        lambda features, _content, _redirect: 0.0
        if features.get("uses_https", False)
        else 1.0,
    ),
    (
        "ip_hostname",
        "Raw IP address",
        "Legitimate services usually use readable names instead of raw server IPs.",
        lambda features, _content, _redirect: 1.0
        if features.get("is_ip_hostname", False)
        else 0.0,
    ),
    (
        "subdomain_count",
        "Extra subdomains",
        "A pile of subdomains can be used to mimic a trusted brand name.",
        lambda features, _content, _redirect: min(
            float(features.get("subdomain_count", 0)) / 5.0, 1.0
        ),
    ),
    (
        "hostname_hyphen_count",
        "Hyphen-heavy hostname",
        "Attackers often stuff fake brand wording into long hyphenated domains.",
        lambda features, _content, _redirect: min(
            float(features.get("hostname_hyphen_count", 0)) / 4.0, 1.0
        ),
    ),
    (
        "path_depth",
        "Deep path",
        "Deep paths can make a suspicious link look messier and harder to inspect.",
        lambda features, _content, _redirect: min(
            float(features.get("path_depth", 0)) / 6.0, 1.0
        ),
    ),
    (
        "encoded_characters",
        "Encoded characters",
        "Encoded text can disguise what a link really points to.",
        lambda features, _content, _redirect: 1.0
        if features.get("has_encoded_characters", False)
        else 0.0,
    ),
    (
        "high_risk_tld",
        "Unusual website ending",
        "Cheap and disposable website endings are used heavily in phishing campaigns.",
        lambda features, _content, _redirect: 1.0
        if features.get("has_suspicious_tld", False)
        else 0.0,
    ),
    (
        "suspicious_keywords",
        "Suspicious words",
        "Words like secure, verify, or login are common social-engineering bait.",
        lambda features, _content, _redirect: min(
            float(len(features.get("suspicious_keywords", ()))) / 3.0, 1.0
        ),
    ),
    (
        "many_query_parameters",
        "Many query items",
        "Very busy links can be used to hide tracking or disguise the destination.",
        lambda features, _content, _redirect: min(
            float(features.get("query_parameter_count", 0)) / 6.0, 1.0
        ),
    ),
    (
        "login_form",
        "Login form detected",
        "A login prompt on a suspicious page can be there to steal credentials.",
        lambda _features, content, _redirect: 1.0
        if content.get("login_form_detected") is True
        else 0.0,
    ),
    (
        "password_field",
        "Password field detected",
        "A password field on a suspicious page is a major credential theft signal.",
        lambda _features, content, _redirect: 1.0
        if content.get("password_field_detected") is True
        else 0.0,
    ),
    (
        "urgency_language",
        "Urgent wording",
        "Phishing pages often create panic so people stop thinking carefully.",
        lambda _features, content, _redirect: 1.0
        if content.get("urgency_language_detected") is True
        else 0.0,
    ),
    (
        "external_scripts",
        "Outside scripts",
        "Code pulled from other sites can be a sign of a hastily assembled page.",
        lambda _features, content, _redirect: 1.0
        if content.get("external_scripts_detected") is True
        else 0.0,
    ),
    (
        "cross_domain_redirect",
        "Cross-site redirect",
        "A redirect to another domain can hide where the link really ends up.",
        lambda _features, _content, redirect: 1.0
        if redirect.get("cross_domain_redirect_detected") is True
        else 0.0,
    ),
    (
        "suspicious_redirect_chain",
        "Suspicious redirect chain",
        "Multiple redirects are often used to obscure the final destination.",
        lambda _features, _content, redirect: 1.0
        if redirect.get("suspicious_redirect_chain") is True
        else 0.0,
    ),
)


_DEFAULT_DATASET_PATH = (
    Path(__file__).resolve().parent.parent
    / "data"
    / "training"
    / "esdaung_phishdataset_balanced_20000.xlsx"
)


_TRAINING_WEIGHTS = (
    0.55,
    1.25,
    1.2,
    0.7,
    0.55,
    0.45,
    0.45,
    0.8,
    0.95,
    0.5,
    0.6,
    1.15,
    0.75,
    0.35,
    0.85,
    0.95,
)


_MODEL_DIR = Path(__file__).resolve().parent.parent / "data" / "models"


_RISK_THRESHOLDS = {"safe": 0.35, "phishing": 0.70}


LEGIT_DEEP_LINKS_PATH = Path(__file__).resolve().parent.parent / "data" / "training" / "legit_deep_links.csv"
_SUPPORTED_DATASET_SUFFIXES = {".xlsx", ".xls", ".csv"}


@dataclass(frozen=True)
class _NaiveBayesModel:
    safe_means: tuple[float, ...]
    safe_variances: tuple[float, ...]
    risky_means: tuple[float, ...]
    risky_variances: tuple[float, ...]
    safe_prior: float
    risky_prior: float

    def predict_probability(self, vector: tuple[float, ...]) -> float:
        safe_log = math.log(self.safe_prior)
        risky_log = math.log(self.risky_prior)

        for index, value in enumerate(vector):
            safe_log += _gaussian_log_pdf(
                value,
                self.safe_means[index],
                self.safe_variances[index],
            )
            risky_log += _gaussian_log_pdf(
                value,
                self.risky_means[index],
                self.risky_variances[index],
            )

        margin = risky_log - safe_log
        return 1.0 / (1.0 + math.exp(-margin))


def _single_threaded(model: object) -> object:
    """Force n_jobs=1 for inference. With n_jobs=-1, every single-row
    prediction starts a thread pool, which is slow and makes concurrent
    batch workers contend heavily."""
    seen: set[int] = set()

    def visit(obj: object) -> None:
        if obj is None or id(obj) in seen:
            return
        seen.add(id(obj))
        if hasattr(obj, "n_jobs"):
            try:
                obj.n_jobs = 1
            except Exception:
                pass
        for attribute in ("estimator", "base_estimator", "calibrated_classifiers_", "estimators_"):
            child = getattr(obj, attribute, None)
            if isinstance(child, (list, tuple)):
                for item in child:
                    visit(item)
            elif child is not None and not isinstance(child, (str, int, float)):
                visit(child)

    visit(model)
    return model


def build_feature_vector_row(
    extracted_features: dict[str, object],
    content_analysis: dict[str, object],
    redirect_analysis: dict[str, object],
) -> dict[str, float]:
    vector = _feature_vector(extracted_features, content_analysis, redirect_analysis)
    return {
        name: round(value, 4)
        for (name, _label, _description, _transform), value in zip(
            _FEATURE_SPECS, vector
        )
    }


def _build_fallback_ml_analysis(
    vector: tuple[float, ...],
    feature_vector: dict[str, float],
) -> dict[str, object]:
    model = _get_fallback_model()
    probability = model.predict_probability(vector)
    predicted_classification = _classify_probability(probability, _RISK_THRESHOLDS)

    return {
        "status": "available",
        "model_name": "SyntheticGaussianNaiveBayes",
        "model_version": "fallback",
        "trained_at": None,
        "dataset_version": "synthetic-fallback",
        "calibration_method": "none",
        "prediction_probability": round(probability * 100, 1),
        "predicted_classification": predicted_classification,
        "confidence_label": _confidence_label(probability),
        "explanation_method": "feature_gap_proxy",
        "shap_status": "unavailable",
        "feature_vector": feature_vector,
        "top_signals": _build_proxy_explanation(model, vector),
        "global_top_features": [],
        "training_source": "synthetic fallback",
        "training_samples": 850,
        "candidate_models": [],
        "decision_thresholds": dict(_RISK_THRESHOLDS),
        "evaluation": {},
        "notes": "A lightweight local model is active. SHAP or the real dataset-backed stack is not available in this interpreter, so the explanation below uses a simpler feature-gap proxy.",
    }


def _feature_vector(
    extracted_features: dict[str, object],
    content_analysis: dict[str, object],
    redirect_analysis: dict[str, object],
) -> tuple[float, ...]:
    return tuple(
        transform(extracted_features, content_analysis, redirect_analysis)
        for _name, _label, _description, transform in _FEATURE_SPECS
    )


@lru_cache(maxsize=1)
def _get_fallback_model() -> _NaiveBayesModel:
    rng = random.Random(42)
    safe_rows: list[tuple[float, ...]] = []
    risky_rows: list[tuple[float, ...]] = []

    for _index in range(850):
        row = tuple(rng.random() for _unused in _FEATURE_SPECS)
        score = sum(value * weight for value, weight in zip(row, _TRAINING_WEIGHTS))
        score += 0.55 * row[1] * row[11]
        score += 0.45 * row[7] * row[8]
        score += 0.35 * row[14] * row[15]

        if score >= 4.65:
            risky_rows.append(row)
        else:
            safe_rows.append(row)

    return _NaiveBayesModel(
        safe_means=_column_stats(safe_rows)[0],
        safe_variances=_column_stats(safe_rows)[1],
        risky_means=_column_stats(risky_rows)[0],
        risky_variances=_column_stats(risky_rows)[1],
        safe_prior=len(safe_rows) / float(len(safe_rows) + len(risky_rows)),
        risky_prior=len(risky_rows) / float(len(safe_rows) + len(risky_rows)),
    )


def _resolve_dataset_path() -> Path:
    return _resolve_dataset_paths()[0] if _resolve_dataset_paths() else _DEFAULT_DATASET_PATH


def _resolve_dataset_paths() -> list[Path]:
    env_path = os.environ.get("NEXUS_SENTINEL_DATASET_PATH", "").strip()
    if env_path:
        candidates = [Path(part).expanduser() for part in env_path.split(os.pathsep) if part.strip()]
    else:
        candidates = [_DEFAULT_DATASET_PATH]
        # Real legitimate deep links (scripts/download_eval_feeds.py --only
        # wikipedia-train). The main dataset's legitimate URLs are mostly short,
        # which taught the model that any digits or depth in a path mean phishing.
        if LEGIT_DEEP_LINKS_PATH.exists():
            candidates.append(LEGIT_DEEP_LINKS_PATH)

    resolved: list[Path] = []
    for candidate in candidates:
        if candidate.is_dir():
            resolved.extend(
                sorted(
                    path
                    for path in candidate.iterdir()
                    if path.suffix.lower() in _SUPPORTED_DATASET_SUFFIXES
                )
            )
        else:
            resolved.append(candidate)
    return [path for path in resolved if path.exists()]


def _dataset_signature(dataset_paths: list[Path] | Path) -> dict[str, object]:
    paths = dataset_paths if isinstance(dataset_paths, list) else [dataset_paths]
    members = []

    for dataset_path in paths:
        stat = dataset_path.stat()
        members.append(
            {
                "path": str(dataset_path.resolve()),
                "size": stat.st_size,
                "mtime_ns": stat.st_mtime_ns,
            }
        )

    signature_hash = hashlib.sha256(
        json.dumps(members, sort_keys=True).encode("utf-8")
    ).hexdigest()[:16]
    return {
        "members": members,
        "signature_hash": signature_hash,
    }


def _column_stats(
    rows: list[tuple[float, ...]],
) -> tuple[tuple[float, ...], tuple[float, ...]]:
    means: list[float] = []
    variances: list[float] = []

    for column_index in range(len(_FEATURE_SPECS)):
        values = [row[column_index] for row in rows]
        mean = sum(values) / float(len(values))
        variance = sum((value - mean) ** 2 for value in values) / float(len(values))
        means.append(mean)
        variances.append(max(variance, 1e-4))

    return tuple(means), tuple(variances)


def _gaussian_log_pdf(value: float, mean: float, variance: float) -> float:
    return -0.5 * math.log(2.0 * math.pi * variance) - ((value - mean) ** 2) / (
        2.0 * variance
    )


def _build_proxy_explanation(
    model: _NaiveBayesModel,
    vector: tuple[float, ...],
) -> list[dict[str, object]]:
    scored_signals: list[tuple[float, dict[str, object]]] = []

    for index, value in enumerate(vector):
        if value <= 0:
            continue

        name, label, description, _transform = _FEATURE_SPECS[index]
        risk_gap = model.risky_means[index] - model.safe_means[index]
        local_strength = (value - model.safe_means[index]) * risk_gap
        scored_signals.append(
            (
                abs(local_strength),
                {
                    "feature": name,
                    "label": label,
                    "description": description,
                    "direction": "raises risk" if local_strength >= 0 else "lowers risk",
                    "strength": round(abs(local_strength), 4),
                    "strength_pct": 0.0,
                },
            )
        )

    scored_signals.sort(key=lambda item: item[0], reverse=True)
    top = [signal for _score, signal in scored_signals[:4]]
    max_strength = max((signal["strength"] for signal in top), default=0.0)

    for signal in top:
        strength = float(signal["strength"])
        signal["strength_pct"] = (
            0.0 if max_strength == 0 else round((strength / max_strength) * 100, 1)
        )

    return top


def _build_training_source_label(dataset_paths: list[Path]) -> str:
    if len(dataset_paths) == 1:
        dataset_path = dataset_paths[0]
        if dataset_path == _DEFAULT_DATASET_PATH:
            return "ESDAUNG PhishDataset balanced set"
        return dataset_path.stem

    return f"Combined local URL datasets ({len(dataset_paths)})"


def _read_report_history() -> list[dict[str, object]]:
    if not _MODEL_HISTORY_PATH.exists():
        return []
    try:
        payload = json.loads(_MODEL_HISTORY_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    if not isinstance(payload, list):
        return []
    return [item for item in payload if isinstance(item, dict)]


def _classify_probability(
    probability: float,
    thresholds: dict[str, float] | None = None,
) -> str:
    thresholds = thresholds or _RISK_THRESHOLDS
    if probability >= float(thresholds["phishing"]):
        return "phishing"
    if probability >= float(thresholds["safe"]):
        return "suspicious"
    return "safe"


def _confidence_label(probability: float) -> str:
    distance = abs(probability - 0.5)
    if distance >= 0.35:
        return "high confidence"
    if distance >= 0.2:
        return "medium confidence"
    return "low confidence"


