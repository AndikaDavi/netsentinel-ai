
from pathlib import Path

import pandas as pd
from sklearn.ensemble import IsolationForest


# ==========================================
# NETSENTINEL AI - ANOMALY DETECTOR
# ==========================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

INPUT_FILE = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "firewall_features.csv"
)

OUTPUT_DIR = PROJECT_ROOT / "data" / "processed"

OUTPUT_FILE = OUTPUT_DIR / "firewall_anomaly_results.csv"


# Features used by the ML model
FEATURE_COLUMNS = [
    "connection_count",
    "unique_destinations",
    "unique_dst_ports",
    "denied_connection_count",
    "allowed_connection_count",
    "total_bytes",
    "avg_bytes",
    "total_packets",
    "avg_packets",
    "unique_protocols",
    "denied_ratio",
    "avg_packets_per_connection",
]


def load_features():

    if not INPUT_FILE.exists():
        raise FileNotFoundError(
            f"Feature dataset not found: {INPUT_FILE}"
        )

    df = pd.read_csv(INPUT_FILE)

    # Normalize column names
    df.columns = (
        df.columns
        .str.strip()
        .str.lower()
    )

    print(f"[INFO] Loaded {len(df)} feature records")
    print("[INFO] Available columns:")
    print(df.columns.tolist())

    if "src_ip" not in df.columns:
        raise ValueError(
            "Column 'src_ip' not found. "
            "Please check feature_engineering.py output."
        )

    return df



def prepare_model_data(df):
    """
    Prepare numerical features for Isolation Forest.
    """

    missing_columns = [
        col for col in FEATURE_COLUMNS
        if col not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing ML features: {missing_columns}"
        )

    # Keep source IP for identification, but do not use it as ML input
    result = df[["src_ip"] + FEATURE_COLUMNS].copy()

    # Convert features to numeric
    for column in FEATURE_COLUMNS:
        result[column] = pd.to_numeric(
            result[column],
            errors="coerce"
        )

    # Replace invalid values
    result[FEATURE_COLUMNS] = (
        result[FEATURE_COLUMNS]
        .replace([float("inf"), float("-inf")], float("nan"))
    )

    result = result.dropna(subset=FEATURE_COLUMNS)

    if len(result) < 2:
        raise ValueError(
            "Isolation Forest requires at least 2 valid records."
        )

    print(f"[INFO] Valid ML records: {len(result)}")

    if len(result) < 20:
        print(
            "[WARNING] Small dataset. "
            "Anomaly results are for experimentation only."
        )

    return result


def train_model(X):
    """
    Train Isolation Forest anomaly detection model.
    """

    model = IsolationForest(
        n_estimators=200,
        contamination="auto",
        random_state=42
    )

    model.fit(X)

    print("[SUCCESS] Isolation Forest model trained")

    return model


def detect_anomalies(model, df):
    """
    Predict normal and anomalous network behavior.
    """

    X = df[FEATURE_COLUMNS]

    # Prediction: 1 = normal, -1 = anomaly
    predictions = model.predict(X)

    # Lower decision function means more anomalous
    decision_scores = model.decision_function(X)

    results = df.copy()

    results["anomaly_prediction"] = predictions

    results["anomaly_status"] = results[
        "anomaly_prediction"
    ].map({
        1: "NORMAL",
        -1: "ANOMALY"
    })

    # Higher anomaly score means more unusual
    results["anomaly_score"] = -decision_scores

    return results


def save_results(results):
    """
    Save anomaly detection results.
    """

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    results.to_csv(
        OUTPUT_FILE,
        index=False
    )

    print(f"[SUCCESS] Results saved to: {OUTPUT_FILE}")


def show_summary(results):
    """
    Display anomaly detection summary.
    """

    total_records = len(results)

    anomaly_count = (
        results["anomaly_status"] == "ANOMALY"
    ).sum()

    normal_count = (
        results["anomaly_status"] == "NORMAL"
    ).sum()

    print("\n" + "=" * 50)
    print("NETSENTINEL AI - ANOMALY DETECTION SUMMARY")
    print("=" * 50)

    print(f"Total records : {total_records}")
    print(f"Normal        : {normal_count}")
    print(f"Anomaly       : {anomaly_count}")

    print("\n[INFO] Detected anomalies:")

    anomalies = results[
        results["anomaly_status"] == "ANOMALY"
    ]

    if anomalies.empty:
        print("No anomalies detected.")
    else:
        print(
            anomalies[
                [
                    "src_ip",
                    "connection_count",
                    "unique_destinations",
                    "unique_dst_ports",
                    "denied_ratio",
                    "anomaly_score"
                ]
            ].to_string(index=False)
        )


def main():

    print("=" * 50)
    print("NETSENTINEL AI - ISOLATION FOREST")
    print("=" * 50)

    features = load_features()

    prepared_data = prepare_model_data(features)

    X = prepared_data[FEATURE_COLUMNS]

    model = train_model(X)

    results = detect_anomalies(
        model,
        prepared_data
    )

    save_results(results)

    show_summary(results)

    print("\n[SUCCESS] Anomaly detection completed!")


if __name__ == "__main__":
    main()
