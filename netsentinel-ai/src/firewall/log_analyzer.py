
import pandas as pd
from pathlib import Path

# ==========================================
# NETSENTINEL AI - FIREWALL LOG ANALYZER
# Version: 1.0
# ==========================================

# 1. DEFINE PROJECT PATHS

PROJECT_ROOT = Path(__file__).resolve().parents[2]

INPUT_FILE = PROJECT_ROOT / "data" / "synthetic" / "firewall_logs.csv"
REPORT_DIR = PROJECT_ROOT / "reports"

REPORT_DIR.mkdir(parents=True, exist_ok=True)


# 2. LOAD FIREWALL LOGS

def load_logs(file_path):

    print("[INFO] Loading firewall logs...")

    df = pd.read_csv(file_path)

    print(f"[INFO] Loaded {len(df)} records")

    return df


# 3. VALIDATE AND CLEAN DATA

def clean_logs(df):

    print("[INFO] Validating firewall logs...")

    required_columns = [
        "timestamp",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol",
        "action",
        "bytes",
        "packets"
    ]

    missing_columns = [
        col for col in required_columns
        if col not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing required columns: {missing_columns}"
        )

    original_count = len(df)

    # Standardize text fields
    df["action"] = df["action"].astype("string").str.upper()
    df["protocol"] = df["protocol"].astype("string").str.upper()

    # Convert data types
    df["timestamp"] = pd.to_datetime(
        df["timestamp"],
        errors="coerce"
    )

    numeric_columns = [
        "src_port",
        "dst_port",
        "bytes",
        "packets"
    ]

    for col in numeric_columns:
        df[col] = pd.to_numeric(
            df[col],
            errors="coerce"
        )

    # Remove records with invalid essential fields
    df = df.dropna(
        subset=required_columns
    ).copy()

    cleaned_count = len(df)
    removed_count = original_count - cleaned_count

    print(f"[INFO] Original records: {original_count}")
    print(f"[INFO] Valid records: {cleaned_count}")
    print(f"[INFO] Removed records: {removed_count}")

    return df, original_count, removed_count


# 4. ANALYZE TRAFFIC

def analyze_traffic(df):

    print("[INFO] Analyzing network traffic...")

    summary = {}

    summary["total_events"] = len(df)

    summary["allowed_events"] = int(
        (df["action"] == "ALLOW").sum()
    )

    summary["denied_events"] = int(
        (df["action"] == "DENY").sum()
    )

    summary["unique_source_ips"] = int(
        df["src_ip"].nunique()
    )

    summary["unique_destination_ips"] = int(
        df["dst_ip"].nunique()
    )

    summary["top_source_ip"] = (
        df["src_ip"].value_counts().idxmax()
    )

    summary["top_destination_ip"] = (
        df["dst_ip"].value_counts().idxmax()
    )

    summary["top_protocol"] = (
        df["protocol"].value_counts().idxmax()
    )

    summary["top_destination_port"] = int(
        df["dst_port"].value_counts().idxmax()
    )

    return summary


# 5. APPLY SECURITY REVIEW RULES

def detect_suspicious_activity(df):

    print("[INFO] Applying security review rules...")

    # These are investigation indicators,
    # not confirmed malicious activity.

    review_ports = [22, 3389, 4444, 8080]

    conditions = [
        (
            df["packets"] >= 500,
            "HIGH_PACKET_VOLUME"
        ),
        (
            df["dst_port"].isin(review_ports),
            "PORT_REQUIRES_REVIEW"
        ),
        (
            df["action"] == "DENY",
            "FIREWALL_DENIED_CONNECTION"
        )
    ]

    flags = []

    for index, row in df.iterrows():

        reasons = []

        for condition, reason in conditions:

            if condition.loc[index]:
                reasons.append(reason)

        flags.append("; ".join(reasons))

    result = df.copy()

    result["review_reasons"] = flags

    flagged_events = result[
        result["review_reasons"] != ""
    ].copy()

    return flagged_events


# 6. GENERATE TEXT REPORT

def generate_report(
    summary,
    original_count,
    removed_count,
    flagged_events
):

    report_file = REPORT_DIR / "firewall_summary.txt"

    report = f"""
========================================
           NETSENTINEL AI
       FIREWALL ANALYSIS REPORT
========================================

DATA QUALITY
----------------------------------------
Original Records       : {original_count}
Valid Records          : {summary['total_events']}
Removed Records        : {removed_count}

TRAFFIC SUMMARY
----------------------------------------
Total Events            : {summary['total_events']}
Allowed Events          : {summary['allowed_events']}
Denied Events           : {summary['denied_events']}

Unique Source IP        : {summary['unique_source_ips']}
Unique Destination IP   : {summary['unique_destination_ips']}

Top Source IP           : {summary['top_source_ip']}
Top Destination IP      : {summary['top_destination_ip']}

Top Protocol            : {summary['top_protocol']}
Top Destination Port   : {summary['top_destination_port']}

SECURITY REVIEW
----------------------------------------
Flagged Events           : {len(flagged_events)}

NOTE:
Flagged events are investigation indicators.
They are not confirmed security incidents.

========================================
       ANALYSIS COMPLETED
========================================
"""

    report_file.write_text(
        report,
        encoding="utf-8"
    )

    print(report)
    print(f"[SUCCESS] Report saved: {report_file}")


# 7. MAIN EXECUTION

def main():

    print("\nStarting NetSentinel AI Firewall Analyzer...\n")

    # Load data
    df = load_logs(INPUT_FILE)

    # Clean data
    df, original_count, removed_count = clean_logs(df)

    if df.empty:
        raise ValueError("No valid firewall records available.")

    # Analyze traffic
    summary = analyze_traffic(df)

    # Detect suspicious activity
    flagged_events = detect_suspicious_activity(df)

    # Export flagged events
    flagged_file = REPORT_DIR / "firewall_flagged_events.csv"

    flagged_events.to_csv(
        flagged_file,
        index=False
    )

    # Generate report
    generate_report(
        summary,
        original_count,
        removed_count,
        flagged_events
    )

    print("\n[SUCCESS] Firewall analysis completed!")


if __name__ == "__main__":
    main()