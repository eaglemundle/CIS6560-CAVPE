import pandas as pd
import re


def validate_vuln_data(file_path: str) -> None:
    """
    Validates the structural, mathematical, and categorical integrity 
    of the vulnerability scanner dataset.
    """
    df = pd.read_json(file_path)
    total_rows = len(df)
    print(f"=== Dataset Integrity Audit (Total Records: {total_rows}) ===\n")

    # 1. Identifier & Format Validation
    dup_ids = df.duplicated(subset=['Finding ID']).sum()
    cve_pattern = r'^CVE-(1999|20[0-2][0-9])-\d{4,7}$'
    invalid_cves = (~df['CVE ID'].astype(str).str.match(cve_pattern, na=False)).sum()
    print(f"[1] Identifier Check: {dup_ids} duplicate Finding IDs, {invalid_cves} invalid CVE formats")

    # 2. Mathematical & Logical Consistency
    asset_sum = (
        df['Critical assets'] +
        df['High-criticality assets'] +
        df['Medium-criticality assets'] +
        df['Low-criticality assets']
    )
    sum_mismatches = (df['Total affected assets'] != asset_sum).sum()
    exposure_errors = (df['Internet-facing assets'] > df['Total affected assets']).sum()
    print(f"[2] Asset Logic Check: {sum_mismatches} sum mismatches, {exposure_errors} exposure overflows")

    # 3. CVSS Base Score vs. Severity Alignment (CVSS v3 Standard)
    def is_cvss_mismatched(row) -> bool:
        score = row['CVSS base score']
        sev = str(row['CVSS severity']).strip().lower()
        if score == 0.0: return sev != 'none'
        if 0.1 <= score <= 3.9: return sev != 'low'
        if 4.0 <= score <= 6.9: return sev != 'medium'
        if 7.0 <= score <= 8.9: return sev != 'high'
        if 9.0 <= score <= 10.0: return sev != 'critical'
        return True

    cvss_mismatches = df.apply(is_cvss_mismatched, axis=1).sum()
    print(f"[3] CVSS Alignment: {cvss_mismatches} score-severity version variances")

    # 4. Scenario Uniqueness & Severity Distribution
    unique_scenarios = len(df.drop_duplicates(subset=['Vulnerability title', 'Affected product', 'Asset group']))
    high_crit_count = df['CVSS severity'].isin(['Critical', 'High']).sum()
    high_crit_pct = (high_crit_count / total_rows) * 100

    print(f"[4] Scenario Scope: {unique_scenarios} unique cases, {total_rows - unique_scenarios} variations")
    print(f"[5] Severity Profile: {high_crit_pct:.1f}% Critical/High ({high_crit_count}/{total_rows} records)")


if __name__ == "__main__":
    DATASET_PATH = "reference_data/vulnerability_contextualization_scanner_sample_updated.json"
    validate_vuln_data(DATASET_PATH)
