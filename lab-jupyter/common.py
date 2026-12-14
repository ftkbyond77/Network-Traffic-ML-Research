"""Shared helpers for the CIC-IDS2017 network analytics notebooks."""
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "datasets" / "CIC-IDS2017"
MODEL_DIR = ROOT / "models"
FIG_DIR = ROOT / "reports" / "figures"

# Capture files in chronological order (Mon -> Fri) of the CIC-IDS2017 week
CAPTURES = {
    "Mon": "Benign-Monday",
    "Tue": "Bruteforce-Tuesday",
    "Wed": "DoS-Wednesday",
    "Thu-AM": "WebAttacks-Thursday",
    "Thu-PM": "Infiltration-Thursday",
    "Fri-AM": "Botnet-Friday",
    "Fri-PM1": "Portscan-Friday",
    "Fri-PM2": "DDoS-Friday",
}

CATEGORY = {
    "Benign": "Benign",
    "DoS Hulk": "DoS", "DoS GoldenEye": "DoS", "DoS slowloris": "DoS", "DoS Slowhttptest": "DoS",
    "DDoS": "DDoS",
    "PortScan": "PortScan",
    "FTP-Patator": "BruteForce", "SSH-Patator": "BruteForce",
    "Web Attack - Brute Force": "WebAttack", "Web Attack - XSS": "WebAttack",
    "Web Attack - Sql Injection": "WebAttack",
    "Bot": "Botnet",
    "Infiltration": "Infiltration",
    "Heartbleed": "Heartbleed",
}

# MITRE ATT&CK technique + first-line corrective action per category
PLAYBOOK = pd.DataFrame([
    ("DoS", "T1499 Endpoint DoS", "High", "Rate-limit per source, enable SYN cookies, scale/shield web tier"),
    ("DDoS", "T1498 Network DoS", "Critical", "Upstream scrubbing / CDN, geo & ASN blocking, autoscale edge"),
    ("PortScan", "T1046 Network Service Discovery", "Medium", "Block scanner IP, close unused ports, raise watch-list"),
    ("BruteForce", "T1110 Brute Force", "High", "Account lockout, fail2ban, MFA, disable password SSH/FTP"),
    ("WebAttack", "T1190 Exploit Public-Facing App", "High", "WAF rules (SQLi/XSS), input validation, patch app"),
    ("Botnet", "T1071 Application Layer C2", "Critical", "Isolate host, block C2 domain/IP, reimage endpoint"),
    ("Infiltration", "TA0001 Initial Access", "Critical", "Isolate host, forensic triage, credential reset"),
    ("Heartbleed", "T1190 (CVE-2014-0160)", "Critical", "Patch OpenSSL, revoke & reissue certificates"),
], columns=["Category", "MITRE ATT&CK", "Severity", "Corrective Action"])

DROP_CONSTANT = [
    "Bwd PSH Flags", "Bwd URG Flags", "Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk",
    "Fwd Avg Bulk Rate", "Bwd Avg Bytes/Bulk", "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate",
]


def load_cicids(dedupe: bool = False) -> pd.DataFrame:
    """Load all captures with Capture, Seq (in-capture flow order), Label and Category columns."""
    frames = []
    for capture, name in CAPTURES.items():
        df = pd.read_parquet(DATA_DIR / f"{name}-no-metadata.parquet")
        df["Capture"] = capture
        df["Seq"] = np.arange(len(df), dtype=np.int32)
        frames.append(df)
    df = pd.concat(frames, ignore_index=True)

    # Raw labels contain a broken en-dash ("Web Attack � XSS")
    df["Label"] = df["Label"].astype(str).str.replace("�", "-", regex=False)
    df["Category"] = df["Label"].map(CATEGORY)
    df["IsAttack"] = (df["Category"] != "Benign").astype(np.int8)
    df["Capture"] = pd.Categorical(df["Capture"], categories=list(CAPTURES), ordered=True)

    if dedupe:
        df = df.drop_duplicates(subset=feature_columns(df) + ["Label"]).reset_index(drop=True)
    return df


def feature_columns(df: pd.DataFrame) -> list[str]:
    meta = {"Label", "Category", "IsAttack", "Capture", "Seq"}
    return [c for c in df.columns if c not in meta and c not in DROP_CONSTANT]


def setup_plots():
    sns.set_theme(style="whitegrid", context="notebook", palette="deep")
    plt.rcParams.update({"figure.dpi": 110, "axes.titleweight": "bold", "figure.figsize": (10, 4.5)})
    pd.set_option("display.float_format", "{:,.4f}".format)
    pd.set_option("display.max_columns", 40)
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    MODEL_DIR.mkdir(parents=True, exist_ok=True)


def save_fig(name: str):
    plt.savefig(FIG_DIR / f"{name}.png", bbox_inches="tight", dpi=140)
