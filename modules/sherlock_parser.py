import csv
import json
from pathlib import Path

def parse_sherlock_csv(csv_path: str, username: str):
    results = []
    with open(csv_path, newline='', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            results.append({
                "username": username,
                "platform": row.get("Site Name") or row.get("Site"),
                "profile_url": row.get("URL"),
                "found": row.get("Exists", "").lower() == "true",
                "confidence": 0.9 if row.get("Exists", "").lower() == "true" else 0.0
            })
    return results


def parse_sherlock_json(json_path: str, username: str):
    results = []
    with open(json_path, encoding="utf-8") as f:
        data = json.load(f)

    for site, info in data.items():
        results.append({
            "username": username,
            "platform": site,
            "profile_url": info.get("url_user"),
            "found": info.get("status") == "claimed",
            "confidence": 0.95 if info.get("status") == "claimed" else 0.0
        })
    return results


def parse_sherlock_output(path: str, username: str):
    path = Path(path)

    if path.suffix == ".csv":
        return parse_sherlock_csv(path, username)

    if path.suffix == ".json":
        return parse_sherlock_json(path, username)

    raise ValueError("Unsupported Sherlock output format")
