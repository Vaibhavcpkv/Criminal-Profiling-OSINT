import csv


def parse_sherlock_csv(csv_path: str, username: str):
    results = []

    with open(csv_path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)

        for row in reader:
            # Accept account if HTTP status is 200
            if row.get("http_status") != "200":
                continue

            results.append({
                "username": row.get("username", username),
                "platform": row.get("name"),
                "profile_url": row.get("url_user"),
                "confidence": 0.7,
                "source": "Sherlock"
            })

    return results


def parse_sherlock_output(path: str, username: str):
    if path.lower().endswith(".csv"):
        return parse_sherlock_csv(path, username)
    else:
        raise ValueError("Unsupported Sherlock output format")
