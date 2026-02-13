# modules/sherlock.py

from modules.sherlock_parser import parse_sherlock_output

def run_sherlock(username):
    SHERLOCK_PATH = r"C:\Users\vaibh\OSINT_SHARED\output\nasa.csv"

    results = parse_sherlock_output(
        SHERLOCK_PATH,
        username=username
    )

    return results
