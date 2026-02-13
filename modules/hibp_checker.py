# modules/hibp_checker.py

import json

def check_email(email_address):
    """
    This is a MOCK function. It does not connect to the real HIBP API.
    It returns sample data for testing purposes.
    """
    print(f"\n[+] (MOCK) Checking email: {email_address} for breaches...")

    # We will pretend the email is found in these two sample breaches.
    # This data is structured just like the real HIBP API response.
    sample_breaches = [
        {
            "Name": "Adobe",
            "Domain": "adobe.com",
            "BreachDate": "2013-10-04"
        },
        {
            "Name": "MyFitnessPal",
            "Domain": "myfitnesspal.com",
            "BreachDate": "2018-02-25"
        }
    ]

    print(f"[!] (MOCK) SUCCESS: {email_address} found in {len(sample_breaches)} sample breaches.")
    for breach in sample_breaches:
        print(f"    - Breach: {breach['Name']} ({breach['Domain']})")
        print(f"      Date: {breach['BreachDate']}")

    return sample_breaches

# This part allows us to test this file directly
if __name__ == '__main__':
    test_email = "test@example.com"
    check_email(test_email)