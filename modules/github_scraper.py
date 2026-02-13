# modules/github_scraper.py

import requests
from datetime import datetime

def scrape_github_user(username):
    """
    Scrapes a GitHub user's profile, recent repos, and public activity using the API.
    """
    print(f"\n[+] Scraping GitHub user: {username}...")
    
    base_url = "https://api.github.com/users"
    scraped_data = {
        "profile": {},
        "repos": [],
        "activity": []
    }

    try:
        # --- 1. Get Profile Data ---
        profile_response = requests.get(f"{base_url}/{username}")
        if profile_response.status_code == 200:
            print("[*] SUCCESS: Found user profile.")
            data = profile_response.json()
            scraped_data["profile"]['name'] = data.get('name')
            scraped_data["profile"]['bio'] = data.get('bio')
            scraped_data["profile"]['location'] = data.get('location')
            scraped_data["profile"]['public_repos'] = data.get('public_repos')
            scraped_data["profile"]['followers'] = data.get('followers')
            created_at_str = data.get('created_at')
            if created_at_str:
                created_at_dt = datetime.strptime(created_at_str, "%Y-%m-%dT%H:%M:%SZ")
                scraped_data["profile"]['account_created'] = created_at_dt.strftime('%d-%m-%Y')
        else:
            print(f"[!] INFO: User '{username}' not found on GitHub.")
            return None

        # --- 2. Get Recent Repositories ---
        # Get the 5 most recently pushed repos
        repos_response = requests.get(f"{base_url}/{username}/repos?sort=pushed&per_page=5")
        if repos_response.status_code == 200:
            for repo in repos_response.json():
                scraped_data["repos"].append({
                    "name": repo.get('name'),
                    "description": repo.get('description'),
                    "language": repo.get('language')
                })

        # --- 3. Get Recent Public Activity ---
        events_response = requests.get(f"{base_url}/{username}/events/public?per_page=5")
        if events_response.status_code == 200:
            for event in events_response.json():
                event_type = event.get('type')
                repo_name = event.get('repo', {}).get('name')
                scraped_data["activity"].append(f"{event_type} at {repo_name}")

    except requests.exceptions.RequestException as e:
        print(f"[X] A network error occurred: {e}")
        return None
        
    print("[*] GitHub scraping complete.")
    return scraped_data