# modules/reddit_scraper.py

import praw
from datetime import datetime
import pytz

# Import from centralized config (works in both dev and .exe)
from config.settings import REDDIT_CLIENT_ID, REDDIT_CLIENT_SECRET, REDDIT_USER_AGENT

# Initialize Reddit client safely
reddit = None

try:
    # Check if credentials are properly set
    if (REDDIT_CLIENT_ID and REDDIT_CLIENT_ID.strip() and 
        REDDIT_CLIENT_SECRET and REDDIT_CLIENT_SECRET.strip() and
        REDDIT_CLIENT_ID != "YOUR_CLIENT_ID_HERE" and
        len(REDDIT_CLIENT_ID) > 10):  # Valid Reddit client IDs are longer
        
        reddit = praw.Reddit(
            client_id=REDDIT_CLIENT_ID.strip(),
            client_secret=REDDIT_CLIENT_SECRET.strip(),
            user_agent=REDDIT_USER_AGENT.strip(),
            check_for_async=False  # Important for PyInstaller compatibility
        )
        reddit.read_only = True  # We only read data
        print("[✓] Reddit API initialized successfully")
    else:
        print("[!] Reddit API credentials not configured")
        reddit = None
except Exception as e:
    print(f"[X] Reddit API initialization failed: {e}")
    reddit = None


def scrape_reddit_user(username):
    """
    Scrapes a Reddit user's profile and returns the data as a dictionary.
    """
    print(f"\n[+] Scraping Reddit user: u/{username}...")
    
    # Initialize dictionary
    scraped_data = {
        "posts": [], 
        "comments": [],
        "total_karma": None,
        "creation_date": None
    }
    
    # Check if Reddit is available
    if reddit is None:
        print("[X] Reddit API not configured. Skipping Reddit scan.")
        scraped_data['error'] = "Reddit API not configured"
        return scraped_data
    
    try:
        redditor = reddit.redditor(username)
        
        # Scrape and store profile info
        scraped_data['total_karma'] = redditor.comment_karma + redditor.link_karma
        
        # Convert UTC timestamp to IST
        utc_timestamp = redditor.created_utc
        aware_utc_time = datetime.fromtimestamp(utc_timestamp, tz=pytz.utc)
        ist_creation_time = aware_utc_time.astimezone(pytz.timezone("Asia/Kolkata"))
        scraped_data['creation_date'] = ist_creation_time.strftime('%d-%m-%Y %H:%M:%S %Z')
        
        # Scrape and store recent posts
        for submission in redditor.submissions.new(limit=5):
            scraped_data['posts'].append(f"in r/{submission.subreddit}: \"{submission.title}\"")
        
        # Scrape and store recent comments
        for comment in redditor.comments.new(limit=5):
            comment_body = comment.body.replace('\n', ' ')
            scraped_data['comments'].append(f"in r/{comment.subreddit}: \"{comment_body[:80]}...\"")
            
        print("[*] Reddit scraping complete.")
        
    except Exception as e:
        print(f"[X] An error occurred while scraping Reddit user '{username}'. Error: {e}")
        scraped_data['error'] = str(e)
    
    return scraped_data
