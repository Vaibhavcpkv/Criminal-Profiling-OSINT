# modules/twitter_scraper.py

from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from webdriver_manager.chrome import ChromeDriverManager
from bs4 import BeautifulSoup
import time
import re

def scrape_twitter_profile(username):
    """
    Scrapes Twitter/X profile using Selenium + WebDriver Manager.
    Auto-downloads correct ChromeDriver version - no version conflicts!
    """
    print(f"\n[+] Scraping Twitter profile for username: {username}...")
    
    data = {
        "display_name": None,
        "bio": None,
        "followers": None,
        "joined": None,
        "tweets": []
    }
    
    # Setup Chrome options
    options = Options()
    options.add_argument('--headless=new')
    options.add_argument('--log-level=3')
    options.add_argument('--disable-gpu')
    options.add_argument('--no-sandbox')
    options.add_argument('--disable-dev-shm-usage')
    options.add_argument('--window-size=1280,2400')
    options.add_argument(
        "--user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    )
    
    # Auto-install correct ChromeDriver
    service = Service(ChromeDriverManager().install())
    driver = None
    
    try:
        driver = webdriver.Chrome(service=service, options=options)
        driver.set_page_load_timeout(30)
        
        # Load profile
        url = f"https://twitter.com/{username}"
        driver.get(url)
        time.sleep(4)
        
        # Scroll to load content
        for _ in range(4):
            try:
                driver.execute_script("window.scrollBy(0, 900);")
            except:
                pass
            time.sleep(1.0)
        
        # Parse with BeautifulSoup
        soup = BeautifulSoup(driver.page_source or "", 'lxml')
        
        # Extract display name
        try:
            dname = soup.find('div', {'data-testid': 'UserName'})
            if dname:
                for sp in dname.find_all("span"):
                    t = sp.get_text(strip=True)
                    if t and not t.startswith("@"):
                        data['display_name'] = t
                        break
        except:
            pass
        
        # Extract bio
        try:
            bio = soup.find('div', {'data-testid': 'UserDescription'})
            if bio:
                data['bio'] = bio.get_text(" ", strip=True)
        except:
            pass
        
        # Extract followers
        page_text = soup.get_text(" ", strip=True)
        try:
            m = re.search(r"([\d\.,]+\s*[KkMm]?)\s+Followers", page_text)
            if m:
                raw = m.group(1).replace(",", "")
                if raw.lower().endswith("k"):
                    data['followers'] = int(float(raw[:-1]) * 1_000)
                elif raw.lower().endswith("m"):
                    data['followers'] = int(float(raw[:-1]) * 1_000_000)
                else:
                    data['followers'] = int(float(raw))
        except:
            pass
        
        # Extract joined date
        try:
            m = re.search(r"Joined\s+([A-Za-z]{3,9}\s+\d{4})", page_text)
            if m:
                data["joined"] = m.group(1)
        except:
            pass
        
        # Extract tweets
        try:
            for art in soup.find_all('article', {'data-testid': 'tweet'})[:20]:
                tdiv = art.find("div", {"data-testid": "tweetText"})
                if tdiv:
                    txt = tdiv.get_text(" ", strip=True)
                    if txt:
                        data["tweets"].append(txt)
            
            if data["tweets"]:
                data["tweets"] = data["tweets"][:10]
        except:
            pass
        
        print("[*] Twitter scraping complete.")
        
    except Exception as e:
        print(f"[X] Twitter scraping error: {e}")
    
    finally:
        if driver:
            try:
                driver.quit()
            except:
                pass
    
    return data
