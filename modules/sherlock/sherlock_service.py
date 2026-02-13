import csv
import os
import subprocess
import time

SHERLOCK_OUTPUT_DIR = r"C:\Users\vaibh\OSINT_SHARED\output"
SHERLOCK_EXE = r"C:\Users\vaibh\Projects\OSINT_Profiler\.venv\Scripts\sherlock.exe"

def run_sherlock(username: str) -> list[dict]:
    """
    Runs Sherlock scan for username, then reads the CSV results.
    
    Steps:
    1. Execute Sherlock to generate CSV
    2. Read CSV and parse results
    3. Return list of found accounts
    """
    csv_path = os.path.join(SHERLOCK_OUTPUT_DIR, f"{username}.csv")
    
    # ✅ FIX: Actually RUN Sherlock if CSV doesn't exist or is old
    should_run = False
    
    if not os.path.exists(csv_path):
        print(f"[*] Sherlock CSV not found for '{username}', running fresh scan...")
        should_run = True
    else:
        # Check if CSV is older than 1 hour (optional: always run fresh)
        age_seconds = time.time() - os.path.getmtime(csv_path)
        if age_seconds > 3600:  # 1 hour
            print(f"[*] Sherlock CSV for '{username}' is old, running fresh scan...")
            should_run = True
        else:
            print(f"[*] Using cached Sherlock CSV for '{username}' (age: {int(age_seconds)}s)")
    
    # Execute Sherlock
    if should_run:
        try:
            print(f"[→] Running Sherlock scan for '{username}'... (this takes 2-3 minutes)")
            
            # Run Sherlock with timeout
            result = subprocess.run(
                [
                    SHERLOCK_EXE,
                    username,
                    "--csv",
                    "--folderoutput", SHERLOCK_OUTPUT_DIR,
                    "--timeout", "5"  # 5 sec per site for speed
                ],
                capture_output=True,
                text=True,
                timeout=300,  # 5 minute max
                cwd=os.path.dirname(SHERLOCK_EXE)
            )
            
            if result.returncode == 0:
                print(f"[✓] Sherlock scan completed successfully")
            else:
                print(f"[!] Sherlock returned code {result.returncode}")
                print(f"    Output: {result.stdout[:200]}")
                
        except subprocess.TimeoutExpired:
            print(f"[X] Sherlock scan timed out after 5 minutes")
        except Exception as e:
            print(f"[X] Error running Sherlock: {e}")
    
    # Now read the CSV (whether fresh or cached)
    if not os.path.exists(csv_path):
        print(f"[X] Sherlock CSV still not found: {csv_path}")
        return []
    
    results = []
    
    try:
        with open(csv_path, newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            
            for row in reader:
                exists = row.get("exists", "").strip()
                
                # Accept "Claimed" (new Sherlock format)
                if exists.lower() != "claimed":
                    continue
                
                platform = row.get("name", "").strip()
                profile_url = row.get("url_user", "").strip()
                
                if not platform or not profile_url:
                    continue
                
                results.append({
                    "username": username,
                    "platform": platform,
                    "profile_url": profile_url,
                    "confidence": 0.85,
                    "source": "Sherlock",
                    "http_status": row.get("http_status", ""),
                    "response_time": row.get("response_time_s", ""),
                })
        
        print(f"[✓] Sherlock: Loaded {len(results)} accounts for '{username}'")
        
    except Exception as e:
        print(f"[X] Error reading Sherlock CSV: {e}")
        return []
    
    return results
