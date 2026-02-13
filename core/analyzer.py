# core/analyzer.py

import re

def find_emails(text_to_search):
    """Finds all email addresses in a given block of text using RegEx."""
    if not text_to_search:
        return []
    email_regex = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
    return re.findall(email_regex, text_to_search)

def find_usernames(text_to_search):
    """Finds potential social media usernames and filters out email domains."""
    if not text_to_search:
        return []
    
    emails = find_emails(text_to_search)
    email_domains = [email.split('@')[1] for email in emails]

    username_regex = r'(?:@|u/)([a-zA-Z0-9_.-]+)'
    potential_usernames = re.findall(username_regex, text_to_search)
    
    found_usernames = []
    for user in potential_usernames:
        cleaned_user = user.rstrip('.,!?:;')
        if cleaned_user not in email_domains:
            found_usernames.append(cleaned_user)
            
    return found_usernames