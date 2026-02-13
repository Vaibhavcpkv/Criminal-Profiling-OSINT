"""
Enhanced Email OSINT Profiler
Comprehensive email intelligence gathering with breach detection
"""

import re
import requests
import dns.resolver
import whois
from datetime import datetime
from typing import Dict, List, Optional
import hashlib


class EmailProfiler:
    """Enhanced email profiling with breach detection and validation"""
    
    def __init__(self, hibp_api_key: str = None):
        """
        Initialize Email Profiler
        
        Args:
            hibp_api_key: Have I Been Pwned API key (optional but recommended)
        """
        self.hibp_api_key = hibp_api_key
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        
        # HIBP API headers
        if self.hibp_api_key:
            self.hibp_headers = {
                'hibp-api-key': self.hibp_api_key,
                'User-Agent': 'OSINT-Profiler'
            }
        else:
            self.hibp_headers = None
    
    
    def validate_email_syntax(self, email: str) -> bool:
        """Validate email syntax using regex"""
        pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        return bool(re.match(pattern, email))
    
    
    def check_mx_records(self, domain: str) -> Dict:
        """
        Check MX records to verify domain can receive emails
        
        Returns:
            Dict with validity and MX server info
        """
        try:
            mx_records = dns.resolver.resolve(domain, 'MX')
            servers = [str(record.exchange) for record in mx_records]
            
            return {
                'valid': True,
                'mx_servers': servers,
                'count': len(servers),
                'primary': servers[0] if servers else None
            }
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            return {
                'valid': False,
                'mx_servers': [],
                'count': 0,
                'primary': None,
                'error': 'Domain does not exist or has no MX records'
            }
        except Exception as e:
            return {
                'valid': False,
                'mx_servers': [],
                'count': 0,
                'primary': None,
                'error': str(e)
            }
    
    
    def get_domain_whois(self, domain: str) -> Dict:
        """
        Get WHOIS information for email domain
        
        Returns:
            Dict with domain registration info
        """
        try:
            w = whois.whois(domain)
            
            return {
                'success': True,
                'registrar': w.registrar if hasattr(w, 'registrar') else 'Unknown',
                'creation_date': str(w.creation_date) if hasattr(w, 'creation_date') else 'Unknown',
                'expiration_date': str(w.expiration_date) if hasattr(w, 'expiration_date') else 'Unknown',
                'name_servers': w.name_servers if hasattr(w, 'name_servers') else [],
                'emails': w.emails if hasattr(w, 'emails') else [],
                'org': w.org if hasattr(w, 'org') else 'Unknown'
            }
        except Exception as e:
            return {
                'success': False,
                'error': str(e)
            }
    
    
    def check_hibp_breaches(self, email: str) -> Dict:
        """
        Check Have I Been Pwned for data breaches
        
        Returns:
            Dict with breach information
        """
        if not self.hibp_api_key:
            return {
                'success': False,
                'error': 'HIBP API key not configured',
                'breaches': [],
                'count': 0
            }
        
        try:
            url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}"
            response = self.session.get(url, headers=self.hibp_headers, timeout=10)
            
            if response.status_code == 200:
                breaches = response.json()
                
                breach_list = []
                for breach in breaches:
                    breach_list.append({
                        'name': breach.get('Name', 'Unknown'),
                        'title': breach.get('Title', 'Unknown'),
                        'domain': breach.get('Domain', 'Unknown'),
                        'breach_date': breach.get('BreachDate', 'Unknown'),
                        'added_date': breach.get('AddedDate', 'Unknown'),
                        'pwn_count': breach.get('PwnCount', 0),
                        'description': breach.get('Description', 'No description'),
                        'data_classes': breach.get('DataClasses', [])
                    })
                
                return {
                    'success': True,
                    'breaches': breach_list,
                    'count': len(breach_list),
                    'compromised': len(breach_list) > 0
                }
            
            elif response.status_code == 404:
                return {
                    'success': True,
                    'breaches': [],
                    'count': 0,
                    'compromised': False,
                    'message': 'No breaches found - Good news!'
                }
            
            else:
                return {
                    'success': False,
                    'error': f'HIBP API returned status {response.status_code}',
                    'breaches': [],
                    'count': 0
                }
        
        except requests.exceptions.RequestException as e:
            return {
                'success': False,
                'error': f'Request failed: {str(e)}',
                'breaches': [],
                'count': 0
            }
    
    
    def check_paste_exposures(self, email: str) -> Dict:
        """
        Check if email appears in paste sites (requires HIBP API key)
        
        Returns:
            Dict with paste information
        """
        if not self.hibp_api_key:
            return {
                'success': False,
                'error': 'HIBP API key not configured',
                'pastes': [],
                'count': 0
            }
        
        try:
            url = f"https://haveibeenpwned.com/api/v3/pasteaccount/{email}"
            response = self.session.get(url, headers=self.hibp_headers, timeout=10)
            
            if response.status_code == 200:
                pastes = response.json()
                
                paste_list = []
                for paste in pastes[:10]:  # Limit to 10 most recent
                    paste_list.append({
                        'source': paste.get('Source', 'Unknown'),
                        'id': paste.get('Id', 'Unknown'),
                        'title': paste.get('Title', 'No title'),
                        'date': paste.get('Date', 'Unknown'),
                        'email_count': paste.get('EmailCount', 0)
                    })
                
                return {
                    'success': True,
                    'pastes': paste_list,
                    'count': len(paste_list),
                    'exposed': len(paste_list) > 0
                }
            
            elif response.status_code == 404:
                return {
                    'success': True,
                    'pastes': [],
                    'count': 0,
                    'exposed': False,
                    'message': 'No paste exposures found'
                }
            
            else:
                return {
                    'success': False,
                    'error': f'HIBP API returned status {response.status_code}',
                    'pastes': [],
                    'count': 0
                }
        
        except requests.exceptions.RequestException as e:
            return {
                'success': False,
                'error': f'Request failed: {str(e)}',
                'pastes': [],
                'count': 0
            }
    
    
    def check_email_reputation(self, email: str, domain: str) -> Dict:
        """
        Check email reputation using various indicators
        
        Returns:
            Dict with reputation score and flags
        """
        reputation = {
            'score': 100,  # Start at 100 (good)
            'flags': [],
            'risk_level': 'low'
        }
        
        # Check for disposable email domains
        disposable_domains = [
            'tempmail.com', 'guerrillamail.com', '10minutemail.com',
            'mailinator.com', 'throwaway.email', 'temp-mail.org'
        ]
        
        if domain.lower() in disposable_domains:
            reputation['score'] -= 50
            reputation['flags'].append('Disposable email domain')
        
        # Check for suspicious patterns
        if '+' in email.split('@')[0]:
            reputation['flags'].append('Email alias detected (+ symbol)')
        
        if any(char.isdigit() for char in email.split('@')[0]) and sum(c.isdigit() for c in email.split('@')[0]) > 5:
            reputation['score'] -= 10
            reputation['flags'].append('Suspicious number pattern in username')
        
        # Determine risk level
        if reputation['score'] >= 70:
            reputation['risk_level'] = 'low'
        elif reputation['score'] >= 40:
            reputation['risk_level'] = 'medium'
        else:
            reputation['risk_level'] = 'high'
        
        return reputation
    
    
    def search_email_in_sources(self, email: str) -> Dict:
        """
        Search for email across various sources
        (Placeholder for future social media/web search integration)
        
        Returns:
            Dict with search results
        """
        results = {
            'found_on': [],
            'profiles': [],
            'mentions': 0
        }
        
        # Future: Add Hunter.io, Clearbit, etc.
        # For now, return placeholder
        
        return results
    
    
    def profile_email(self, email: str) -> Dict:
        """
        Complete email profiling - combines all checks
        
        Args:
            email: Email address to profile
            
        Returns:
            Dict with comprehensive email intelligence
        """
        print(f"\n[*] Starting email profiling for: {email}")
        
        results = {
            'email': email,
            'timestamp': datetime.now().isoformat(),
            'valid': False,
            'findings': []
        }
        
        # 1. Validate syntax
        print("[*] Validating email syntax...")
        if not self.validate_email_syntax(email):
            results['findings'].append({
                'type': 'validation',
                'status': 'failed',
                'message': 'Invalid email syntax'
            })
            return results
        
        results['valid'] = True
        results['findings'].append({
            'type': 'validation',
            'status': 'passed',
            'message': 'Email syntax is valid'
        })
        
        # Extract domain
        domain = email.split('@')[1]
        results['domain'] = domain
        
        # 2. Check MX records
        print("[*] Checking MX records...")
        mx_info = self.check_mx_records(domain)
        results['mx_records'] = mx_info
        
        if mx_info['valid']:
            results['findings'].append({
                'type': 'mx_records',
                'status': 'valid',
                'message': f"Domain has {mx_info['count']} MX server(s)",
                'details': mx_info
            })
        else:
            results['findings'].append({
                'type': 'mx_records',
                'status': 'invalid',
                'message': 'Domain cannot receive emails',
                'details': mx_info
            })
        
        # 3. Domain WHOIS
        print("[*] Fetching domain WHOIS...")
        whois_info = self.get_domain_whois(domain)
        results['whois'] = whois_info
        
        if whois_info['success']:
            results['findings'].append({
                'type': 'whois',
                'status': 'found',
                'message': f"Domain registered by {whois_info.get('registrar', 'Unknown')}",
                'details': whois_info
            })
        
        # 4. Check breaches
        print("[*] Checking data breaches (HIBP)...")
        breach_info = self.check_hibp_breaches(email)
        results['breaches'] = breach_info
        
        if breach_info.get('success') and breach_info.get('count', 0) > 0:
            results['findings'].append({
                'type': 'breach',
                'status': 'compromised',
                'message': f"⚠️ Found in {breach_info['count']} data breach(es)!",
                'confidence': 'high',
                'severity': 'high',
                'details': breach_info
            })
        elif breach_info.get('success'):
            results['findings'].append({
                'type': 'breach',
                'status': 'clean',
                'message': '✓ No known data breaches',
                'confidence': 'high'
            })
        
        # 5. Check paste exposures
        print("[*] Checking paste site exposures...")
        paste_info = self.check_paste_exposures(email)
        results['pastes'] = paste_info
        
        if paste_info.get('success') and paste_info.get('count', 0) > 0:
            results['findings'].append({
                'type': 'paste',
                'status': 'exposed',
                'message': f"⚠️ Found in {paste_info['count']} paste(s)!",
                'confidence': 'high',
                'severity': 'medium',
                'details': paste_info
            })
        
        # 6. Email reputation
        print("[*] Analyzing email reputation...")
        reputation = self.check_email_reputation(email, domain)
        results['reputation'] = reputation
        
        results['findings'].append({
            'type': 'reputation',
            'status': reputation['risk_level'],
            'message': f"Reputation score: {reputation['score']}/100 ({reputation['risk_level']} risk)",
            'details': reputation
        })
        
        # 7. Search in sources (future)
        # search_results = self.search_email_in_sources(email)
        # results['search'] = search_results
        
        print(f"[✓] Email profiling complete! Found {len(results['findings'])} results")
        
        return results


# Standalone test
if __name__ == "__main__":
    print("=" * 60)
    print("EMAIL PROFILER TEST")
    print("=" * 60)
    
    # Test email
    test_email = input("Enter email to profile: ").strip()
    
    # HIBP API key (optional)
    api_key = input("Enter HIBP API key (or press Enter to skip): ").strip()
    
    profiler = EmailProfiler(hibp_api_key=api_key if api_key else None)
    results = profiler.profile_email(test_email)
    
    print("\n" + "=" * 60)
    print("RESULTS:")
    print("=" * 60)
    
    print(f"\nEmail: {results['email']}")
    print(f"Valid: {results['valid']}")
    print(f"Domain: {results.get('domain', 'N/A')}")
    
    print(f"\n📊 Found {len(results['findings'])} findings:")
    for idx, finding in enumerate(results['findings'], 1):
        print(f"\n{idx}. {finding['type'].upper()}")
        print(f"   Status: {finding['status']}")
        print(f"   Message: {finding['message']}")
    
    if results.get('breaches', {}).get('count', 0) > 0:
        print(f"\n⚠️ BREACH ALERT:")
        for breach in results['breaches']['breaches'][:5]:
            print(f"   - {breach['name']} ({breach['breach_date']})")
