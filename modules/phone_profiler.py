# modules/phone_profiler.py

import phonenumbers
from phonenumbers import geocoder, carrier, timezone
import requests
import time

def profile_phone(phone_number: str) -> dict:
    """
    Enhanced phone OSINT profiler with carrier, location, timezone, and social lookups
    
    Args:
        phone_number: Phone number in any format (will be normalized)
        
    Returns:
        dict with normalized info, carrier, location, timezone, web mentions, social hints
    """
    
    result = {
        "raw_input": phone_number,
        "normalized": {},
        "carrier_info": {},
        "location_info": {},
        "timezone_info": {},
        "web_mentions": [],
        "social_mentions": [],
        "truecaller_data": {},
        "validity": {}
    }
    
    try:
        # ============ PHONE NORMALIZATION (SMART PARSING) ============
        # Auto-detect India if no country code provided
        try:
            # First try parsing as-is (for international format)
            parsed_number = phonenumbers.parse(phone_number, None)
        except phonenumbers.NumberParseException:
            # If fails, assume India (+91) for 10-digit numbers
            clean_number = phone_number.strip().replace(" ", "").replace("-", "").replace("(", "").replace(")", "")
            
            if clean_number.isdigit():
                if len(clean_number) == 10:
                    # Indian 10-digit mobile number (9xxxxxxxxx)
                    phone_number = f"+91{clean_number}"
                    parsed_number = phonenumbers.parse(phone_number, "IN")
                elif len(clean_number) == 11 and clean_number.startswith("0"):
                    # Indian with leading 0 (09xxxxxxxxx)
                    phone_number = f"+91{clean_number[1:]}"
                    parsed_number = phonenumbers.parse(phone_number, "IN")
                else:
                    # Try parsing with India as default region
                    parsed_number = phonenumbers.parse(phone_number, "IN")
            else:
                # Re-raise if not a digit-only number
                raise
        
        result["normalized"] = {
            "international": phonenumbers.format_number(parsed_number, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
            "e164": phonenumbers.format_number(parsed_number, phonenumbers.PhoneNumberFormat.E164),
            "national": phonenumbers.format_number(parsed_number, phonenumbers.PhoneNumberFormat.NATIONAL),
            "country_code": f"+{parsed_number.country_code}",
            "local": str(parsed_number.national_number)
        }
        
        # ============ VALIDITY CHECK ============
        result["validity"] = {
            "is_valid": phonenumbers.is_valid_number(parsed_number),
            "is_possible": phonenumbers.is_possible_number(parsed_number),
            "number_type": phonenumbers.number_type(parsed_number)  # 0=FIXED_LINE, 1=MOBILE, 2=FIXED_LINE_OR_MOBILE
        }
        
        # ============ CARRIER DETECTION ============
        carrier_name = carrier.name_for_number(parsed_number, "en")
        result["carrier_info"] = {
            "carrier_name": carrier_name if carrier_name else "Unknown",
            "type": "Mobile" if result["validity"]["number_type"] in [1, 2] else "Landline"
        }
        
        # ============ LOCATION / GEOCODING ============
        location_desc = geocoder.description_for_number(parsed_number, "en")
        result["location_info"] = {
            "region": location_desc if location_desc else "Unknown",
            "country_code": phonenumbers.region_code_for_number(parsed_number)
        }
        
        # ============ TIMEZONE ============
        timezones = timezone.time_zones_for_number(parsed_number)
        result["timezone_info"] = {
            "timezones": list(timezones) if timezones else [],
            "primary_timezone": timezones[0] if timezones else "Unknown"
        }
        
        # ============ WEB MENTIONS (Google Dork) ============
        try:
            search_number = result["normalized"]["e164"]
            headers = {
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
            }
            
            # Google Custom Search (replace with your API key for better results)
            search_query = f'"{search_number}"'
            google_url = f"https://www.google.com/search?q={search_query}"
            
            # DuckDuckGo HTML Search (no API needed)
            ddg_url = f"https://html.duckduckgo.com/html/?q={search_number}"
            
            try:
                response = requests.get(ddg_url, headers=headers, timeout=10)
                if response.status_code == 200:
                    # Basic parsing (for demo - you can enhance this)
                    if search_number in response.text:
                        result["web_mentions"].append({
                            "source": "DuckDuckGo",
                            "title": f"Phone number found in web search",
                            "url": google_url,
                            "confidence": "medium"
                        })
            except:
                pass
                
        except Exception as e:
            result["web_mentions"].append({"error": str(e)})
        
        # ============ SOCIAL MEDIA HINTS ============
        # Check if number appears in common social media patterns
        social_platforms = {
            "WhatsApp": f"https://wa.me/{result['normalized']['e164'].replace('+', '')}",
            "Telegram": f"https://t.me/{result['normalized']['e164'].replace('+', '')}",
            "Signal": f"Number likely on Signal (no direct search)",
            "Viber": f"Number likely on Viber (no direct search)"
        }
        
        for platform, url in social_platforms.items():
            result["social_mentions"].append({
                "platform": platform,
                "possible_profile": url if "http" in url else "No direct link",
                "confidence": "low",
                "note": "Manual verification required"
            })
        
        # ============ TRUECALLER INTEGRATION (OPTIONAL) ============
        # NOTE: Requires valid Truecaller installation ID
        # Uncomment below if you have Truecaller setup
        """
        try:
            import asyncio
            from truecallerpy import search_phonenumber
            
            # Replace with your actual Truecaller installation ID
            installation_id = "YOUR_TRUECALLER_INSTALLATION_ID"
            country_code = result["location_info"]["country_code"]
            
            truecaller_response = asyncio.run(
                search_phonenumber(
                    result["normalized"]["international"],
                    country_code,
                    installation_id
                )
            )
            
            if truecaller_response:
                result["truecaller_data"] = {
                    "name": truecaller_response.get("name", "Unknown"),
                    "score": truecaller_response.get("score", 0),
                    "access": truecaller_response.get("access", "Unknown"),
                    "spam_score": truecaller_response.get("spamScore", 0),
                    "carrier": truecaller_response.get("carrier", "Unknown")
                }
        except Exception as tc_error:
            result["truecaller_data"] = {"error": str(tc_error), "note": "Install truecallerpy and get installation ID"}
        """
        
    except phonenumbers.NumberParseException as e:
        result["error"] = f"Invalid phone number format: {str(e)}"
    except Exception as e:
        result["error"] = f"Phone profiling error: {str(e)}"
    
    return result


# ============ TESTING FUNCTION ============
if __name__ == "__main__":
    # Test with Indian number
    test_number = "+919876543210"
    print(f"\n[*] Testing Phone Profiler with: {test_number}\n")
    
    data = profile_phone(test_number)
    
    print("="*50)
    print("NORMALIZED INFO:")
    for key, value in data.get("normalized", {}).items():
        print(f"  {key}: {value}")
    
    print("\nVALIDITY:")
    for key, value in data.get("validity", {}).items():
        print(f"  {key}: {value}")
    
    print("\nCARRIER:")
    for key, value in data.get("carrier_info", {}).items():
        print(f"  {key}: {value}")
    
    print("\nLOCATION:")
    for key, value in data.get("location_info", {}).items():
        print(f"  {key}: {value}")
    
    print("\nTIMEZONE:")
    for key, value in data.get("timezone_info", {}).items():
        print(f"  {key}: {value}")
    
    print("\nSOCIAL HINTS:")
    for social in data.get("social_mentions", [])[:3]:
        print(f"  - {social['platform']}: {social['possible_profile']}")
    
    print("="*50)

