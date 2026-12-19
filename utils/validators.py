"""
Input Validators
Validates and sanitizes user inputs
"""

import re
from typing import Tuple


def sanitize_input(text: str) -> str:
    """
    Sanitize user input to prevent injection attacks

    Args:
        text: Raw user input

    Returns:
        Sanitized text
    """
    if not text:
        return ""

    # Remove any HTML tags
    text = re.sub(r"<[^>]+>", "", text)

    # Remove SQL injection patterns
    dangerous_patterns = [
        r"(\bOR\b|\bAND\b).*(=|<|>)",
        r";\s*(DROP|DELETE|INSERT|UPDATE)",
        r"--",
        r"/\*.*\*/",
        r"xp_cmdshell",
        r"exec\s*\(",
    ]

    for pattern in dangerous_patterns:
        text = re.sub(pattern, "", text, flags=re.IGNORECASE)

    # Trim whitespace
    text = text.strip()

    return text


def validate_username(username: str) -> Tuple[bool, str]:
    """
    Validate username format

    Args:
        username: Username to validate

    Returns:
        (is_valid, error_message)
    """
    username = username.strip()

    if not username:
        return False, "Username cannot be empty"

    if len(username) > 50:
        return False, "Username too long (max 50 characters)"

    if len(username) < 2:
        return False, "Username too short (min 2 characters)"

    # Allow alphanumeric, underscore, hyphen, dot
    if not re.match(r"^[a-zA-Z0-9._-]+$", username):
        return False, "Username contains invalid characters"

    return True, ""


def validate_email(email: str) -> Tuple[bool, str]:
    """
    Validate email format

    Args:
        email: Email to validate

    Returns:
        (is_valid, error_message)
    """
    email = email.strip().lower()

    if not email:
        return False, "Email cannot be empty"

    # Basic email regex
    pattern = r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"

    if not re.match(pattern, email):
        return False, "Invalid email format"

    if len(email) > 254:
        return False, "Email too long"

    return True, ""


def validate_domain(domain: str) -> Tuple[bool, str]:
    """
    Validate domain format

    Args:
        domain: Domain to validate

    Returns:
        (is_valid, error_message)
    """
    domain = domain.strip().lower()

    if not domain:
        return False, "Domain cannot be empty"

    # Basic domain regex
    pattern = r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"

    if not re.match(pattern, domain):
        return False, "Invalid domain format"

    if len(domain) > 253:
        return False, "Domain too long"

    return True, ""


def validate_phone(phone: str) -> Tuple[bool, str]:
    """
    Validate phone number format

    Args:
        phone: Phone number to validate

    Returns:
        (is_valid, error_message)
    """
    phone = phone.strip()

    if not phone:
        return False, "Phone number cannot be empty"

    # Remove common separators
    cleaned = re.sub(r"[\s\-\(\)\.]", "", phone)

    # Check if it contains at least 10 digits
    digits = re.findall(r"\d", cleaned)

    if len(digits) < 10:
        return False, "Phone number must contain at least 10 digits"

    if len(digits) > 15:
        return False, "Phone number too long"

    return True, ""


def validate_input(text: str, input_type: str = None) -> Tuple[bool, str, str]:
    """
    Validate and detect input type

    Args:
        text: Input text to validate
        input_type: Optional explicit type

    Returns:
        (is_valid, detected_type, error_message)
    """
    text = sanitize_input(text)

    if not text:
        return False, "", "Input cannot be empty"

    # Auto-detect type if not provided
    # NOTE: This logic must stay aligned with core/worker.py _detect_type().
    _KNOWN_TLDS = {
        "com",
        "net",
        "org",
        "edu",
        "gov",
        "mil",
        "int",
        "io",
        "co",
        "ai",
        "app",
        "dev",
        "tech",
        "cloud",
        "online",
        "uk",
        "us",
        "ca",
        "de",
        "fr",
        "au",
        "in",
        "jp",
        "cn",
        "ru",
        "br",
        "me",
        "tv",
        "info",
        "biz",
        "pro",
        "name",
        "mobi",
        "ac",
        "ad",
        "ae",
        "al",
        "am",
        "ar",
        "at",
        "be",
        "bg",
        "ch",
        "cz",
        "dk",
        "es",
        "fi",
        "gr",
        "hr",
        "hu",
        "id",
        "ie",
        "il",
        "ir",
        "is",
        "it",
        "kz",
        "lt",
        "lv",
        "mx",
        "my",
        "nl",
        "no",
        "nz",
        "ph",
        "pl",
        "pt",
        "ro",
        "rs",
        "se",
        "sg",
        "sk",
        "th",
        "tr",
        "tw",
        "ua",
        "vn",
        "za",
    }
    if not input_type:
        # IP address check
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", text.strip()):
            input_type = "ip"
        # Check for phone (10+ digits, no @, fewer than 2 dots)
        elif len(re.sub(r"\D", "", text)) >= 10 and "@" not in text and text.count(".") < 2:
            input_type = "phone"
        elif "@" in text:
            input_type = "email"
        # Domain: has dot, no spaces, no @, recognised TLD
        elif "." in text and " " not in text and "@" not in text:
            tld = text.strip().rsplit(".", 1)[-1].lower()
            if tld in _KNOWN_TLDS:
                input_type = "domain"
            else:
                input_type = "username"
        else:
            input_type = "username"

    # Validate based on type
    validators = {
        "username": validate_username,
        "email": validate_email,
        "domain": validate_domain,
        "phone": validate_phone,
    }

    validator = validators.get(input_type)
    if not validator:
        return True, input_type, ""

    is_valid, error = validator(text)

    return is_valid, input_type, error


def sanitize_filename(filename: str) -> str:
    """
    Sanitize filename to prevent directory traversal

    Args:
        filename: Filename to sanitize

    Returns:
        Safe filename
    """
    # Remove path separators
    filename = filename.replace("/", "_").replace("\\", "_")

    # Remove potentially dangerous characters
    filename = re.sub(r'[<>:"|?*]', "", filename)

    # Remove directory traversal sequences
    while ".." in filename:
        filename = filename.replace("..", "")

    # Remove leading/trailing dots and spaces
    filename = filename.strip(". ")

    # Limit length
    if len(filename) > 200:
        name, ext = filename.rsplit(".", 1) if "." in filename else (filename, "")
        filename = name[:195] + ("." + ext if ext else "")

    return filename or "untitled"


if __name__ == "__main__":
    # Test validators
    test_cases = [
        "elonmusk",
        "test@example.com",
        "example.com",
        "+1-234-567-8900",
        "'; DROP TABLE users--",
        "<script>alert('xss')</script>",
    ]

    print("=== Input Validation Tests ===\n")

    for test in test_cases:
        is_valid, detected_type, error = validate_input(test)
        print(f"Input: {test}")
        print(f"Valid: {is_valid}")
        print(f"Type: {detected_type}")
        print(f"Error: {error if error else 'None'}")
        print(f"Sanitized: {sanitize_input(test)}")
        print("-" * 50)
