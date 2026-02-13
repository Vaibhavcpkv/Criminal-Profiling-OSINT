"""
Global Error Handler
Provides consistent error handling across the application
"""

import traceback
from datetime import datetime


def log_error(error_type: str, error_message: str, module_name: str = "Unknown"):
    """
    Log errors to file for debugging
    
    Args:
        error_type: Type of error (Network, Database, etc)
        error_message: Error message
        module_name: Module where error occurred
    """
    try:
        with open("logs/error_log.txt", "a", encoding="utf-8") as f:
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            f.write(f"\n[{timestamp}] [{error_type}] {module_name}: {error_message}\n")
            f.write("-" * 80 + "\n")
    except Exception as e:
        print(f"Failed to log error: {e}")


def safe_execute(func, error_message: str = "Operation failed", default_return=None):
    """
    Safely execute a function with error handling
    
    Args:
        func: Function to execute
        error_message: Error message to display if fails
        default_return: Value to return on error
        
    Returns:
        Function result or default_return on error
    """
    try:
        return func()
    except Exception as e:
        log_error("Execution Error", f"{error_message}: {str(e)}", func.__name__)
        print(f"[!] {error_message}: {e}")
        return default_return


def format_error_message(e: Exception) -> str:
    """
    Format exception into user-friendly message
    
    Args:
        e: Exception object
        
    Returns:
        Formatted error message
    """
    error_name = type(e).__name__
    error_msg = str(e)
    
    # Common error translations
    translations = {
        "ConnectionError": "Network connection failed. Check your internet connection.",
        "TimeoutError": "Request timed out. The service might be slow or unavailable.",
        "HTTPError": "Server returned an error. The service might be temporarily down.",
        "FileNotFoundError": "Required file not found. Please check the file path.",
        "PermissionError": "Permission denied. Check file/folder permissions.",
        "KeyError": "Missing required data field.",
        "ValueError": "Invalid data format.",
        "TypeError": "Data type mismatch.",
    }
    
    friendly_msg = translations.get(error_name, f"{error_name}: {error_msg}")
    
    return friendly_msg
