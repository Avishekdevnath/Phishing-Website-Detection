import re
import numpy as np
from urllib.parse import urlparse, parse_qs
import socket

class PhishingFeatureExtractor:
    """Extract phishing-related features from URLs"""
    
    def __init__(self):
        self.feature_names = [
            'having_IP_Address', 'URL_Length', 'Shortining_Service', 
            'having_At_Symbol', 'double_slash_redirecting', 'Prefix_Suffix',
            'having_Sub_Domain', 'SSLfinal_State', 'Domain_registeration_length',
            'Favicon', 'port', 'HTTPS_token', 'Request_URL', 'URL_of_Anchor',
            'Links_in_tags', 'SFH', 'Submitting_to_email', 'Abnormal_URL',
            'Redirect', 'on_mouseover', 'RightClick', 'popUpWidnow', 'Iframe',
            'age_of_domain', 'DNSRecord', 'web_traffic', 'Page_Rank',
            'Google_Index', 'Links_pointing_to_page', 'Statistical_report'
        ]
    
    def extract_features(self, url):
        """Extract all features from a given URL"""
        try:
            # Basic URL parsing
            parsed_url = urlparse(url)
            
            features = []
            
            # 1. having_IP_Address - Check if domain is an IP address
            features.append(self._has_ip_address(parsed_url.netloc))
            
            # 2. URL_Length - Categorize URL length
            features.append(self._get_url_length_category(len(url)))
            
            # 3. Shortining_Service - Check for URL shortening services
            features.append(self._is_shortening_service(url))
            
            # 4. having_At_Symbol - Check for @ symbol in URL
            features.append(1 if "@" in url else -1)
            
            # 5. double_slash_redirecting - Check for double slash after protocol
            features.append(self._has_double_slash_redirecting(url))
            
            # 6. Prefix_Suffix - Check for hyphens in domain
            features.append(1 if "-" in parsed_url.netloc else -1)
            
            # 7. having_Sub_Domain - Categorize subdomain count
            features.append(self._get_subdomain_category(parsed_url.netloc))
            
            # 8. SSLfinal_State - Check SSL/HTTPS usage
            features.append(self._get_ssl_state(url))
            
            # 9. Domain_registeration_length - Domain length category
            features.append(self._get_domain_registration_length(parsed_url.netloc))
            
            # 10. Favicon - Assume legitimate sites have favicon
            features.append(1)  # Most legitimate sites have favicon
            
            # 11. port - Check for non-standard port
            features.append(1 if parsed_url.port and parsed_url.port not in [80, 443] else -1)
            
            # 12. HTTPS_token - Check if HTTPS is used (legitimate sites use HTTPS)
            features.append(-1 if "https" in url.lower() else 1)
            
            # 13. Request_URL - Check for query parameters
            features.append(1 if "?" in url else -1)
            
            # 14. URL_of_Anchor - Simplified anchor check
            features.append(0)  # Neutral value
            
            # 15. Links_in_tags - Simplified links check
            features.append(0)  # Neutral value
            
            # 16. SFH - Server Form Handler check
            features.append(0)  # Neutral value
            
            # 17. Submitting_to_email - Check for mailto links
            features.append(1 if "mailto:" in url.lower() else -1)
            
            # 18. Abnormal_URL - Check for suspicious patterns
            features.append(self._is_abnormal_url(url))
            
            # 19. Redirect - Check for redirect patterns
            features.append(0)  # Neutral value
            
            # 20. on_mouseover - Check for mouseover events
            features.append(0)  # Neutral value
            
            # 21. RightClick - Check for right-click disable
            features.append(0)  # Neutral value
            
            # 22. popUpWidnow - Check for popup windows
            features.append(0)  # Neutral value
            
            # 23. Iframe - Check for iframe usage
            features.append(0)  # Neutral value
            
            # 24. age_of_domain - Domain age category
            features.append(self._get_domain_age_category(parsed_url.netloc))
            
            # 25. DNSRecord - Check if domain has DNS record
            features.append(self._has_dns_record(parsed_url.netloc))
            
            # 26. web_traffic - Web traffic category
            features.append(0)  # Neutral value
            
            # 27. Page_Rank - Page rank category
            features.append(-1)  # Assume legitimate sites have good page rank
            
            # 28. Google_Index - Check if site is Google indexed
            features.append(1)  # Assume legitimate sites are indexed
            
            # 29. Links_pointing_to_page - Links pointing category
            features.append(0)  # Neutral value
            
            # 30. Statistical_report - Statistical report check
            features.append(-1)  # Assume legitimate sites don't need statistical reports
            
            return np.array(features).reshape(1, -1)
            
        except Exception as e:
            print(f"Error extracting features: {e}")
            # Return default values if extraction fails
            return np.array([0] * 30).reshape(1, -1)
    
    def _has_ip_address(self, domain):
        """Check if domain is an IP address"""
        try:
            # Remove port if present
            domain = domain.split(':')[0]
            socket.inet_aton(domain)
            return 1  # IP address detected (suspicious)
        except (socket.error, ValueError):
            return -1  # Not an IP address (good)
    
    def _get_url_length_category(self, length):
        """Categorize URL length"""
        if length < 54:
            return 1  # Short URL (good)
        elif length < 75:
            return 0  # Medium URL (neutral)
        else:
            return -1  # Long URL (suspicious)
    
    def _is_shortening_service(self, url):
        """Check if URL uses shortening service"""
        shorteners = ['bit.ly', 'goo.gl', 'tinyurl', 't.co', 'is.gd', 'cli.gs', 'short.ly', 'ow.ly']
        return 1 if any(shortener in url.lower() for shortener in shorteners) else -1
    
    def _has_double_slash_redirecting(self, url):
        """Check for double slash redirecting after protocol"""
        try:
            # Check if there are double slashes after the protocol
            if '://' in url:
                after_protocol = url.split('://', 1)[1]
                return 1 if '//' in after_protocol else -1
            return -1
        except:
            return -1
    
    def _get_subdomain_category(self, domain):
        """Categorize subdomain count"""
        subdomain_count = domain.count('.')
        if subdomain_count == 1:
            return -1  # No subdomain (good)
        elif subdomain_count == 2:
            return 0   # One subdomain (neutral)
        else:
            return 1   # Multiple subdomains (suspicious)
    
    def _get_ssl_state(self, url):
        """Get SSL state"""
        if url.startswith('https'):
            return 1   # HTTPS (good)
        elif url.startswith('http'):
            return -1  # HTTP (suspicious)
        else:
            return 0   # Other protocol (neutral)
    
    def _get_domain_registration_length(self, domain):
        """Get domain registration length category"""
        # Remove port if present
        domain = domain.split(':')[0]
        if len(domain) > 6:
            return 1   # Long domain name (suspicious)
        else:
            return -1  # Short domain name (good)
    
    def _is_abnormal_url(self, url):
        """Check if URL is abnormal"""
        # Check for suspicious patterns that are commonly used in phishing
        suspicious_patterns = [
            'secure-', 'verify-', 'login-', 'account-', 'bank-', 'paypal-',
            'amazon-', 'ebay-', 'facebook-', 'google-', 'microsoft-', 'update-',
            'confirm-', 'validate-', 'security-', 'signin-', 'signin-'
        ]
        
        # If URL contains suspicious patterns, it might be phishing
        for pattern in suspicious_patterns:
            if pattern in url.lower():
                return 1  # Suspicious pattern found
        return -1  # No suspicious patterns
    
    def _get_domain_age_category(self, domain):
        """Get domain age category"""
        # Simplified implementation - assume legitimate domains are older
        # In a real implementation, you would query WHOIS data
        return 1  # Assume legitimate domains are older
    
    def _has_dns_record(self, domain):
        """Check if domain has DNS record"""
        try:
            # Remove port if present
            domain = domain.split(':')[0]
            socket.gethostbyname(domain)
            return 1  # DNS record exists (good)
        except:
            return -1  # No DNS record (suspicious)

# Convenience function for the app
def extract_features(url):
    """Extract features from URL for the Streamlit app"""
    extractor = PhishingFeatureExtractor()
    return extractor.extract_features(url)
