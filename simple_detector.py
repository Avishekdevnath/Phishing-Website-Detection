#!/usr/bin/env python3
"""
Simple rule-based phishing detector for real-world URLs
"""

import re
from urllib.parse import urlparse
import socket

class SimplePhishingDetector:
    """Simple rule-based phishing detector"""
    
    def __init__(self):
        self.suspicious_patterns = [
            'secure-', 'verify-', 'login-', 'account-', 'bank-', 'paypal-',
            'amazon-', 'ebay-', 'facebook-', 'google-', 'microsoft-', 'update-',
            'confirm-', 'validate-', 'security-', 'signin-', 'signin-', 'check-',
            'verify-', 'confirm-', 'update-', 'secure-', 'login-', 'account-'
        ]
        
        self.legitimate_domains = [
            'google.com', 'gmail.com', 'github.com', 'microsoft.com', 'amazon.com',
            'facebook.com', 'linkedin.com', 'twitter.com', 'instagram.com',
            'youtube.com', 'netflix.com', 'spotify.com', 'apple.com', 'yahoo.com',
            'bing.com', 'wikipedia.org', 'stackoverflow.com', 'reddit.com',
            'discord.com', 'slack.com', 'zoom.us', 'teams.microsoft.com'
        ]
        
        self.url_shorteners = [
            'bit.ly', 'goo.gl', 'tinyurl', 't.co', 'is.gd', 'cli.gs', 'short.ly', 'ow.ly'
        ]
    
    def detect_phishing(self, url):
        """Detect if a URL is phishing based on simple rules"""
        try:
            parsed_url = urlparse(url)
            domain = parsed_url.netloc.lower()
            
            # Remove port if present
            domain = domain.split(':')[0]
            
            score = 0
            reasons = []
            
            # Rule 1: Check if it's a legitimate domain
            is_legitimate_domain = any(legit in domain for legit in self.legitimate_domains)
            if is_legitimate_domain:
                score -= 50  # Strong negative score for legitimate domains
                reasons.append("✅ Legitimate domain detected")
            
            # Rule 2: Check for IP address
            if self._is_ip_address(domain):
                score += 30
                reasons.append("⚠️ IP address instead of domain name")
            
            # Rule 3: Check for suspicious patterns
            for pattern in self.suspicious_patterns:
                if pattern in url.lower():
                    score += 20
                    reasons.append(f"⚠️ Suspicious pattern: {pattern}")
                    break
            
            # Rule 4: Check for URL shortening services
            if any(shortener in url.lower() for shortener in self.url_shorteners):
                score += 15
                reasons.append("⚠️ URL shortening service detected")
            
            # Rule 5: Check for @ symbol
            if '@' in url:
                score += 25
                reasons.append("⚠️ @ symbol in URL")
            
            # Rule 6: Check for HTTP vs HTTPS
            if url.startswith('http://') and not url.startswith('https://'):
                score += 10
                reasons.append("⚠️ HTTP instead of HTTPS")
            
            # Rule 7: Check for hyphens in domain
            if '-' in domain:
                score += 5
                reasons.append("⚠️ Hyphens in domain name")
            
            # Rule 8: Check for multiple subdomains
            subdomain_count = domain.count('.')
            if subdomain_count > 2:
                score += 10
                reasons.append("⚠️ Multiple subdomains")
            
            # Rule 9: Check for long domain names
            if len(domain) > 20:
                score += 5
                reasons.append("⚠️ Long domain name")
            
            # Rule 10: Check for query parameters (common in phishing)
            if '?' in url:
                score += 5
                reasons.append("⚠️ Query parameters present")
            
            # Determine result based on score
            if score >= 30:
                result = "Phishing"
                confidence = min(95, 60 + score)
            elif score <= -30:
                result = "Legitimate"
                confidence = min(95, 60 + abs(score))
            else:
                result = "Legitimate" if score < 0 else "Phishing"
                confidence = 60 + abs(score)
            
            return {
                'result': result,
                'confidence': confidence,
                'score': score,
                'reasons': reasons,
                'domain': domain
            }
            
        except Exception as e:
            return {
                'result': 'Unknown',
                'confidence': 0,
                'score': 0,
                'reasons': [f"Error: {e}"],
                'domain': 'unknown'
            }
    
    def _is_ip_address(self, domain):
        """Check if domain is an IP address"""
        try:
            socket.inet_aton(domain)
            return True
        except (socket.error, ValueError):
            return False

# Convenience function for the app
def simple_detect_phishing(url):
    """Simple phishing detection for the Streamlit app"""
    detector = SimplePhishingDetector()
    return detector.detect_phishing(url)
