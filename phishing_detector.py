import re
import json
from datetime import datetime
from urllib.parse import urlparse

class PhishingDetector:
    def __init__(self):
        self.findings = []
        self.risk_score = 0
        self.indicators = []
    
    def analyze_email(self, sender, subject, body, links):
        """Main analysis function"""
        self.risk_score = 0
        self.indicators = []
        
        self.check_sender_spoofing(sender)
        
        self.check_urgency_language(subject)
        
        self.check_urgency_language(body)
        self.check_sensitive_requests(body)
        
        self.analyze_links(links)
        
        classification = self.classify_email()
        
        return {
            "sender": sender,
            "subject": subject,
            "classification": classification,
            "risk_score": self.risk_score,
            "indicators": self.indicators,
            "timestamp": datetime.now().isoformat()
        }
    
    def check_sender_spoofing(self, sender):
        """Detect spoofed sender addresses"""
        suspicious_domains = [
            "gmail.com", "yahoo.com", "outlook.com",  
            "noreply", "no-reply", "mail.com"
        ]
        
        if "@" not in sender:
            self.indicators.append("Invalid sender format")
            self.risk_score += 25
            return
        
        domain = sender.split("@")[1].lower()
        
        if any(char.isdigit() for char in domain):
            self.indicators.append(f"Suspicious domain with numbers: {domain}")
            self.risk_score += 15
        
        if domain in suspicious_domains:
            self.indicators.append(f"Personal email domain posing as business: {domain}")
            self.risk_score += 20
    
    def check_urgency_language(self, text):
        """Detect urgency/threat language common in phishing"""
        urgency_keywords = [
            r"act now", r"verify.*account", r"confirm.*identity",
            r"urgent action required", r"immediate", r"click.*now",
            r"update.*payment", r"suspended", r"locked", r"disabled",
            r"unauthorized access", r"unusual activity", r"re-activate",
            r"confirm.*password", r"verify.*credentials"
        ]
        
        text_lower = text.lower()
        for keyword in urgency_keywords:
            if re.search(keyword, text_lower):
                self.indicators.append(f"Urgency language detected: '{keyword}'")
                self.risk_score += 10
    
    def check_sensitive_requests(self, text):
        """Detect requests for sensitive information"""
        sensitive_keywords = [
            r"password", r"credit card", r"ssn", r"social security",
            r"account number", r"pin", r"cvv", r"banking details",
            r"personal information", r"sensitive data"
        ]
        
        text_lower = text.lower()
        for keyword in sensitive_keywords:
            if re.search(keyword, text_lower):
                self.indicators.append(f"Sensitive information request: '{keyword}'")
                self.risk_score += 15
    
    def analyze_links(self, links):
        """Analyze URLs for phishing indicators"""
        if not links:
            return
        
        for link in links:
            if re.match(r"http://\d+\.\d+\.\d+\.\d+", link):
                self.indicators.append(f"Link uses IP address instead of domain: {link}")
                self.risk_score += 20
            
            if any(short in link for short in ["bit.ly", "tinyurl", "short.link", "goo.gl"]):
                self.indicators.append(f"Shortened URL detected: {link}")
                self.risk_score += 15
            
            if "http" in link and "@" in link:
                self.indicators.append(f"URL with @ symbol (domain spoofing): {link}")
                self.risk_score += 25
    
    def classify_email(self):
        """Classify email based on risk score"""
        if self.risk_score >= 50:
            return "PHISHING"
        elif self.risk_score >= 25:
            return "SUSPICIOUS"
        else:
            return "SAFE"

def main():
    detector = PhishingDetector()
    
    test_emails = [
        {
            "sender": "noreply@bank-security.com",
            "subject": "URGENT: Verify your account immediately",
            "body": "Your account has been suspended. Click here to verify your credentials and password to reactivate.",
            "links": ["http://192.168.1.1/bank/verify"]
        },
        {
            "sender": "support@amazon.com",
            "subject": "Order confirmation",
            "body": "Your order has been confirmed. Thank you for shopping with Amazon.",
            "links": ["https://amazon.com/orders"]
        },
        {
            "sender": "admin@paypa1.com",
            "subject": "Confirm Payment Information",
            "body": "Unusual activity detected. Update your credit card and CVV to continue.",
            "links": ["http://bit.ly/verify-paypal"]
        }
    ]
    
    results = []
    for email in test_emails:
        result = detector.analyze_email(
            email["sender"],
            email["subject"],
            email["body"],
            email["links"]
        )
        results.append(result)
        print(f"\n{'='*60}")
        print(f"From: {result['sender']}")
        print(f"Subject: {result['subject']}")
        print(f"Classification: {result['classification']}")
        print(f"Risk Score: {result['risk_score']}/100")
        print(f"Indicators: {', '.join(result['indicators'])}")
    
    with open("findings/analysis.json", "w") as f:
        json.dump(results, f, indent=2)
    
    print(f"\n{'='*60}")
    print("Analysis saved to findings/analysis.json")

if __name__ == "__main__":
    main()
