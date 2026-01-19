Task 2: Phishing Email Detection & Awareness System
Overview
This project identifies phishing indicators in emails and provides security awareness training to prevent email-based attacks.

Tools & Methodology
Python 3 for email parsing and analysis

Regex for URL and domain validation

Email header analysis for sender verification

Content analysis for phishing language patterns

Phishing Indicators Detected
✓ Spoofed sender addresses
✓ Fake/similar domains (typosquatting)
✓ Suspicious links (shortened URLs, IP addresses)
✓ Urgency language (act now, verify account, confirm identity)
✓ Requests for sensitive data (passwords, credit cards)
✓ Misspellings & grammar errors
✓ Missing official branding/signatures

Usage
text
python phishing_detector.py
Output
Email classification (Safe/Suspicious/Phishing)

Risk score (0-100)

Identified indicators

JSON report in findings/analysis.json

Prevention Guidelines
Verify sender email address carefully

Hover over links before clicking

Never enter credentials on untrusted sites

Check for HTTPS and valid certificates

Be suspicious of urgent requests

Contact organization directly for verification

