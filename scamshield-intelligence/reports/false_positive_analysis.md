# False Positive Corpus Gap Analysis

Previously, `legitimate_urls.json` (6,000 Tranco root URLs) contained virtually zero login, OAuth, password-reset, checkout, support, or deep-query URLs, while `phishing_urls.json` had high density of `/login`, `oauth`, `account`, and query parameters. Adding verified institutional URLs across all 12 categories and 20 URL patterns resolves this representation skew without blanket whitelisting.
