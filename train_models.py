"""
Train all ML models for AI Cyber Shield.
Run this once: python3 train_models.py
"""
import numpy as np
import pandas as pd
import pickle, os, json
from sklearn.ensemble import IsolationForest, RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

os.makedirs('models', exist_ok=True)

print("=" * 55)
print("  AI CYBER SHIELD — Model Training")
print("=" * 55)

# ════════════════════════════════════════════════════════
# 1. FRAUD DETECTION MODEL (Transaction)
#    Features: amount, hour, location_risk, device_risk, 
#              is_foreign, txn_ref_prefix
# ════════════════════════════════════════════════════════
print("\n[1/3] Training Fraud Detection Model (Random Forest)...")

np.random.seed(42)
N = 3000

# Simulate normal transactions
normal_amount    = np.random.exponential(scale=2000, size=int(N*0.85))
normal_hour      = np.random.choice(range(8,23), size=int(N*0.85))
normal_location  = np.random.choice([0,1], size=int(N*0.85), p=[0.9,0.1])  # 0=safe, 1=risky
normal_device    = np.random.choice([0,1], size=int(N*0.85), p=[0.95,0.05])
normal_foreign   = np.random.choice([0,1], size=int(N*0.85), p=[0.95,0.05])
normal_ref_valid = np.ones(int(N*0.85))  # 1=valid ref format
normal_labels    = np.zeros(int(N*0.85))

# Simulate fraudulent transactions
fraud_amount    = np.random.choice([
    np.random.uniform(50000,500000, size=int(N*0.15)//2),
    np.random.uniform(1,10, size=int(N*0.15) - int(N*0.15)//2)
], size=1)[0]
fraud_hour      = np.random.choice(list(range(0,6)) + list(range(23,24)), size=int(N*0.15))
fraud_location  = np.random.choice([0,1], size=int(N*0.15), p=[0.2,0.8])
fraud_device    = np.random.choice([0,1], size=int(N*0.15), p=[0.3,0.7])
fraud_foreign   = np.random.choice([0,1], size=int(N*0.15), p=[0.2,0.8])
fraud_ref_valid = np.random.choice([0,1], size=int(N*0.15), p=[0.6,0.4])
fraud_labels    = np.ones(int(N*0.15))

X_fraud = np.column_stack([
    np.concatenate([normal_amount, fraud_amount]),
    np.concatenate([normal_hour, fraud_hour]),
    np.concatenate([normal_location, fraud_location]),
    np.concatenate([normal_device, fraud_device]),
    np.concatenate([normal_foreign, fraud_foreign]),
    np.concatenate([normal_ref_valid, fraud_ref_valid]),
])
y_fraud = np.concatenate([normal_labels, fraud_labels])

scaler_fraud = StandardScaler()
X_fraud_scaled = scaler_fraud.fit_transform(X_fraud)

X_tr, X_te, y_tr, y_te = train_test_split(X_fraud_scaled, y_fraud, test_size=0.2, random_state=42)

fraud_model = GradientBoostingClassifier(n_estimators=150, max_depth=4, learning_rate=0.1, random_state=42)
fraud_model.fit(X_tr, y_tr)
y_pred = fraud_model.predict(X_te)
print(classification_report(y_te, y_pred, target_names=['Legitimate','Fraud'], zero_division=0))

pickle.dump(fraud_model, open('models/fraud_model.pkl','wb'))
pickle.dump(scaler_fraud, open('models/fraud_scaler.pkl','wb'))
print("  ✓ fraud_model.pkl saved")

# ════════════════════════════════════════════════════════
# 2. SCAM / PHISHING TEXT MODEL (NLP)
#    TF-IDF + Logistic Regression for messages/URLs
# ════════════════════════════════════════════════════════
print("\n[2/3] Training Scam/Phishing NLP Model (TF-IDF + LR)...")

scam_texts = [
    # SCAM examples
    "You have won a lottery prize of 10 lakh rupees click here to claim now",
    "Urgent your bank account will be suspended verify your OTP immediately",
    "Dear customer your UPI ID has been blocked enter your PIN to unblock",
    "Congratulations you are selected for free gift card claim within 24 hours",
    "Your KYC is expired update now or your account will be closed permanently",
    "Win iPhone 15 for free just click this link and enter your details",
    "ALERT your SBI account is at risk login now to secure your money",
    "You have a pending refund of 9500 rupees click to receive in your account",
    "Your electricity bill payment failed pay now to avoid disconnection click",
    "Dear user you have won 50000 from lucky draw claim now before it expires",
    "Job offer work from home earn 50000 per month no experience required apply",
    "Your parcel is stuck at customs pay 299 clearance fee to release it now",
    "Verify your Aadhaar card linked mobile number click link to complete",
    "Your PAN card is about to expire update it now to avoid penalty fine",
    "Send money urgently my phone is dead need 5000 will return tomorrow",
    "Offer limited time get loan at 0% interest apply now no documents needed",
    "Your Google account has been hacked login immediately to secure account",
    "Dear sir you have inheritance money waiting for you contact us now",
    "Buy cryptocurrency now prices going up 1000 percent guaranteed profit",
    "Your Flipkart order refund of 3499 is pending click to get your money",
    "Free recharge offer get 2GB data daily click to activate on your number",
    "Marriage proposal from wealthy family contact us for match click here",
    "Your insurance policy matured claim 75000 rupees call this number now",
    "Earn 500 per survey work from home no investment required join now free",
    "Your video has been leaked report immediately click link to remove it",
    "Income tax refund of 12500 pending in your account click to claim now",
    "Emergency your relative met with accident send money now hospital needs",
    "Activate your dormant account transfer 100 rupees to keep it active now",
    "You are pre-approved for credit card with 5 lakh limit apply now free",
    "Click this link to download your Aadhaar card update your details now",
    # SAFE examples
    "Meeting scheduled for tomorrow at 10 AM please confirm your attendance",
    "Your order has been delivered successfully thank you for shopping with us",
    "Happy birthday wishing you a wonderful year ahead lots of love and blessings",
    "Please find attached the project report for your review and feedback",
    "Reminder your appointment is scheduled for next Monday at 3 PM",
    "Your monthly statement is ready login to view your account summary",
    "Thank you for your payment of 2500 receipt number 45623 has been generated",
    "The team lunch is planned for Friday at 1 PM at the usual place",
    "Your subscription has been renewed successfully next renewal in 12 months",
    "Good morning hope you have a great day ahead see you at the office",
    "Please submit your leave application before 5 PM today for approval",
    "Your package has been dispatched and will arrive in 3 to 5 business days",
    "Congratulations on your promotion well deserved and looking forward to working",
    "The project deadline has been extended to next Friday please plan accordingly",
    "Your electricity bill of 1850 has been paid successfully thank you",
    "Interview scheduled for Monday at 11 AM please bring your documents",
    "Your Amazon order will be delivered by tomorrow evening by 8 PM",
    "The office will remain closed on Monday due to national holiday",
    "Please review the attached document and share your feedback by end of day",
    "Your flight booking is confirmed departure at 6 AM terminal 2 gate 14",
]

scam_labels = [1]*30 + [0]*20  # 1=scam, 0=safe

# Augment data
augmented_texts, augmented_labels = [], []
for text, label in zip(scam_texts, scam_labels):
    augmented_texts.append(text)
    augmented_labels.append(label)
    words = text.split()
    if len(words) > 5:
        augmented_texts.append(' '.join(words[2:] + words[:2]))
        augmented_labels.append(label)

scam_pipeline = Pipeline([
    ('tfidf', TfidfVectorizer(ngram_range=(1,2), max_features=3000, min_df=1)),
    ('clf', LogisticRegression(C=1.0, max_iter=1000, class_weight='balanced', random_state=42))
])
scam_pipeline.fit(augmented_texts, augmented_labels)
print(f"  Training samples: {len(augmented_texts)}")
pickle.dump(scam_pipeline, open('models/scam_model.pkl','wb'))
print("  ✓ scam_model.pkl saved")

# ════════════════════════════════════════════════════════
# 3. URL PHISHING MODEL
# ════════════════════════════════════════════════════════
print("\n[3/3] Training URL Phishing Model (Gradient Boosting)...")

def extract_url_features(url):
    import re, urllib.parse
    try: parsed = urllib.parse.urlparse(url)
    except: parsed = None
    
    features = {
        'length': len(url),
        'has_https': 1 if url.startswith('https://') else 0,
        'has_ip': 1 if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url) else 0,
        'num_dots': url.count('.'),
        'num_hyphens': url.count('-'),
        'num_at': url.count('@'),
        'num_slash': url.count('/'),
        'num_percent': url.count('%'),
        'num_digits': sum(c.isdigit() for c in url),
        'has_shortener': 1 if any(s in url for s in ['bit.ly','tinyurl','goo.gl','t.co','ow.ly']) else 0,
        'suspicious_words': sum(1 for w in ['login','verify','secure','account','update','confirm','banking','suspended','click','free','win','prize'] if w in url.lower()),
        'subdomain_count': len(parsed.netloc.split('.')) - 2 if parsed and parsed.netloc else 0,
        'path_length': len(parsed.path) if parsed else 0,
    }
    return list(features.values())

safe_urls = [
    "https://www.google.com", "https://www.amazon.in/orders",
    "https://www.sbi.co.in/portal/web/home", "https://www.irctc.co.in/nget/train-search",
    "https://mail.google.com/mail", "https://www.flipkart.com/electronics",
    "https://www.youtube.com/watch", "https://github.com/user/repo",
    "https://www.hdfc.com/netbanking", "https://www.npci.org.in/upi",
    "https://stackoverflow.com/questions", "https://www.wikipedia.org/wiki/Python",
    "https://docs.python.org/3/library", "https://www.paytm.com/pay",
    "https://www.zomato.com/bangalore", "https://www.swiggy.com/restaurants",
    "https://www.ola.com/booking", "https://www.myntra.com/clothing",
    "https://www.naukri.com/jobs", "https://www.linkedin.com/in/profile",
]
phishing_urls = [
    "http://sbi-secure-login.xyz/verify", "http://192.168.1.1/banking/login",
    "http://paypa1-secure.tk/account-verify", "https://login-secure-update.ml/hdfc",
    "http://bit.ly/win-iphone15-free", "http://amazon-refund-claim.ga/order",
    "http://verify-your-account-now.cf/ubi", "http://free-recharge-offer.xyz/activate",
    "http://income-tax-refund-gov.tk/claim", "http://aadhaar-update-urgent.ml/kyc",
    "https://sbi.secure-login-verify.com/account", "http://claim-your-prize-winner.ga/lottery",
    "http://upi-blocked-verify.xyz/activate", "http://hdfc-account-suspended.tk/login",
    "https://google-account-hacked-secure.xyz", "http://ola-free-ride-offer.ml/claim",
    "http://paytm-bonus-claim-now.ga/offer", "http://job-offer-work-home.xyz/apply",
    "http://flipkart-refund-pending.tk/claim", "http://airtel-free-data-offer.ga/activate",
]

url_features = [extract_url_features(u) for u in safe_urls + phishing_urls]
url_labels = [0]*len(safe_urls) + [1]*len(phishing_urls)

X_url = np.array(url_features)
y_url = np.array(url_labels)
scaler_url = StandardScaler()
X_url_scaled = scaler_url.fit_transform(X_url)

url_model = GradientBoostingClassifier(n_estimators=100, max_depth=3, random_state=42)
url_model.fit(X_url_scaled, y_url)
pickle.dump(url_model, open('models/url_model.pkl','wb'))
pickle.dump(scaler_url, open('models/url_scaler.pkl','wb'))
pickle.dump(extract_url_features, open('models/url_feature_extractor.pkl','wb'))
print("  ✓ url_model.pkl saved")

print("\n" + "=" * 55)
print("  ✅ All models trained and saved in /models/")
print("=" * 55)
print("\nModels ready:")
for f in os.listdir('models'):
    size = os.path.getsize(f'models/{f}') / 1024
    print(f"  📦 {f} ({size:.1f} KB)")
