import uuid, datetime

def generate_ref():
    """Generate unique transaction reference number"""
    date_part = datetime.datetime.now().strftime("%Y%m%d")
    uid_part  = str(uuid.uuid4()).replace('-','').upper()[:8]
    return f"TXN-{date_part}-{uid_part}"

def check_fraud(amount, location, time_hour, device):
    ref = generate_ref()
    score = 0; reasons = []
    amount=float(amount); time_hour=int(time_hour)

    if amount > 100000:   score+=4; reasons.append(f"Extremely high amount ₹{amount:,.0f} — far above average transaction")
    elif amount > 50000:  score+=3; reasons.append(f"Very high transaction amount ₹{amount:,.0f}")
    elif amount > 10000:  score+=2; reasons.append(f"High transaction amount ₹{amount:,.0f}")
    else: reasons.append(f"Transaction amount ₹{amount:,.0f} is within normal range")

    safe_cities = ["pune","mumbai","delhi","bengaluru","hyderabad","chennai","kolkata",
                   "nagpur","nashik","aurangabad","surat","ahmedabad","jaipur","lucknow",
                   "bhopal","indore","patna","chandigarh","coimbatore","vadodara"]
    loc_lower = location.lower().strip()
    if loc_lower not in safe_cities:
        score+=3; reasons.append(f"Unrecognised/foreign location '{location}' — not a typical domestic city")
    else: reasons.append(f"Location '{location}' is a recognised domestic city")

    if 0 <= time_hour <= 5:
        score+=3; reasons.append(f"Transaction at {time_hour}:00 AM — high-risk midnight window")
    elif 6 <= time_hour <= 8:
        score+=1; reasons.append(f"Early morning transaction at {time_hour}:00 AM — slightly unusual")
    else: reasons.append(f"Transaction hour {time_hour}:00 is within normal operating hours")

    safe_devices = ["mobile","laptop","desktop","tablet","iphone","android","pc"]
    if device.lower() not in safe_devices:
        score+=3; reasons.append(f"Unknown device '{device}' — unrecognised device type")
    else: reasons.append(f"Device '{device}' is a recognised standard device")

    if score >= 8:    verdict="HIGH RISK — Likely Fraudulent Transaction"
    elif score >= 5:  verdict="MEDIUM RISK — Suspicious Transaction"
    elif score >= 2:  verdict="LOW RISK — Minor Anomalies Detected"
    else:             verdict="SAFE — Transaction Appears Legitimate"
    return verdict, score, reasons, ref


def check_product_fraud(product_name, listed_price, expected_price, seller_rating, seller_name):
    score = 0; reasons = []
    listed=float(listed_price); expected=float(expected_price); rating=float(seller_rating)

    if expected > 0:
        disc = ((expected-listed)/expected)*100
        if disc > 70:   score+=4; reasons.append(f"Price {disc:.0f}% below market — extremely suspicious discount")
        elif disc > 40: score+=3; reasons.append(f"Price {disc:.0f}% below market — unusually large discount")
        elif disc > 20: score+=1; reasons.append(f"Price {disc:.0f}% below market — moderate discount, verify authenticity")
        elif disc < 0:  score+=1; reasons.append("Listed price exceeds typical market value")
        else: reasons.append(f"Price is {disc:.0f}% below market — reasonable discount range")

    if rating < 1.5:   score+=4; reasons.append(f"Seller rating {rating}/5 — extremely poor, high scam risk")
    elif rating < 2.5: score+=3; reasons.append(f"Seller rating {rating}/5 — very low credibility")
    elif rating < 3.5: score+=2; reasons.append(f"Seller rating {rating}/5 — below average, proceed with caution")
    elif rating < 4.0: score+=1; reasons.append(f"Seller rating {rating}/5 — average, some risk")
    else: reasons.append(f"Seller rating {rating}/5 — good credibility")

    sus_words = ["guaranteed original","100% authentic","direct factory","wholesale only",
                 "rush stock","limited rush","act now","last piece","today only"]
    for w in sus_words:
        if w in seller_name.lower() or w in product_name.lower():
            score+=2; reasons.append(f"Suspicious sales keyword detected: '{w}'"); break

    if score >= 7:    verdict="HIGH RISK — Likely Fake/Scam Product"
    elif score >= 4:  verdict="MEDIUM RISK — Product Authenticity Questionable"
    elif score >= 2:  verdict="LOW RISK — Some Concerns, Verify Before Purchase"
    else:             verdict="SAFE — Product Listing Appears Legitimate"
    return verdict, score, reasons


def check_identity_fraud(login_attempts, new_device, location_change, unusual_time):
    score = 0; reasons = []
    attempts = int(login_attempts)

    if attempts > 10:  score+=4; reasons.append(f"{attempts} failed login attempts — brute force attack likely")
    elif attempts > 5: score+=3; reasons.append(f"{attempts} failed attempts — potential credential stuffing")
    elif attempts > 3: score+=2; reasons.append(f"{attempts} failed attempts — multiple wrong passwords")
    elif attempts > 0: score+=1; reasons.append(f"{attempts} failed attempt(s) — minor concern")
    else: reasons.append("No failed login attempts recorded")

    if new_device == "yes":
        score+=2; reasons.append("Login from unrecognised new device — identity verification recommended")
    else: reasons.append("Login from a previously recognised device")

    if location_change == "yes":
        score+=2; reasons.append("Login location differs from usual — possible account takeover")
    else: reasons.append("Login location matches usual pattern")

    if unusual_time == "yes":
        score+=1; reasons.append("Login at an unusual hour — outside normal usage window")
    else: reasons.append("Login time is within normal usage hours")

    if score >= 6:    verdict="HIGH RISK — Possible Account Takeover"
    elif score >= 3:  verdict="MEDIUM RISK — Suspicious Login Activity"
    elif score >= 1:  verdict="LOW RISK — Minor Anomaly Detected"
    else:             verdict="SAFE — Login Activity Appears Normal"
    return verdict, score, reasons
