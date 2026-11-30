# AI Cyber Shield v2 🛡️

## Setup (Mac M3)
```bash
cd Desktop/ai_cyber_shield
pip3 install flask werkzeug
python3 create_admin.py   # creates admin account once
python3 app.py
```
Open: http://127.0.0.1:5000

## Credentials
- Admin:  admin@cybershield.com / admin123
- User:   Register a new account

## Flow
/ → Home page (public)
/login → Login or Register
  → User logs in → /dashboard (user dashboard)
  → Admin logs in → /admin (admin dashboard)

## Modules
User:  Fraud | Scam | Deepfake | Report | Cyber Help | History
Admin: Dashboard | Users | Reports | Logs
