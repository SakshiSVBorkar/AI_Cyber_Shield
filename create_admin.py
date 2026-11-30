"""Run this once to create an admin user"""
from database.init_db import get_db, init_db
init_db()
db = get_db()
try:
    db.execute("INSERT INTO users (name, email, password, role) VALUES (?,?,?,?)",
        ("Admin", "admin@cybershield.com", "admin123", "admin"))
    db.commit()
    print("Admin created: admin@cybershield.com / admin123")
except:
    print("Admin already exists")
db.close()
