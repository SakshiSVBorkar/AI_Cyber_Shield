import sqlite3, os
DB_PATH = os.path.join(os.path.dirname(__file__), '..', 'cyber_shield.db')

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db(); c = conn.cursor()
    c.executescript('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL, email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL, role TEXT DEFAULT 'user',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS fraud_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER, ref_number TEXT,
            amount REAL, location TEXT, time_hour INTEGER,
            device TEXT, result TEXT, risk_score INTEGER, reasons TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS product_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER, product_name TEXT, listed_price REAL,
            expected_price REAL, seller_name TEXT, seller_rating REAL,
            result TEXT, risk_score INTEGER, reasons TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS identity_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER, login_attempts INTEGER,
            new_device TEXT, location_change TEXT, unusual_time TEXT,
            result TEXT, risk_score INTEGER, reasons TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS scam_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER, input_type TEXT, input_data TEXT,
            result TEXT, risk_score INTEGER, reasons TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS deepfake_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER, file_name TEXT, file_type TEXT,
            result TEXT, confidence REAL, detail TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER, report_type TEXT, description TEXT,
            file_path TEXT, status TEXT DEFAULT 'Pending',
            admin_note TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS cyber_contacts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            city TEXT, state TEXT, police_station TEXT, phone TEXT, email TEXT
        );
        INSERT OR IGNORE INTO cyber_contacts (city,state,police_station,phone,email) VALUES
        ("Pune","Maharashtra","Cyber Crime Police Station Pune","020-26122880","cyberps.pune@mahapolice.gov.in"),
        ("Mumbai","Maharashtra","Cyber Crime Cell Mumbai","022-26573000","cybercell.mumbai@mahapolice.gov.in"),
        ("Nagpur","Maharashtra","Cyber Crime Branch Nagpur","0712-2567021","cybercrime.nagpur@mahapolice.gov.in"),
        ("Nashik","Maharashtra","Cyber Crime Cell Nashik","0253-2317100","cybercell.nashik@mahapolice.gov.in"),
        ("Delhi","Delhi","Cyber Crime Unit Delhi Police","011-23490110","cybercrime@delhipolice.gov.in"),
        ("Bengaluru","Karnataka","Cyber Crime Police Station","080-22942121","cybercrime@ksp.gov.in"),
        ("Hyderabad","Telangana","Cyber Crime Police Station","040-27852974","cybercrime@tspolice.gov.in"),
        ("Chennai","Tamil Nadu","Cyber Crime Cell Chennai","044-28512750","cybercrimecell@tn.gov.in"),
        ("Kolkata","West Bengal","Cyber Crime PS Kolkata","033-22143004","cybercrime@kolkatapolice.gov.in"),
        ("Ahmedabad","Gujarat","Cyber Crime Cell Ahmedabad","079-25507500","cybercrime@gujpolice.gov.in");
    ''')
    conn.commit(); conn.close()
    print("Database ready!")

if __name__ == '__main__': init_db()
