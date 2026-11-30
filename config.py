import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), 'cyber_shield.db')

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row  # lets you access columns by name
    return conn
