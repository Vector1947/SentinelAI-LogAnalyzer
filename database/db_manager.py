import os
import sqlite3
from datetime import datetime

# Default path for the database file
DB_PATH = "database/logs.db"


def init_db(db_path=DB_PATH):
    
    # Ensure the directory that will contain the database file exists before creating the file
    db_dir = os.path.dirname(db_path)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)

    conn = sqlite3.connect(db_path)
    try:
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                detected_at TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                attempts INTEGER NOT NULL,
                usernames TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                attack_type TEXT,
                severity TEXT,
                analysis TEXT,
                recommended_command TEXT
            )
        """)
        conn.commit()
    finally:
        conn.close()


def save_alerts(suspicious_ips, ai_report=None, db_path=DB_PATH):
    
    if not suspicious_ips:
        return 0

    ai_report = ai_report or {}
    detected_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    saved_count = 0

    conn = sqlite3.connect(db_path)
    try:
        cursor = conn.cursor()

        for ip, details in suspicious_ips.items():
            # Convert the list of usernames into a comma-separated string, as SQLite does not store lists directly
            usernames_str = ", ".join(details["usernames"])

            # Retrieving AI Data in a Secure, Defensive Manner
            ai_info = ai_report.get(ip, {})
            attack_type = ai_info.get("attack_type", "Unknown")
            severity = ai_info.get("severity", "Unknown")
            analysis = ai_info.get("analysis", "No AI analysis available.")
            recommended_command = ai_info.get("recommended_command", "N/A")

            # Using parameterized queries (?) for complete protection against SQL injection vulnerabilities
            cursor.execute("""
                INSERT INTO alerts (
                    detected_at, ip_address, attempts, usernames,
                    first_seen, last_seen, attack_type, severity,
                    analysis, recommended_command
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                detected_at,
                ip,
                details["count"],
                usernames_str,
                details["first_seen"],
                details["last_seen"],
                attack_type,
                severity,
                analysis,
                recommended_command
            ))
            saved_count += 1

        # Actually installing (committing) all extensions to the hard drive
        conn.commit()
    finally:
        conn.close()

    return saved_count


def get_all_alerts(db_path=DB_PATH):
    
    if not os.path.exists(db_path):
        return []

    conn = sqlite3.connect(db_path)
    try:
        # Convert each retrieved row into a dictionary-like object (accessible by column name)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM alerts ORDER BY id DESC")
        rows = cursor.fetchall()

        # Converting sqlite3.Row objects into standard Python dictionaries
        return [dict(row) for row in rows]
    finally:
        conn.close()