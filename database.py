"""
StegoSmart AI - SQLite Database for History and Analysis Logs
Stores historical embedding, extraction, recommendation, and forensic records.
"""

import os
import sqlite3
import json
from datetime import datetime
from typing import Dict, Any, List, Optional

DB_DIR = os.path.join(os.path.dirname(__file__), "data")
DB_PATH = os.path.join(DB_DIR, "stegosmart.db")


def get_db_connection() -> sqlite3.Connection:
    """Create and return a database connection with dict-like row factory."""
    os.makedirs(DB_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Initialize database tables if they do not exist."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        operation_type TEXT NOT NULL,
        image_filename TEXT,
        method_used TEXT,
        payload_bytes INTEGER DEFAULT 0,
        is_encrypted INTEGER DEFAULT 0,
        psnr REAL,
        ssim REAL,
        top_recommendation TEXT,
        report_path TEXT,
        details_json TEXT
    );
    """)
    conn.commit()
    conn.close()


def add_history_record(
    operation_type: str,
    image_filename: str,
    method_used: Optional[str] = None,
    payload_bytes: int = 0,
    is_encrypted: bool = False,
    psnr: Optional[float] = None,
    ssim: Optional[float] = None,
    top_recommendation: Optional[str] = None,
    report_path: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None
) -> int:
    """Insert a new history record and return record ID."""
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    details_str = json.dumps(details) if details else "{}"

    cursor.execute("""
    INSERT INTO history (
        operation_type, image_filename, method_used, payload_bytes,
        is_encrypted, psnr, ssim, top_recommendation, report_path, details_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        operation_type, image_filename, method_used, payload_bytes,
        1 if is_encrypted else 0, psnr, ssim, top_recommendation, report_path, details_str
    ))
    record_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return record_id


def get_recent_history(limit: int = 25) -> List[Dict[str, Any]]:
    """Fetch recent history records."""
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM history ORDER BY id DESC LIMIT ?", (limit,))
    rows = cursor.fetchall()
    conn.close()

    history = []
    for row in rows:
        item = dict(row)
        try:
            item["details"] = json.loads(item["details_json"])
        except Exception:
            item["details"] = {}
        history.append(item)
    return history


def get_history_by_id(record_id: int) -> Optional[Dict[str, Any]]:
    """Fetch single history record by ID."""
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM history WHERE id = ?", (record_id,))
    row = cursor.fetchone()
    conn.close()
    if not row:
        return None
    item = dict(row)
    try:
        item["details"] = json.loads(item["details_json"])
    except Exception:
        item["details"] = {}
    return item
