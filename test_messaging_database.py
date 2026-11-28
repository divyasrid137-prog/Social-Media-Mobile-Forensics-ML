
import sqlite3
import os

os.makedirs("evidence", exist_ok=True)

database_path = "evidence/sample_messaging.db"

connection = sqlite3.connect(database_path)
cursor = connection.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sender TEXT,
    receiver TEXT,
    message TEXT,
    timestamp TEXT
)
""")

cursor.execute("DELETE FROM messages")

sample_messages = [
    ("Alice", "Bob", "Hello Bob!", "2026-11-25 09:00:00"),
    ("Bob", "Alice", "Hello Alice!", "2026-11-25 09:05:00"),
    ("Alice", "Charlie", "How are you?", "2026-11-25 09:10:00"),
    ("Charlie", "Alice", "I am fine.", "2026-11-25 09:15:00"),
    ("Bob", "Charlie", "Meeting at 5 PM.", "2026-11-25 09:20:00")
]

cursor.executemany("""
INSERT INTO messages
(sender, receiver, message, timestamp)
VALUES (?, ?, ?, ?)
""", sample_messages)

connection.commit()
connection.close()

print("Sample messaging database created successfully.")
print("Total sample messages:", len(sample_messages))
