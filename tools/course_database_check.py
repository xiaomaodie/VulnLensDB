"""Record schema constraints, transaction mode, and a real backup check."""
import json
from pathlib import Path
import sys

from backend.catalog import connect

OUTPUT = Path("build/database-check.json")


def main():
    dump = Path(sys.argv[1])
    with connect() as db, db.cursor() as cursor:
        cursor.execute("SELECT CURRENT_USER() AS account, @@transaction_isolation AS isolation")
        connection = cursor.fetchone()
        cursor.execute("""SELECT TABLE_NAME AS table_name, CONSTRAINT_NAME AS constraint_name,
            CONSTRAINT_TYPE AS constraint_type FROM information_schema.TABLE_CONSTRAINTS
            WHERE TABLE_SCHEMA=DATABASE()
            ORDER BY TABLE_NAME,CONSTRAINT_NAME""")
        constraints = cursor.fetchall()
    if dump.stat().st_size == 0:
        raise ValueError("Backup is empty")
    with dump.open("rb") as stream:
        stream.seek(max(0, dump.stat().st_size - 2048))
        if b"Dump completed on" not in stream.read():
            raise ValueError("Backup is missing the mysqldump completion marker")
    OUTPUT.write_text(json.dumps(dict(connection=connection, constraints=constraints,
                           backup_bytes=dump.stat().st_size), indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
