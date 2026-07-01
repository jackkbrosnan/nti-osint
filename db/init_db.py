#!/usr/bin/env python3
"""
Creates the SQLite database, applies the schema, loads the nuclear sites CSV,
and seeds the keywords table. Safe to re-run -- all operations are idempotent.

Usage:
    python db/init_db.py
    python db/init_db.py --db /path/to/custom.db
"""
import argparse
import csv
import pathlib
import sqlite3
import sys

ROOT       = pathlib.Path(__file__).parent.parent
DEFAULT_DB = ROOT / "nti_osint.db"
SCHEMA_SQL = pathlib.Path(__file__).parent / "schema.sql"
SITES_CSV  = ROOT / "data" / "sites" / "nuclear_sites.csv"

# (term, weight, source, notes)
# source=None applies to all feeds; scope to 'cisa_kev', 'gdelt', etc. as needed
SEED_KEYWORDS = [
    # Core nuclear terms
    ("nuclear",           2.0, None,        "Core domain term"),
    ("reactor",           2.0, None,        "Nuclear reactor"),
    ("radioactive",       2.0, None,        "Radioactivity events"),
    ("radiation",         2.0, None,        "Radiation release or measurement"),
    ("enrichment",        2.0, None,        "Uranium enrichment activity"),
    ("uranium",           2.0, None,        "Uranium reference"),
    ("plutonium",         2.0, None,        "Plutonium reference"),
    ("criticality",       2.0, None,        "Nuclear criticality event"),
    ("meltdown",          2.0, None,        "Reactor meltdown"),
    ("spent fuel",        2.0, None,        "Spent nuclear fuel"),
    ("fuel rod",          1.5, None,        "Reactor fuel rod"),
    ("reprocessing",      1.5, None,        "Nuclear reprocessing facility"),
    ("centrifuge",        1.5, None,        "Enrichment centrifuge"),
    ("yellowcake",        1.5, None,        "Uranium ore concentrate"),
    ("nuclear waste",     1.5, None,        "Radioactive waste storage or transport"),
    ("containment",       1.0, None,        "Reactor containment structure"),
    ("cooling",           1.0, None,        "Reactor cooling system"),
    ("fallout",           1.5, None,        "Radioactive fallout"),
    # Proliferation and WMD
    ("WMD",               2.0, None,        "Weapons of mass destruction"),
    ("dirty bomb",        2.0, None,        "Radiological dispersal device"),
    ("proliferation",     1.5, None,        "Nuclear weapons proliferation"),
    ("safeguards",        1.5, None,        "IAEA safeguards"),
    ("IAEA",              1.5, None,        "International Atomic Energy Agency"),
    # ICS/SCADA -- scoped to CISA KEV; these terms are noise in other feeds
    ("SCADA",             1.5, "cisa_kev",  "Supervisory control and data acquisition"),
    ("ICS",               1.5, "cisa_kev",  "Industrial control system"),
    ("industrial control",1.5, "cisa_kev",  "Industrial control system"),
    ("Modbus",            1.0, "cisa_kev",  "ICS protocol"),
    ("DNP3",              1.0, "cisa_kev",  "ICS protocol common in utilities"),
    ("OPC",               1.0, "cisa_kev",  "OPC industrial protocol"),
    ("HMI",               1.0, "cisa_kev",  "Human machine interface"),
    ("PLC",               1.0, "cisa_kev",  "Programmable logic controller"),
    # Conflict terms relevant near nuclear sites
    ("shelling",          1.0, None,        "Artillery shelling"),
    ("airstrike",         1.0, None,        "Airstrike events"),
    ("bombing",           1.0, None,        "Bombing events"),
]


def apply_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA_SQL.read_text())
    print("Schema applied.")


def load_sites(conn: sqlite3.Connection) -> int:
    if not SITES_CSV.exists():
        print(
            f"  Sites CSV not found at {SITES_CSV} -- skipping.\n"
            "  Add data/sites/nuclear_sites.csv and re-run to populate sites."
        )
        return 0

    required = {"site_name", "country", "lat", "lon", "site_type"}
    with SITES_CSV.open(newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        missing = required - set(reader.fieldnames or [])
        if missing:
            print(f"Sites CSV is missing required columns: {missing}", file=sys.stderr)
            sys.exit(1)

        rows = []
        for i, row in enumerate(reader, start=2):  # start=2 accounts for header row
            try:
                rows.append((
                    row["site_name"].strip(),
                    row["country"].strip(),
                    float(row["lat"]),
                    float(row["lon"]),
                    row["site_type"].strip(),
                    int(row.get("operational") or 1),
                    row.get("alert_sensitivity") or "standard",
                    row.get("source") or "IAEA_PRIS",
                    row.get("notes") or "",
                ))
            except (ValueError, KeyError) as e:
                print(f"  Skipping row {i} ({row.get('site_name', '?')}): {e}", file=sys.stderr)

    conn.executemany(
        """
        INSERT OR IGNORE INTO sites
            (site_name, country, lat, lon, site_type,
             operational, alert_sensitivity, source, notes)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        rows,
    )
    conn.commit()

    total = conn.execute("SELECT COUNT(*) FROM sites").fetchone()[0]
    print(f"Sites: loaded {len(rows)} rows from CSV ({total} total in DB).")
    return len(rows)


def seed_keywords(conn: sqlite3.Connection) -> None:
    conn.executemany(
        "INSERT OR IGNORE INTO keywords (term, weight, source, notes) VALUES (?, ?, ?, ?)",
        SEED_KEYWORDS,
    )
    conn.commit()
    total = conn.execute("SELECT COUNT(*) FROM keywords WHERE active = 1").fetchone()[0]
    print(f"Keywords: {total} active terms.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Initialize the NTI OSINT database.")
    parser.add_argument("--db", default=str(DEFAULT_DB), help="Path to SQLite database file")
    args = parser.parse_args()

    db_path = pathlib.Path(args.db)
    print(f"Initializing database at {db_path}")

    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")  # allows concurrent reads during ingestion

    try:
        apply_schema(conn)
        load_sites(conn)
        seed_keywords(conn)
        print("Done.")
    except Exception as e:
        print(f"Fatal: {e}", file=sys.stderr)
        conn.close()
        sys.exit(1)

    conn.close()


if __name__ == "__main__":
    main()
