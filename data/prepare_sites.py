#!/usr/bin/env python3
"""
Converts source data files into nuclear_sites.csv for loading by db/init_db.py.
Run this once before init_db.py, and again whenever source data is refreshed.

Usage:
    python data/prepare_sites.py
"""
import pathlib
import sys

import pandas as pd

DATA_DIR = pathlib.Path(__file__).parent / "sites"
WRI_CSV  = DATA_DIR / "global_power_plant_database.csv"
OUT_CSV  = DATA_DIR / "nuclear_sites.csv"


def load_wri() -> pd.DataFrame:
    df = pd.read_csv(WRI_CSV, low_memory=False)
    nuclear = df[df["primary_fuel"] == "Nuclear"].copy()

    before = len(nuclear)
    nuclear = nuclear.dropna(subset=["latitude", "longitude"])
    dropped = before - len(nuclear)
    if dropped:
        print(f"  Dropped {dropped} WRI rows with missing coordinates.")

    return pd.DataFrame({
        "site_name":        nuclear["name"].str.strip(),
        "country":          nuclear["country_long"].str.strip(),
        "lat":              nuclear["latitude"],
        "lon":              nuclear["longitude"],
        "site_type":        "reactor",
        "operational":      1,
        "alert_sensitivity":"standard",
        "source":           "WRI",
        "notes":            nuclear["capacity_mw"].apply(
                                lambda x: f"{int(x)} MW capacity" if pd.notna(x) else ""
                            ),
    })


def main() -> None:
    if not WRI_CSV.exists():
        print(f"Error: WRI file not found at {WRI_CSV}", file=sys.stderr)
        sys.exit(1)

    print("Processing WRI Global Power Plant Database (nuclear)...")
    sites = load_wri()
    print(f"  {len(sites)} reactors with valid coordinates")

    sites.to_csv(OUT_CSV, index=False)
    print(f"\nWritten: {OUT_CSV}")

    # Summary
    print(f"\n{'Country':<35} {'Sites':>5}")
    print("-" * 42)
    for country, count in sites["country"].value_counts().head(20).items():
        print(f"  {country:<33} {count:>5}")
    remaining = len(sites["country"].unique()) - 20
    if remaining > 0:
        print(f"  ... and {remaining} more countries")

    print(f"\nTotal: {len(sites)} sites across {sites['country'].nunique()} countries")
    print("\nNext step: python db/init_db.py")


if __name__ == "__main__":
    main()
