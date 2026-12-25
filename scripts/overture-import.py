#!/usr/bin/env python3
"""Prepare Overture Maps places for Resultora's overture_cache.

Overture places ship as GeoParquet on S3/Azure; there is no free
live query API a Cloudflare Worker can call. This script runs
offline (parent/owner machine), downloads places for a bbox with
the official `overturemaps` CLI, filters to a Resultora niche's
categories, and writes normalized JSON that the owner import
endpoint accepts:

    POST /api/overture/import   (owner session cookie required)
    { "niche": "Restaurants", "city": "London",
      "country": "United Kingdom", "places": [ ... ] }

Setup (free, no keys):
    python3 -m venv .venv
    .venv/bin/pip install overturemaps

Examples:
    # London restaurants, central bbox (west,south,east,north)
    .venv/bin/python scripts/overture-import.py \
        --bbox=-0.25,51.45,-0.02,51.58 \
        --niche Restaurants --city London --country "United Kingdom" \
        --out london-restaurants.json

    # Then push it (owner must be logged in; pass the session
    # cookie value from the browser, never commit it):
    RESULTORA_COOKIE='resultora_session=...' \
    .venv/bin/python scripts/overture-import.py \
        --push london-restaurants.json \
        --url https://resultora.christfame.workers.dev

    # Or normalize an already-downloaded GeoJSONSeq file:
    .venv/bin/python scripts/overture-import.py \
        --from-file places.geojsonseq --niche Restaurants \
        --city London --country "United Kingdom" --out out.json

Keep bboxes city-sized. The import endpoint caps 1,000 places
per push; this script caps output with --limit (default 1000).
Only public listing fields are kept. Emails are taken only when
Overture lists them; nothing is guessed.
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import urllib.request

# Keep in sync with OVERTURE_CATEGORIES in worker.js (best-effort
# substring match on categories.primary / alternate).
NICHE_CATEGORIES = {
    "Restaurants": ["restaurant"],
    "Cafés": ["cafe", "coffee_shop"],
    "Bakeries": ["bakery"],
    "Caterers": ["caterer", "catering"],
    "Hotels": ["hotel"],
    "Short-term rentals": ["guest_house", "bed_and_breakfast", "vacation_rental"],
    "Real estate": ["real_estate"],
    "Property managers": ["property_management", "real_estate"],
    "Builders": ["construction", "contractor", "builder"],
    "Roofers": ["roofing"],
    "Plumbers": ["plumbing", "plumber"],
    "Electricians": ["electrician", "electrical"],
    "Cleaners": ["cleaning", "laundry", "dry_cleaning"],
    "Landscapers": ["landscaping", "gardener", "garden"],
    "Interior designers": ["interior_design"],
    "Doctors": ["doctor", "physician", "medical"],
    "Dentists": ["dentist", "dental"],
    "Private clinics": ["clinic", "medical"],
    "Hospitals": ["hospital"],
    "Physiotherapists": ["physical_therapy", "physiotherap"],
    "Vets": ["veterinary", "veterinarian"],
    "Pharmacies": ["pharmacy", "drugstore"],
    "Home care agencies": ["home_care", "home_health"],
    "Salons": ["beauty_salon", "hair_salon", "salon"],
    "Barbers": ["barber"],
    "Spas": ["spa", "massage"],
    "Gyms": ["gym", "fitness"],
    "Lawyers": ["lawyer", "attorney", "law_firm", "legal"],
    "Accountants": ["accountant", "accounting", "tax"],
    "Insurance agents": ["insurance"],
    "Consultants": ["consulting", "consultant"],
    "Recruiters": ["employment", "recruiting", "staffing"],
    "Schools": ["school"],
    "Daycares": ["daycare", "childcare", "kindergarten", "preschool"],
    "Tutors": ["tutoring", "tutor"],
    "Training centres": ["training", "education"],
    "Authors": ["writer", "author", "publisher"],
    "Photographers": ["photographer", "photography"],
    "Musicians": ["musician", "music"],
    "Event planners": ["event_planning", "event"],
    "Boutiques": ["boutique", "clothing"],
    "Jewellers": ["jewelry", "jewellery"],
    "Furniture shops": ["furniture"],
    "Online stores": ["e_commerce", "ecommerce", "online_store"],
    "Car dealers": ["car_dealer", "auto_dealer", "automotive"],
    "Mechanics": ["auto_repair", "mechanic", "car_repair"],
    "Churches": ["church", "place_of_worship"],
    "Charities": ["charity", "nonprofit", "non_profit"],
    "Fire protection companies": ["fire_protection"],
    "Commercial HVAC companies": ["hvac", "heating", "air_conditioning"],
    "Commercial plumbing companies": ["plumbing", "plumber"],
    "Commercial refrigeration companies": ["refrigeration"],
    "Backflow testing companies": ["backflow"],
}


def first(value):
    if isinstance(value, list):
        return value[0] if value else ""
    return value or ""


def normalize(feature, niche, city, country):
    props = feature.get("properties") or feature
    names = props.get("names") or {}
    name = (names.get("primary") if isinstance(names, dict) else "") \
        or props.get("name") or ""
    if not str(name).strip():
        return None
    if str(props.get("operating_status") or "").lower() == "permanently_closed":
        return None
    cats = props.get("categories") or {}
    categories = []
    if isinstance(cats, dict):
        if cats.get("primary"):
            categories.append(str(cats["primary"]))
        for alt in cats.get("alternate") or []:
            categories.append(str(alt))
    elif isinstance(cats, list):
        categories = [str(c) for c in cats]
    addresses = props.get("addresses") or []
    addr = addresses[0] if addresses and isinstance(addresses[0], dict) else {}
    brand = props.get("brand") or {}
    brand_name = ""
    if isinstance(brand, dict):
        brand_names = brand.get("names") or {}
        brand_name = brand_names.get("primary") or "" \
            if isinstance(brand_names, dict) else ""
    return {
        "overture_id": str(props.get("id") or feature.get("id") or ""),
        "niche": niche,
        "categories": categories[:8],
        "name": str(name).strip(),
        "website": str(first(props.get("websites")) or ""),
        "email": str(first(props.get("emails")) or ""),
        "phone": str(first(props.get("phones")) or ""),
        "address": str(addr.get("freeform") or ""),
        "city": str(addr.get("locality") or city or ""),
        "country": str(addr.get("country") or country or ""),
        "postcode": str(addr.get("postcode") or ""),
        "brand": str(brand_name or ""),
        "confidence": props.get("confidence"),
    }


def matches_niche(place, niche):
    wanted = NICHE_CATEGORIES.get(niche)
    if not wanted:
        return True  # own niche / unknown: keep, owner reviews
    hay = " ".join(place["categories"]).lower()
    return any(w in hay for w in wanted)


def load_features(path):
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    text = text.strip()
    if not text:
        return []
    # GeoJSON FeatureCollection
    try:
        data = json.loads(text)
        if isinstance(data, dict) and isinstance(data.get("features"), list):
            return data["features"]
        if isinstance(data, list):
            return data
    except json.JSONDecodeError:
        pass
    # GeoJSONSeq: one feature per line
    features = []
    for line in text.splitlines():
        line = line.strip().lstrip("\x1e")
        if not line:
            continue
        try:
            features.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return features


def download(bbox, release=""):
    tmp = tempfile.NamedTemporaryFile(
        suffix=".geojsonseq", delete=False)
    tmp.close()
    cmd = [sys.executable, "-m", "overturemaps", "download",
           f"--bbox={bbox}", "-t", "place", "-f", "geojsonseq",
           "-o", tmp.name]
    if release:
        cmd += ["-r", release]
    print("Running:", " ".join(cmd), file=sys.stderr)
    result = subprocess.run(cmd, timeout=600)
    if result.returncode != 0:
        # Older/newer CLI may not support -m; try console script.
        cmd[0:3] = ["overturemaps"]
        print("Retrying:", " ".join(cmd), file=sys.stderr)
        result = subprocess.run(cmd, timeout=600)
    if result.returncode != 0:
        raise SystemExit(
            "overturemaps download failed. Check network access to "
            "the Overture S3 bucket and that `pip install "
            "overturemaps` succeeded in this environment.")
    return tmp.name


def push(path, base_url):
    cookie = os.environ.get("RESULTORA_COOKIE", "")
    if not cookie:
        raise SystemExit(
            "Set RESULTORA_COOKIE to the owner session cookie "
            "(e.g. 'resultora_session=...') before pushing. "
            "Never commit or share it.")
    with open(path, "r", encoding="utf-8") as fh:
        payload = fh.read()
    req = urllib.request.Request(
        base_url.rstrip("/") + "/api/overture/import",
        data=payload.encode("utf-8"),
        headers={"Content-Type": "application/json",
                 "Cookie": cookie,
                 "Origin": base_url.rstrip("/")},
        method="POST")
    with urllib.request.urlopen(req, timeout=60) as res:
        print(res.read().decode("utf-8"))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bbox", help="west,south,east,north")
    ap.add_argument("--from-file", help="existing GeoJSON/GeoJSONSeq places file")
    ap.add_argument("--niche", default="Restaurants")
    ap.add_argument("--city", default="")
    ap.add_argument("--country", default="")
    ap.add_argument("--release", default="")
    ap.add_argument("--limit", type=int, default=1000)
    ap.add_argument("--out", default="overture-places.json")
    ap.add_argument("--push", help="push a prepared JSON file and exit")
    ap.add_argument("--url", default="https://resultora.christfame.workers.dev")
    args = ap.parse_args()

    if args.push:
        push(args.push, args.url)
        return
    if not args.bbox and not args.from_file:
        ap.error("give --bbox or --from-file (or --push)")
    path = args.from_file or download(args.bbox, args.release)
    features = load_features(path)
    places = []
    seen = set()
    for feature in features:
        place = normalize(feature, args.niche, args.city, args.country)
        if not place or not matches_niche(place, args.niche):
            continue
        key = place["overture_id"] or (
            place["name"].lower() + "|" + place["city"].lower())
        if key in seen:
            continue
        seen.add(key)
        places.append(place)
        if len(places) >= min(args.limit, 1000):
            break
    places.sort(key=lambda p: -(p["confidence"] or 0))
    payload = {"niche": args.niche, "city": args.city,
               "country": args.country, "places": places}
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False)
    print(f"Wrote {len(places)} places to {args.out} "
          f"(from {len(features)} downloaded features).",
          file=sys.stderr)


if __name__ == "__main__":
    main()
