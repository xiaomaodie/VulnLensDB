"""Extend the frozen snapshot with actual deps.dev graphs and matching NVD records."""
import gzip
import json
from datetime import datetime, timezone

from tools.collect_library import OUT, S, deps, nvd_record

NEW_PINS = {
    "PyPI": {
        "aiobotocore": "2.13.0", "aiohttp": "3.9.5", "beautifulsoup4": "4.12.3",
        "celery": "5.4.0", "click": "8.1.7", "djangorestframework": "3.15.1",
        "gunicorn": "22.0.0", "ipython": "8.24.0", "jupyterlab": "4.2.1",
        "markdown-it-py": "3.0.0", "matplotlib": "3.9.0", "numpy": "1.26.4",
        "pandas": "2.2.2", "paramiko": "3.4.0", "psycopg2": "2.9.9",
        "pydantic": "2.7.2", "pytest": "8.2.2", "redis": "5.0.4",
        "rich": "13.7.1", "scikit-learn": "1.5.0", "scipy": "1.13.1",
        "scrapy": "2.11.2", "streamlit": "1.35.0", "uvicorn": "0.30.1",
    },
    "Maven": {
        "ch.qos.logback:logback-classic": "1.4.14",
        "com.fasterxml.jackson.core:jackson-databind": "2.17.1",
        "com.google.code.gson:gson": "2.10.1",
        "com.squareup.okhttp3:okhttp": "4.12.0",
        "commons-io:commons-io": "2.16.1",
        "io.netty:netty-handler": "4.1.110.Final",
        "org.apache.commons:commons-compress": "1.26.1",
        "org.apache.httpcomponents:httpclient": "4.5.14",
        "org.springframework.boot:spring-boot-starter-web": "3.2.6",
        "org.springframework.security:spring-security-web": "6.2.4",
        "org.springframework:spring-webmvc": "6.1.8",
        "org.yaml:snakeyaml": "2.2",
    },
}
YEARS = (2023, 2024, 2025)
PER_YEAR = 50


def selected_cves():
    """Rank by membership in the dependency sample, then local OSV severity."""
    selected_packages = {(eco, name) for eco, pins in NEW_PINS.items() for name in pins}
    ranking = {}
    with gzip.open(OUT / "advisories.jsonl.gz", "rt", encoding="utf-8") as source:
        for line in source:
            advisory = json.loads(line)
            if not advisory["affected"]:
                continue
            package_match = any((eco, name) in selected_packages
                                for eco, name, *_ in advisory["affected"])
            priority = (package_match, advisory["score"] or 0)
            for alias in advisory["aliases"]:
                if alias.startswith(tuple(f"CVE-{year}-" for year in YEARS)):
                    ranking[alias] = max(ranking.get(alias, priority), priority)
    return ranking


def fetch_nvd(known):
    rank = selected_cves()
    for year in YEARS:
        url = f"https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz"
        response = S.get(url, timeout=(15, 120))
        response.raise_for_status()
        data = json.loads(gzip.decompress(response.content))
        candidates = []
        for item in data["vulnerabilities"]:
            cve = item["cve"]
            if cve["id"] in rank:
                record = nvd_record(cve)
                if record and record["rules"]:
                    candidates.append(record)
        candidates.sort(key=lambda r: (rank[r["id"]], r["published"], r["id"]), reverse=True)
        selected = candidates[:PER_YEAR]
        additions = {record["id"]: record for record in selected if record["id"] not in known}
        print(f"NVD {year}: {len(additions)} new matched CVEs", flush=True)
        known.update(additions)


def main():
    manifest_path = OUT / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    data_path = OUT / "enrichment.json.gz"
    with gzip.open(data_path, "rt", encoding="utf-8") as source:
        data = json.load(source)
    existing = {(row["eco"], row["name"]): row for row in data["roots"]}
    old_keys = set(existing)
    pending = {eco: {name: version for name, version in pins.items()
                     if (eco, name) not in existing} for eco, pins in NEW_PINS.items()}
    additions, errors = deps(pending)
    existing.update(((row["eco"], row["name"]), row) for row in additions)
    known = {row["id"]: row for row in data["nvd"]}
    fetch_nvd(known)
    addition_count = len(existing) - len(old_keys)
    if sum(map(len, pending.values())) == sum(map(len, NEW_PINS.values())):
        if addition_count < 18 or len(known) < manifest["nvd_records"] + 100:
            raise RuntimeError("Sample extension did not meet the minimum coverage")
    data = dict(roots=[existing[key] for key in sorted(existing)],
                nvd=[known[key] for key in sorted(known)])
    with gzip.open(data_path, "wt", encoding="utf-8") as output:
        json.dump(data, output, ensure_ascii=False, separators=(",", ":"))
    manifest.update(enriched_at=datetime.now(timezone.utc).isoformat(),
                    dependency_roots=len(existing), nvd_records=len(known),
                    nvd_feed_years=YEARS,
                    collection_errors=manifest["collection_errors"] + errors)
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"{len(existing)} dependency roots and {len(known)} NVD records", flush=True)


if __name__ == "__main__":
    main()
