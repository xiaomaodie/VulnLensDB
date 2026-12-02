"""Capture course evidence against the running application and imported MySQL snapshot."""
import html
import json
from pathlib import Path
import statistics
import time
import urllib.request

from playwright.sync_api import sync_playwright

BUILD = Path("build")
BASE = "http://127.0.0.1:5001"
SCREENS = {
    "home": "/",
    "search": "/?q=pillow",
    "version": "/package-results/PyPI/pillow?version=12.3.0",
    "compare": "/library/advisory/CVE-2021-44228",
    "nvd": "/library/nvd/CVE-2021-44228",
    "advanced": "/library?q=log4j&eco=Maven&level=CRITICAL&sort=score",
    "deps": "/package-results/PyPI/requests?version=2.31.0#dependency-results",
    "check": "/library/check",
    "severity": "/library/reports?view=severity&minimum=0",
    "coverage": "/library/reports?view=coverage",
    "downstream": "/library/reports?view=downstream",
    "timeline": "/library/reports?view=timeline&eco=PyPI&name=django",
    "stats": "/library/reports?view=scorecard",
    "help": "/help",
    "account": "/account",
}


def capture(page, name, path):
    response = page.goto(BASE + path, wait_until="networkidle")
    if not response.ok:
        raise RuntimeError(f"{path}: HTTP {response.status}")
    page.screenshot(path=BUILD / "screens" / f"{name}.png")


def table_evidence(page, evidence):
    counts = "".join(f"<tr><td>SELECT COUNT(*) FROM {html.escape(table)}</td><td>{number:,}</td></tr>"
                     for table, number in evidence["counts"].items())
    page.set_content("<style>body{font:22px monospace;padding:28px}td{padding:5px 14px}</style>"
                     f"<h1>MySQL COUNT(*)</h1><table>{counts}</table>")
    page.screenshot(path=BUILD / "screens/counts.png")
    plans = "\n\n".join(f"{key.upper()}\n{evidence[key]['plan']}" for key in ("before", "after"))
    page.set_content("<style>body{font:20px monospace;padding:24px}pre{white-space:pre-wrap}</style>"
                     f"<h1>EXPLAIN ANALYZE</h1><pre>{html.escape(plans)}</pre>")
    page.screenshot(path=BUILD / "screens/explain.png")


def timings():
    result = {}
    for name in ("search", "advanced", "stats"):
        url = BASE + SCREENS[name]
        samples = []
        for _ in range(21):
            start = time.perf_counter()
            with urllib.request.urlopen(url, timeout=10) as response:
                response.read()
            samples.append(round((time.perf_counter() - start) * 1000, 3))
        result[name] = {"path": SCREENS[name], "samples_ms": samples[1:],
                        "mean_ms": round(statistics.mean(samples[1:]), 3),
                        "p95_ms": sorted(samples[1:])[18]}
    return result


def main():
    (BUILD / "screens").mkdir(parents=True, exist_ok=True)
    for attempt in range(30):
        try:
            with urllib.request.urlopen(BASE + "/health/db", timeout=4) as response:
                health = json.load(response)
            break
        except OSError:
            if attempt == 29:
                raise
            time.sleep(1)
    evidence = json.loads((BUILD / "library-evidence.json").read_text())
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page(viewport={"width": 1366, "height": 900})
        for name, path in SCREENS.items():
            capture(page, name, path)
        page.goto(BASE + SCREENS["check"])
        page.get_by_role("button", name="检查版本", exact=True).click()
        page.get_by_role("heading", name="检查明细").scroll_into_view_if_needed()
        page.screenshot(path=BUILD / "screens/check-result.png")
        table_evidence(page, evidence)
        browser.close()
    (BUILD / "http-metrics.json").write_text(
        json.dumps({"mysql": health["version"], "routes": timings()}, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
