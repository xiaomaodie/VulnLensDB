"""Record an interaction with the course snapshot in Chromium."""
import html
import json
import os
from pathlib import Path
import time
from urllib.request import urlopen

from playwright.sync_api import sync_playwright

BASE = "http://127.0.0.1:5001"
BUILD = Path("build")
PREFLIGHT = os.getenv("DEMO_PREFLIGHT") == "1"
CAPTION = """
() => {
  document.querySelector('#recording-caption')?.remove();
  const style = document.createElement('style');
  style.textContent = 'html{scroll-padding:82px 0 126px}body{padding-bottom:108px}';
  const panel = document.createElement('div');
  panel.id = 'recording-caption';
  panel.style.cssText = 'position:fixed;z-index:99999;inset:auto 0 0;min-height:105px;'
    + 'background:#10282f;color:white;padding:13px 48px 16px;pointer-events:none;'
    + 'border-top:3px solid #72d2b4;font-family:"Noto Sans CJK SC",sans-serif;text-align:center;';
  const chapter = document.createElement('div');
  chapter.style.cssText = 'color:#9ee4d0;font-size:17px;font-weight:700;letter-spacing:1.5px';
  const caption = document.createElement('div');
  caption.style.cssText = 'color:#fff;font-size:29px;line-height:1.35;font-weight:600;margin-top:4px';
  panel.append(chapter, caption);
  document.body.append(style, panel);
  const pointer = document.createElement('div');
  pointer.style.cssText = 'position:fixed;width:20px;height:20px;border:2px solid white;'
    + 'background:#168677;border-radius:50%;transform:translate(-50%,-50%);pointer-events:none;'
    + 'box-shadow:0 0 0 2px #124d4b;z-index:100000;display:none';
  panel.append(pointer);
  document.addEventListener('pointermove', event => {
    Object.assign(pointer.style, {display:'block',left:event.clientX+'px',top:event.clientY+'px'});
  });
  document.addEventListener('pointerdown', () => pointer.animate(
    [{scale:'1'},{scale:'2',opacity:0.35},{scale:'1',opacity:1}], {duration:430}));
  const [label, text] = JSON.parse(sessionStorage.getItem('recording-subtitle') || '["",""]');
  chapter.textContent = label;
  caption.textContent = text;
}
"""


def change_caption(page, chapter, text):
    page.evaluate("""([chapter, text]) => {
      sessionStorage.setItem('recording-subtitle', JSON.stringify([chapter, text]));
      const panel = document.querySelector('#recording-caption');
      panel.children[0].textContent = chapter;
      panel.children[1].textContent = text;
    }""", [chapter, text])


def cue(page, chapter, text, seconds=6):
    change_caption(page, chapter, text)
    if not PREFLIGHT:
        page.wait_for_timeout(seconds * 1000)


def click(page, locator):
    locator.scroll_into_view_if_needed()
    bounds = locator.bounding_box()
    page.mouse.move(bounds["x"] + bounds["width"] / 2,
                    bounds["y"] + bounds["height"] / 2, steps=12)
    page.wait_for_timeout(220)
    locator.click()


def reveal(locator):
    locator.evaluate("(node) => node.scrollIntoView({block:'start', behavior:'smooth'})")


def open_path(page, path):
    response = page.goto(BASE + path)
    if not response or not response.ok:
        raise RuntimeError(f"Could not open {path}")


def show_index_experiment(page, summary):
    before = summary["before"]["median_ms"]
    after = summary["after"]["median_ms"]
    query = html.escape(summary["query"])
    page.set_content(f"""<!doctype html><html lang="zh-CN"><meta charset="UTF-8">
    <style>
    *{{box-sizing:border-box}}body{{margin:0;background:#eef4f2;color:#152b34;
      font-family:'Noto Sans CJK SC',sans-serif}}
    main{{width:1120px;margin:56px auto}}h1{{font-size:46px;margin:0 0 8px}}
    p{{font-size:23px}}.row{{display:flex;gap:22px;margin:26px 0}}
    section{{flex:1;background:white;padding:25px;border:1px solid #c2d6d3;border-radius:14px}}
    strong{{display:block;font-size:47px;color:#0b6358}}pre{{white-space:pre-wrap;
      background:#142e35;color:white;padding:21px;font-size:22px;border-radius:12px}}
    </style><main><h1>MySQL 联合索引实验</h1>
    <p>真实快照 · {summary['full_rows']:,} 条公告与软件包关联 · 结果均为 {summary['matched']} 行</p>
    <div class="row"><section>建索引前<strong>{before:.3f} ms</strong>全表扫描后排序</section>
    <section>建索引后<strong>{after:.3f} ms</strong>覆盖索引定位</section></div>
    <pre>{query}</pre>
    <p>索引列为 <code>(package_id, advisory_id)</code>，每组执行七次并取中位数。</p>
    </main></html>""")
    page.evaluate(CAPTION)


def record(page, summary):
    open_path(page, "/")
    chapter = "VULNLENSDB · 数据库系统课程演示"
    cue(page, chapter, "输入软件包和版本，查看已知漏洞、修复版本以及依赖风险。", 5)
    cue(page, chapter, "站内融合 OSV、NVD 和 deps.dev，当前收录 6,830 个软件包。", 5)

    chapter = "查软件包版本"
    change_caption(page, chapter, "从首页搜索 Pillow，输入实际使用的版本 12.3.0。")
    page.locator("#q").press_sequentially("pillow", delay=140)
    page.locator("#package-version").press_sequentially("12.3.0", delay=135)
    page.wait_for_timeout(900)
    click(page, page.get_by_role("button", name="搜索软件包"))
    result = page.locator('a[href^="/package-results/PyPI/pillow?"]')
    result.wait_for()
    page.wait_for_timeout(1600)
    click(page, result)
    page.get_by_role("heading", name="修复建议").wait_for()
    cue(page, chapter, "结果页给出升级建议，并说明升级后可以解决多少个已知问题。", 7)
    reveal(page.locator("#version-result > h2").first)
    cue(page, chapter, "向下看每条公告的严重程度以及该问题的修复版本。", 6)

    chapter = "查软件包依赖"
    open_path(page, "/library/sources")
    change_caption(page, chapter, "搜索已收录依赖关系的版本，这里以 pandas 2.2.2 为例。")
    page.locator("#dep-q").press_sequentially("pandas", delay=120)
    click(page, page.get_by_role("button", name="搜索依赖"))
    page.get_by_role("link", name="查看依赖安全结果").wait_for()
    page.wait_for_timeout(1900)
    click(page, page.get_by_role("link", name="查看依赖安全结果"))
    heading = page.get_by_role("heading", name="依赖里有哪些安全问题？")
    reveal(heading)
    cue(page, chapter, "系统找出该版本实际解析到的依赖，并逐个比对本站收录的漏洞公告。", 6)
    details = page.locator("#dependency-results details summary").first
    if details.count():
        click(page, details)
    cue(page, chapter, "本例检查了 4 个依赖版本。展开即可查看具体版本及直接或间接依赖。", 6)

    chapter = "检查项目依赖清单"
    open_path(page, "/library/check")
    cue(page, chapter, "有自己的项目时，可以粘贴固定版本清单，或上传 requirements.txt、pom.xml。", 6)
    click(page, page.get_by_role("button", name="检查版本", exact=True))
    page.get_by_role("heading", name="检查明细").wait_for()
    cue(page, chapter, "系统会按组件给出修复建议，并列出版本、公告和修复端点。", 5)
    reveal(page.get_by_role("heading", name="检查明细"))
    cue(page, chapter, "结果支持通过页面上的「导出 CSV」下载。", 5)

    chapter = "核对同一漏洞的来源"
    open_path(page, "/library")
    change_caption(page, chapter, "在公告目录搜索 CVE-2021-44228，核对 Log4j 的来源证据。")
    page.locator("#q").press_sequentially("CVE-2021-44228", delay=90)
    click(page, page.get_by_role("button", name="检索", exact=True))
    page.locator('article h3 a').first.wait_for()
    page.wait_for_timeout(1500)
    result = page.locator('article h3 a[href="/library/advisory/GHSA-jfh8-c2jp-5v3q"]')
    if result.count() == 1:
        click(page, result)
    else:
        open_path(page, "/library/advisory/CVE-2021-44228")
    cue(page, chapter, "OSV 公告给出受影响的软件包版本及修复版本。", 5)
    nvd = page.locator('a[href="/library/nvd/CVE-2021-44228"]')
    reveal(nvd)
    cue(page, chapter, "NVD 产品记录用于核对厂商、产品以及对应的版本条件。", 5)
    click(page, nvd)
    cue(page, chapter, "两类记录通过 CVE 编号关联，页面保留原始来源链接。", 5)

    chapter = "展示数据库查询与优化"
    open_path(page, "/library/reports?view=severity&minimum=0")
    cue(page, chapter, "图表由 MySQL 按软件生态实时汇总。", 5)
    click(page, page.get_by_text("查看统计 SQL", exact=True))
    reveal(page.get_by_text("查看统计 SQL", exact=True))
    cue(page, chapter, "展开可查看执行的 SQL，包括多表连接、分组聚合和 HAVING。", 6)
    show_index_experiment(page, summary)
    cue(page, chapter, "在真实快照上比较同一查询建索引前后的执行计划和耗时。", 7)
    cue(page, chapter, "加上联合索引后，查询转为覆盖索引定位，返回的 162 行完全一致。", 7)
    open_path(page, "/")
    cue(page, "VULNLENSDB", "从软件包、依赖和漏洞证据出发，帮助判断当前版本是否需要升级。", 5)


def main():
    for attempt in range(30):
        try:
            with urlopen(BASE + "/health/db", timeout=3):
                break
        except OSError:
            if attempt == 29:
                raise
            time.sleep(1)
    summary = json.loads((BUILD / "library-evidence.json").read_text())
    size = {"width": 1600, "height": 900}
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        options = {} if PREFLIGHT else dict(record_video_size=size, record_video_dir=BUILD / "recording")
        context = browser.new_context(viewport=size, **options)
        context.set_default_timeout(10000)
        context.add_init_script("document.addEventListener('DOMContentLoaded', " + CAPTION + ");")
        page = context.new_page()
        try:
            record(page, summary)
        finally:
            context.close()
            browser.close()


if __name__ == "__main__":
    main()
