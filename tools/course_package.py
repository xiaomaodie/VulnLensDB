"""Build the Word report and populate the submission bundle from this checkout."""
import json
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET
from zipfile import ZipFile, ZIP_DEFLATED

from docx import Document
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

BUILD = Path("build")
OUT = BUILD / "course"


def reference():
    with (BUILD / "reference.docx").open("wb") as output:
        subprocess.run(["pandoc", "--print-default-data-file=reference.docx"], stdout=output, check=True)
    doc = Document(BUILD / "reference.docx")
    for section in doc.sections:
        section.page_width = Cm(21)
        section.page_height = Cm(29.7)
    for name in ("Normal", "Body Text", "First Paragraph"):
        style = doc.styles[name]
        style.font.name = "SimSun"
        style.font.size = Pt(12)
        style.element.get_or_add_rPr().rFonts.set(qn("w:eastAsia"), "SimSun")
        style.paragraph_format.line_spacing = 1.5
    for name in ("Title", "Subtitle", *(f"Heading {index}" for index in range(1, 10))):
        style = doc.styles[name]
        style.font.color.rgb = RGBColor.from_string("111111")
        style.font.name = "SimSun"
        style.element.get_or_add_rPr().rFonts.set(qn("w:eastAsia"), "SimSun")
    doc.save(BUILD / "reference.docx")


def evidence_markdown():
    evidence = json.loads((BUILD / "library-evidence.json").read_text())
    metrics = json.loads((BUILD / "http-metrics.json").read_text())
    database = json.loads((BUILD / "database-check.json").read_text())
    tests = ET.parse(BUILD / "tests.xml").findall(".//testcase")
    lines = [
        f"MySQL 实测版本为 {metrics['mysql']}。关键词检索在本次独立 CI 环境的平均服务响应耗时为 "
        f"{metrics['routes']['search']['mean_ms']} ms。下面的响应计时包含 Flask、MySQL 和本机 HTTP 往返。",
        "",
        "| 页面 | 样本次数 | 平均响应（ms） | P95（ms） |",
        "|---|---:|---:|---:|",
    ]
    for name, item in metrics["routes"].items():
        lines.append(f"| {name} | {len(item['samples_ms'])} | {item['mean_ms']} | {item['p95_ms']} |")
    lines += ["", f"本次数据库连接的事务隔离级别为 {database['connection']['isolation']}。"
              f"一致性备份完成，文件大小 {database['backup_bytes']:,} 字节，校验了 mysqldump 完成标记。"
              "结构与约束核验见 database-check.json。",
              "", "## 运行结果与执行计划", "",
              f"真实索引实验包含 {evidence['full_rows']:,} 条全量关联记录，前后返回同样的 {evidence['matched']} 行。"
              f"七次查询的中位数从 {evidence['before']['median_ms']} ms 变为 {evidence['after']['median_ms']} ms。",
              "", "![图 3-1　真实关联索引实验执行计划](build/screens/explain.png){ width=94% }",
              "", "![图 4-1　逐表 COUNT(*) 结果](build/screens/counts.png){ width=94% }",
              "", "| 功能测试 | 执行结果 |", "|---|---|"]
    for case in tests:
        status = "跳过" if case.find("skipped") is not None else "通过"
        if case.find("failure") is not None or case.find("error") is not None:
            status = "失败"
        lines.append(f"| `{case.attrib['name'].replace('|', ' ')}` | {status} |")
    return "\n".join(lines)


def snapshot_values(source):
    evidence = json.loads((BUILD / "library-evidence.json").read_text(encoding="utf-8"))
    manifest = json.loads(Path("data/library/manifest.json").read_text(encoding="utf-8"))
    for table, total in evidence["counts"].items():
        source = source.replace("{{COUNT:" + table + "}}", f"{total:,}")
    return source.replace("{{SCORED_PROJECTS}}", str(evidence["scored_projects"])).replace(
        "{{ENRICHED_AT}}", (manifest.get("enriched_at") or manifest["collected"])[:10]
    )


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    reference()
    source = snapshot_values(Path("submission/course-report.md").read_text(encoding="utf-8"))
    metrics = json.loads((BUILD / "http-metrics.json").read_text())
    source = source.replace("<!-- SEARCH_MEAN -->", str(metrics["routes"]["search"]["mean_ms"]))
    source = source.replace("<!-- RUN_EVIDENCE -->", evidence_markdown())
    (BUILD / "course-report.md").write_text(source, encoding="utf-8")
    subprocess.run(["pandoc", "--reference-doc=build/reference.docx",
                    "build/course-report.md", "-o", str(OUT / "VulnLensDB-report.docx")], check=True)
    defense = snapshot_values(Path("submission/course-defense.md").read_text(encoding="utf-8"))
    (BUILD / "course-defense.md").write_text(defense, encoding="utf-8")
    subprocess.run(["pandoc", "build/course-defense.md", "-o", str(OUT / "VulnLensDB-defense.pptx")], check=True)


def bundle():
    paths = subprocess.check_output(["git", "ls-files", "-z"]).decode().split("\0")
    retired = {"VulnLensDB-report.docx", "VulnLensDB-defense.pptx",
               "VulnLensDB-report.pdf", "VulnLensDB-defense.pdf"}
    with ZipFile(OUT / "VulnLensDB-source.zip", "w", ZIP_DEFLATED) as archive:
        for path in filter(None, paths):
            if path.startswith("submission/") and Path(path).name in retired:
                continue
            archive.write(path, f"VulnLensDB/{path}")
        for path in OUT.iterdir():
            if path.name != "VulnLensDB-source.zip":
                archive.write(path, f"VulnLensDB/submission/{path.name}")
        for path in (BUILD / "library-evidence.json", BUILD / "http-metrics.json", BUILD / "tests.xml", BUILD / "database-check.json"):
            archive.write(path, f"VulnLensDB/submission/evidence/{path.name}")
        for path in (BUILD / "screens").glob("*.png"):
            archive.write(path, f"VulnLensDB/submission/evidence/screens/{path.name}")


if __name__ == "__main__":
    import sys
    (bundle if sys.argv[1:] == ["bundle"] else main)()
