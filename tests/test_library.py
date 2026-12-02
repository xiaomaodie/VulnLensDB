import io
import os
import re
import pytest
from backend.app import app
from backend.library import classify,parse_pins,QUERIES


def test_version_boundaries():
    span=[dict(introduced="3.2",end_type="fixed",endpoint="3.2.13")]
    assert classify("PyPI","3.2.9",set(),span)[0]=="命中"
    assert classify("PyPI","3.2.13",set(),span)[0]=="未命中"
    span=[dict(introduced="0",end_type="last_affected",endpoint="1.2.0")]
    assert classify("Go","v1.2.0",set(),span)[0]=="命中"
    assert classify("Maven","2.0-RC1",set(),span)[0]=="待核对"
    assert classify("Maven","2.0-RC1",{"2.0-RC1"},span)[0]=="命中"


@pytest.mark.skipif(not os.getenv("DB_PASSWORD"),reason="requires MySQL snapshot")
def test_library_end_to_end():
    c=app.test_client()
    assert "去重公告" in c.get("/library").get_data(as_text=True)
    page=c.get("/library/advisory/CVE-2021-44228").get_data(as_text=True)
    assert "log4j-core" in page and "NVD" in page
    nvd = c.get("/library/nvd/CVE-2021-44228").get_data(as_text=True)
    assert "versionEndExcluding" in nvd
    for key in QUERIES:assert c.get("/library/reports",query_string={"view":key}).status_code==200
    assert c.get("/library/sources").status_code==200
    assert c.get("/library?eco=Go&sort=score&page=2").status_code==200
    xml=b"<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>"
    response=c.post("/library/check",data={"upload":(io.BytesIO(xml),"pom.xml"),"format":"csv"})
    assert response.status_code==200 and "text/csv" in response.content_type and "命中" in response.get_data(as_text=True)
    assert c.post("/library/check",data={"pins":"foo>=3"}).status_code==400


def test_account_role_is_checked_on_the_server(monkeypatch):
    monkeypatch.setitem(app.config, "SECRET_KEY", "isolated-test-key")
    with app.test_client() as client:
        assert client.get("/account").status_code == 200
        assert client.post("/account", data={"op": "login"}).status_code == 400
        assert client.get("/account/data-audit").status_code == 403
        assert client.post("/library/check", data={"save": "yes"}).status_code == 403
        assert client.get("/help").status_code == 200


@pytest.mark.skipif(not os.getenv("DB_PASSWORD"), reason="requires MySQL snapshot")
def test_advisory_csv_matches_current_filters():
    with app.test_client() as client:
        response = client.get("/library", query_string=dict(q="CVE-2021-44228", eco="Maven", format="csv"))
    assert response.status_code == 200
    assert response.mimetype == "text/csv"
    assert "公告编号" in response.get_data(as_text=True)
    assert "log4j" in response.get_data(as_text=True).lower()


@pytest.mark.skipif(not os.getenv("DB_PASSWORD"), reason="requires MySQL snapshot")
@pytest.mark.parametrize("query,ecosystem", [
    ("jang", "PyPI"),            # Inside the package name django.
    ("cve-2021-4422", "Maven"),  # Incomplete, mixed-case advisory identifier.
    ("njectio", "PyPI"),         # Inside a title word, not a FULLTEXT token.
])
def test_search_matches_partial_terms(query, ecosystem):
    with app.test_client() as client:
        page = client.get("/library", query_string={"q": query, "eco": ecosystem})
    assert page.status_code == 200
    assert re.search(r"共 [1-9][0-9]* 条", page.get_data(as_text=True))


@pytest.mark.skipif(not os.getenv("DB_PASSWORD"), reason="requires MySQL snapshot")
def test_search_treats_sql_wildcards_as_literals():
    with app.test_client() as client:
        page = client.get("/library", query_string={"q": "%_%_!"})
    assert page.status_code == 200
    assert "共 0 条" in page.get_data(as_text=True)


@pytest.mark.skipif(not os.getenv("DB_PASSWORD"), reason="requires MySQL snapshot")
def test_package_home_and_version_check():
    from html.parser import HTMLParser

    class Links(HTMLParser):
        def __init__(self):
            super().__init__()
            self.packages = []

        def handle_starttag(self, tag, attrs):
            href = dict(attrs).get("href", "")
            if tag == "a" and href.startswith("/packages/"):
                self.packages.append(href)

    with app.test_client() as client:
        listing = client.get("/", query_string={"q": "pillow"}).get_data(as_text=True)
        links = Links()
        links.feed(listing)
        assert links.packages[0] == "/packages/PyPI/pillow"
        assert links.packages.count("/packages/PyPI/pillow") == 1
        assert "Python 图片处理库" in listing
        detail = client.get(links.packages[0]).get_data(as_text=True)
        assert 'id="releases"' in detail and "版本与漏洞" in detail
        check_page = client.get(links.packages[0], query_string={"version": "10.3.0"})
        assert check_page.status_code == 200
        assert re.search(r"10\.3\.0 有 [0-9]+ 个自身的已知安全问题", check_page.get_data(as_text=True))
        assert client.get(links.packages[0], query_string={"version": ">>"}).status_code == 400
        assert client.get("/library", query_string={"q": "44228"}).status_code == 200


@pytest.mark.skipif(not os.getenv("DB_PASSWORD"), reason="requires MySQL snapshot")
def test_package_versions_show_matching_release_counts():
    from backend.library import package_advisories, release_findings
    from backend.views import rows

    with app.test_client() as client:
        path = "/packages/PyPI/pillow"
        filtered = client.get(path, query_string={"show": "affected"}).get_data(as_text=True)
        assert "版本与漏洞" in filtered and "只看有已知问题的版本" in filtered
        assert "show=affected" in filtered and "/package-results/PyPI/pillow?" in filtered
        assert not re.search(r"<td>0 \u6761(?:</td>|<small)", filtered)
        selected = client.get(path, query_string={"version": "10.3.0"}).get_data(as_text=True)
        package_id = rows("SELECT id FROM lib_package WHERE ecosystem='PyPI' AND name='pillow'")[0]["id"]
        result = release_findings("PyPI", "10.3.0", package_advisories(package_id))
        assert sum(result["counts"].values()) == len(result["hits"]) > 0
        assert f"10.3.0 有 {len(result['hits'])} 个自身的已知安全问题" in selected
        assert "修复这个问题的版本" in selected


@pytest.mark.skipif(not os.getenv("DB_PASSWORD"), reason="requires MySQL snapshot")
def test_advisory_shows_actionable_fix_and_version_result():
    with app.test_client() as client:
        url = "/library/advisory/GHSA-5x8w-8jj5-q52h"
        affected = client.get(url, query_string={"version": "12.3.0"})
        fixed = client.get(url, query_string={"version": "13.0.0"})
    assert affected.status_code == fixed.status_code == 200
    page = affected.get_data(as_text=True)
    assert "Pillow 处理 FlashPix 图片时可能执行恶意代码" in page
    assert "pillow 12.3.0 受这条漏洞影响" in page and "13.0.0" in page
    assert "<summary>原始公告与数据来源</summary>" in page
    assert "pillow 13.0.0 未被这条公告列为受影响版本" in fixed.get_data(as_text=True)

@pytest.mark.skipif(not os.getenv("DB_PASSWORD"), reason="requires MySQL snapshot")
def test_package_version_uses_separate_results_page():
    with app.test_client() as client:
        detail = client.get("/packages/PyPI/pillow").get_data(as_text=True)
        assert 'action="/package-results/PyPI/pillow"' in detail
        assert 'id="version-result"' not in detail
        result = client.get("/package-results/PyPI/pillow",
                            query_string={"version": "12.3.0", "show": "affected", "page": 2})
        assert result.status_code == 200
        body = result.get_data(as_text=True)
        assert "12.3.0 有" in body and "修复这个问题的版本" in body
        assert 'href="/packages/PyPI/pillow?show=affected&amp;page=2#versions"' in body
        assert 'id="versions"' not in body


@pytest.mark.skipif(not os.getenv("DB_PASSWORD"), reason="requires MySQL snapshot")
def test_member_history_and_admin_audit(monkeypatch):
    import secrets
    from backend.catalog import connect

    monkeypatch.setitem(app.config, "SECRET_KEY", "isolated-test-key")
    names = ["test-" + secrets.token_hex(8) for _ in range(2)]
    password = "temporary-fixture-password"
    try:
        with app.test_client() as client:
            client.get("/account")
            with client.session_transaction() as state:
                nonce = state["_token"]
            registered = client.post("/account", data=dict(op="register", username=names[0],
                                     password=password, _token=nonce), follow_redirects=True)
            assert "注册用户" in registered.get_data(as_text=True)
            assert client.get("/account/data-audit").status_code == 403
            with client.session_transaction() as state:
                nonce = state["_token"]
            saved = client.post("/library/check", data=dict(pins="django==3.2.9",
                                save="yes", _token=nonce))
            assert saved.status_code == 200
            assert "已保存到" in saved.get_data(as_text=True)

        from werkzeug.security import generate_password_hash
        with connect() as db, db.cursor() as cursor:
            cursor.execute("INSERT INTO course_account(username,password_hash,role) VALUES (%s,%s,'admin')",
                           (names[1], generate_password_hash(password)))
            db.commit()
        with app.test_client() as client:
            client.get("/account")
            with client.session_transaction() as state:
                nonce = state["_token"]
            assert client.post("/account", data=dict(op="login", username=names[1],
                               password=password, _token=nonce)).status_code == 302
            audit = client.get("/account/data-audit")
            assert audit.status_code == 200 and "快照指纹" in audit.get_data(as_text=True)
    finally:
        with connect() as db, db.cursor() as cursor:
            cursor.execute("DELETE s FROM course_scan s JOIN course_account a ON a.id=s.account_id "
                           "WHERE a.username IN (%s,%s)", names)
            cursor.execute("DELETE FROM course_account WHERE username IN (%s,%s)", names)
            db.commit()


@pytest.mark.skipif(not os.getenv("DB_PASSWORD"), reason="requires MySQL snapshot")
def test_dependency_search_opens_a_sample():
    with app.test_client() as client:
        source = client.get("/library/sources?q=requests&version=2.31.0").get_data(as_text=True)
        assert "/package-results/PyPI/requests?version=2.31.0#dependency-results" in source
        result = client.get("/package-results/PyPI/requests?version=2.31.0").get_data(as_text=True)
        assert "依赖里有哪些安全问题" in result and "urllib3" in result
        assert "已检查" in result
