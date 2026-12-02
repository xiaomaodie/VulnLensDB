# VulnLensDB

数据库系统课程项目。系统用 MySQL 8 整合 PyPI、Maven 和 Go 的 OSV 公告、NVD CVE 样本与 deps.dev 发行记录和依赖图。网页提供软件包搜索、逐版本漏洞查询、公告检索和 CSV 导出、依赖清单检查、统计，以及普通用户和管理员角色。

## 打开和运行

继续使用仓库已有的 GitHub Codespace。已有环境同步更新后，在云端终端运行：

```bash
git pull --ff-only
python -m pip install -r requirements.txt
bash .devcontainer/start.sh
```

在 **端口** 面板打开启动脚本提示的端口。默认是 5000，当前答辩演示使用同一环境的 5001。已有旧进程占用端口时，先停止旧应用进程，再启动新版。数据库连通检查位于 `/health/db`。使用完毕后可在 GitHub Codespaces 停止环境以节省额度。

## 答辩演示

1. 首页搜 **pillow**，选择 PyPI 的 Pillow。按页面提示筛选有安全问题的版本，点 **12.3.0** 查看公告、严重程度及已记录的修复版本。
2. 从「浏览公告」搜 `CVE-2021-44228`，查看 OSV 版本区间与 NVD 的产品配置，沿来源链接复核。
3. 在「检查项目依赖」上传 UTF-8 的 `requirements.txt` 或固定版本的直接依赖 `pom.xml`，检查后导出 CSV。
4. 在「统计查询」打开 Q6 下游依赖影响面和 Q9 Scorecard 分层，展开实际 SQL。

## 数据和验收

固定快照保存在 `data/library/`，包含 19,447 条去重公告、6,830 个软件包及 39,545 段区间。NVD 包含 216 条 CVE，依赖图取自 56 个根版本，包含 553 条依赖关系。`python -m tools.expand_library` 可在采集快照上重放定向扩充。版本列表来自 deps.dev 或 OSV 版本证据，具体来源显示在页面。结果覆盖本批数据。

`python -m backend.library_db` 加载固定快照。相同快照会跳过重复导入。`python -m tools.collect_library` 可重新采集。`python -m pytest -q` 在云端运行测试。`python -m tools.verify_library` 重跑全量真实关联索引实验。`python -m tools.benchmark build/benchmark.json` 重跑独立的百万行合成实验。

## 生成课程提交材料

在 GitHub Actions 的 [Verify course submission](https://github.com/xiaomaodie/VulnLensDB/actions/workflows/course-check.yml) 中打开目标提交最近一次通过的运行，下载 `VulnLensDB-submission`。产物包含从同一提交和真实快照生成的 Word、PPT、PDF 和源码 ZIP。报告封面、人工复核、联系方式、签字和个人贡献须按实际填写。下面的仓库内文件是先前的演示版本。

## 历史提交材料

- [课程报告 Word](submission/VulnLensDB-report.docx) · [PDF](submission/VulnLensDB-report.pdf)
- [答辩演示 PowerPoint](submission/VulnLensDB-defense.pptx) · [PDF](submission/VulnLensDB-defense.pdf)
- [全量真实数据的索引实验](submission/library-evidence.json) · [百万行合成实验](submission/benchmark.json)
- [扩展版实现说明](docs/implementation.md)

报告保留了姓名、学号、组号和个人贡献栏。请在交课程平台前据实填写。

## 登录与权限

游客可直接查询，并导出最多 100 条公告。普通用户可在「登录」注册，并选择保存自己的检查摘要。登录后公告导出上限为 1,000 条。管理员另可核验数据批次，注册接口只能创建普通用户。

在已初始化数据库的云端终端创建答辩测试账号，密码由终端交互输入：

```bash
python -m backend.accounts course-admin
python -m backend.accounts course-member --role member
```

启动脚本自动生成独立的会话密钥。如用自定义服务启动，运行 `bash deploy/session-key.sh`，或通过秘密管理提供 `VULNLENS_SECRET_KEY`。登录应通过 HTTPS 使用。本机纯 HTTP 调试才使用 `VULNLENS_INSECURE_HTTP=1`。

## 目录与维护

- `backend/` Flask 路由、模板和数据导入。
- `sql/` MySQL 建表及完整性约束。
- `tools/` 数据采集和索引实验。
- `tests/` 单元和集成测试。
- `deploy/` 授权、备份、会话密钥初始化。
- `data/library/` 固定采集快照。

课程环境的导入账号用于重放快照。正式部署先用单独的维护账号执行导入，然后按 `deploy/grants.sql` 设置 Web 账号并通过环境变量传入连接配置。取证或更新前运行 `bash deploy/backup.sh` 备份，备份文件含登录相关资料时应保存在受控位置。建议每日备份，并在隔离的数据库演练恢复。
