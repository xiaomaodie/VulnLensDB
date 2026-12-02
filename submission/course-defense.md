---
title: VulnLensDB 开源依赖漏洞数据库
subtitle: 数据库系统课程答辩
---

# 要解决的问题

- 已知漏洞的影响范围分散在公告、产品配置及依赖图里。
- 将 OSV、NVD 和 deps.dev 数据导入 MySQL。
- 查看实际版本、修复端点与依赖风险。

# 数据模型与覆盖

![](build/screens/schema.png){ width=90% }

# 从软件包到修复建议

![](build/screens/version.png){ width=90% }

# 软件包的依赖里有哪些问题

![](build/screens/deps.png){ width=90% }

# 同一 CVE 的多源证据

![](build/screens/compare.png){ width=90% }

# 全量真实关系的索引实验

- 将本批全部 24,633 条公告包关联复制到临时表。
- 对比建立联合索引前后的计划与查询中位数，校验结果一致。
- 图和当次测量值见报告及原始 JSON。

# 统计与覆盖范围

![](build/screens/stats.png){ width=90% }

# 答辩演示顺序

1. 首页搜索 Pillow，查 12.3.0。
2. 搜 requests 2.31.0，查看依赖风险。
3. 在公告目录查看 CVE-2021-44228。
4. 打开统计页验证 SQL，演示普通用户与管理员权限。

# 当前覆盖与后续工作

- {{COUNT:lib_package}} 个软件包，19,447 条去重公告。
- 39,545 段区间，{{COUNT:lib_nvd}} 条 NVD 样本，{{COUNT:lib_profile}} 个依赖根版本。
- 保留采集和测试证据，后续扩大依赖图样本。
