# netcheck-ics 工控网配置巡检工具

完全离线、只读、面向工控运维小白的网络配置巡检与安全基线分析工具。
ICS = Industrial Control System（工业控制系统）。

## 已确认需求
1. 定位：离线只读巡检 + 基线整改，向导式 UI；不做全网拓扑、扫描发现、自动下发修复。
2. 单机解析华为/H3C/思科：接口/VLAN/IP/路由/BGP/OSPF/VRRP/ACL/管理服务，证据行号；
   结论三态「不通过 / 通过 / 无法判断」，未知不默认通过，采集不完整不得判通过。
3. 多站标准化比对：一条线多站批量导入，与黄金模板比对，标少链路
   （如标准四条只有三条）、多余非标准配置、参数漂移；
   分清全站一致项（模板）与各站变量（站名/IP/对端，不判偏离）。模板可编辑。
4. 安全基线三层（通用/厂商/工控增强）15 项：Telnet、SSH 版本与源限制、SNMP v3、
   Syslog、审计、密码复杂度/过期/锁定、超时、三权分立、默认弱口令、NTP、Banner、HTTP。
   整改命令带防锁死顺序与回滚，悬停显示警告。工具本身不执行整改。
5. 采集双入口：文件导入（UTF-8/GB18030）+ SSH 逐台只读采集
   （display/show 命令白名单，凭据不落盘，不扫网段，不自动降级 Telnet）。
6. 报告：HTML（可打印为 PDF）+ CSV 整改清单（Excel 可打开），默认脱敏可选。
7. 数据安全：完全离线不联网；报告脱敏 IP/口令；导出前提醒；日志不记原文与密码。
8. 跨平台：Windows 便携优先，预留麒麟/统信等信创；字体回退链，桌面目录自动探测；
   ttkbootstrap/paramiko 为可选依赖，缺失自动降级，核心零第三方依赖。

## 运行
```bash
python3 main.py                      # GUI
python3 main.py --cli samples/*.txt  # 命令行 JSON
pip install -r requirements.txt      # 可选：主题 + SSH 采集
```
离线工控机：把整个目录拷过去，Python 3.9+ 即可运行核心功能，无需联网装包；
Windows 可用 PyInstaller 打包单 exe（后续）。

## 结构
- `netcheck/models.py` 五态数据语义（KNOWN/UNCONFIGURED/UNKNOWN/NOT_APPLICABLE/PARSE_ERROR）、统一 CheckResult、问题指纹与复检四类
- `netcheck/parser.py` 三厂商解析（证据行号，接口 description/shutdown/VLAN 与邻居采集状态输出五态）
- `netcheck/baseline.py` 三层基线 + 整改/回滚/警告
- `netcheck/compare.py` 多站黄金模板比对
- `netcheck/collector.py` SSH 只读采集（白名单）
- `netcheck/report.py` HTML/CSV 报告与脱敏
- `netcheck/gui.py` 向导 GUI（后台线程、原文定位、复检对比）
- `samples/` 多站示例（A 标准四链路 / B 三链路+Telnet / C VLAN 漂移）与模板
- `tests/` 自动化测试；`docs/操作手册.md` 图文手册

## 数据安全说明
配置含 IP/拓扑/账号信息，属敏感数据：本工具不联网、不上传、不保存凭据；
报告默认脱敏，取消脱敏导出时请按内部保密要求保管。

## P0 改进（ChatGPT+Gemini 深聊后）
1. **数据语义五态**：未知/解析失败绝不判通过；基线统一 CheckResult（规则ID+五态证据），采集不完整降为无法判断。
2. **复检四类**：问题指纹=规则+站+对象（不含行号）；已解决须正向 PASS 证据，消失无证据/站未复检→无法比较；GUI 横幅显示四数。
3. **SSH 安全**：主机密钥不静默信任（known_hosts 清单 `~/.netcheck-ics-known-hosts.json` + 指纹人工确认，默认拒绝未知/变更）；危险词黑名单拦截；连接/命令超时。
4. **脱敏残留扫描**：导出前二次扫描最终文本，高危凭据（私钥/明文口令/PSK/SNMP团体字/Token）阻断导出，IP/MAC/序列号警告级。
5. **高亮性能**：点问题行只清上一高亮区间，不全篇清除。
