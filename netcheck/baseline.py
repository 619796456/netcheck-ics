"""安全基线三层检查：通用 / 厂商 / 工控增强。
结论三态：pass 通过 / fail 不通过 / unknown 无法判断（未知不默认通过）。
采集不完整时，通过项降为无法判断。
每项带证据行号、整改命令、防锁死顺序与回滚。
"""
import re

from .models import CheckResult, FieldState

# name, layer, remediation(huawei/cisco), rollback, warning
ITEMS = [
    ("Telnet 关闭", "通用", "①先开 SSH 并新开窗口验证能登录 ②备份配置 ③华为: undo telnet server enable；思科: line vty 0 4 / transport input ssh", "华为: telnet server enable；思科: transport input telnet", "⚠ 先验证 SSH 再关 Telnet，否则可能锁死远程登录"),
    ("SSH 版本 v2", "通用", "华为: stelnet server enable + ssh user ... service-type stelnet；思科: ip ssh version 2", "思科: no ip ssh version", ""),
    ("SSH 源地址限制", "工控增强", "①先把自己当前 IP 加入 ACL 白名单 ②华为: ssh server acl 2000；思科: access-class 10 in", "华为: undo ssh server acl；思科: no access-class 10 in", "⚠ 白名单漏自己 IP 会把自己锁在外面"),
    ("SNMP v3（禁用 v1/v2c）", "通用", "华为: snmp-agent group v3 ... / undo snmp-agent community；思科: snmp-server group ... v3 priv / no snmp-server community", "按备份恢复 community（不建议）", ""),
    ("Syslog 日志服务器", "厂商", "华为: info-center loghost <日志服务器IP>；思科: logging host <IP>", "华为: undo info-center loghost", ""),
    ("操作审计", "厂商", "华为: command-privilege / aaa accounting；思科: aaa accounting commands", "按备份恢复 AAA 配置", ""),
    ("密码复杂度策略", "通用", "华为: password-control complexity ...；思科: aaa common-criteria policy", "华为: undo password-control complexity", ""),
    ("密码过期策略", "通用", "华为: password-control aging 90；思科: 按 AAA 策略设置", "华为: undo password-control aging", "⚠ 改前确认账号密码，避免过期锁死"),
    ("登录失败锁定", "通用", "华为: password-control lockout 5；思科: login block-for / aaa lockout", "华为: undo password-control lockout", ""),
    ("登录超时退出(≤10分钟)", "通用", "华为: user-interface vty 0 4 / idle-timeout 5；思科: line vty / exec-timeout 5 0", "idle-timeout 0（不建议）", ""),
    ("三权分立账户", "工控增强", "建 sysadmin(管理)/auditor(审计)/operator(操作) 三类账户，权限分离", "删除新建账户前先确认有可用管理账户", "⚠ 删旧账户前先验证新账户能登录"),
    ("无默认弱口令账户", "通用", "禁用/改名 admin、root 等默认账户，改强口令", "按备份恢复", "⚠ 先建新管理账户并验证，再禁用默认账户"),
    ("NTP 时间同步", "厂商", "华为: ntp-service unicast-server <IP>；思科: ntp server <IP>", "华为: undo ntp-service unicast-server", ""),
    ("登录提示 Banner", "厂商", "华为: header login information \"未授权禁止访问，操作将被记录\"；思科: banner login", "华为: undo header login", ""),
    ("HTTP 明文管理关闭", "工控增强", "华为: undo http server enable；思科: no ip http server", "http server enable（不建议）", ""),
]


def _find(lines, pat):
    rx = re.compile(pat, re.I)
    for i, l in enumerate(lines, 1):
        if rx.search(l):
            return i, l.strip()
    return 0, ""


def check_baseline(text, vendor="unknown", complete=True):
    lines = text.splitlines()
    t = text.lower()
    res = []

    def add(idx, status, detail, line=0):
        name, layer, rem, rb, warn = ITEMS[idx]
        if status == "pass" and not complete:
            status, detail = "unknown", detail + "（采集不完整，不能判通过）"
        # 五态：有证据判定=KNOWN，未检测到=UNKNOWN（不默认通过/未配置）
        fs = {"evidence": FieldState.KNOWN.value if status in ("pass", "fail")
              else FieldState.UNKNOWN.value}
        res.append(CheckResult(
            rule_id=f"BASELINE-{idx+1:03d}", name=name, layer=layer,
            status=status, detail=detail, line=line,
            remediation=rem if status != "pass" else "",
            rollback=rb if status != "pass" else "",
            warning=warn, field_states=fs).to_dict())

    ln, ev = _find(lines, r"(?<!s)telnet server enable|protocol inbound (all|telnet)|transport input (all|telnet)")
    if ln: add(0, "fail", f"Telnet 开启：{ev}", ln)
    elif re.search(r"stelnet|protocol inbound ssh|transport input ssh", t): add(0, "pass", "仅 SSH 管理")
    else: add(0, "unknown", "未检测到管理协议配置")

    ln, ev = _find(lines, r"ssh.*version\s*1|stelnet.*v1")
    if ln: add(1, "fail", f"SSH v1：{ev}", ln)
    elif re.search(r"stelnet server enable|ip ssh version 2|ssh server", t): add(1, "pass", "SSH v2/stelnet")
    else: add(1, "unknown", "未检测到 SSH 配置")

    ln, ev = _find(lines, r"ssh server acl|stelnet server acl|access-class \S+ in")
    add(2, "pass" if ln else "unknown", ev or "未检测到 SSH 源地址 ACL", ln)

    ln, ev = _find(lines, r"snmp(?:-agent)? community|snmp-server community")
    if ln:
        weak = "（含 public/private 弱团体字）" if re.search(r"community\s+(public|private)", t) else ""
        add(3, "fail", f"SNMP v1/v2c community{weak}：{ev}", ln)
    elif re.search(r"snmp.*v3", t): add(3, "pass", "SNMP v3")
    else: add(3, "unknown", "未检测到 SNMP 配置")

    ln, ev = _find(lines, r"info-center loghost|logging host|logging \d+\.\d+\.\d+\.\d+")
    add(4, "pass" if ln else "unknown", ev or "未检测到 syslog 服务器", ln)

    ln, ev = _find(lines, r"command-privilege|aaa accounting|accounting command")
    add(5, "pass" if ln else "unknown", ev or "未检测到操作审计", ln)

    ln, ev = _find(lines, r"password-control complexity|password.*complexity|common-criteria")
    add(6, "pass" if ln else "unknown", ev or "未检测到密码复杂度策略", ln)

    ln, ev = _find(lines, r"password-control aging|password.*expire")
    add(7, "pass" if ln else "unknown", ev or "未检测到密码过期策略", ln)

    ln, ev = _find(lines, r"lockout|login-fail|login block-for")
    add(8, "pass" if ln else "unknown", ev or "未检测到登录失败锁定", ln)

    ln, ev = _find(lines, r"(?:idle-timeout|exec-timeout)\s+(\d+)")
    if ln:
        v = int(re.search(r"(?:idle-timeout|exec-timeout)\s+(\d+)", ev, re.I).group(1))
        if v == 0: add(9, "fail", f"超时为 0 永不退出：{ev}", ln)
        elif v <= 10: add(9, "pass", ev, ln)
        else: add(9, "fail", f"超时 {v} 分钟过长：{ev}", ln)
    else: add(9, "unknown", "未检测到登录超时配置")

    users = re.findall(r"(?:local-user|username)\s+(\S+)", text, re.I)
    roles = {"admin": any(re.search(r"admin|sys", u, re.I) for u in users),
             "audit": any(re.search(r"audit|log", u, re.I) for u in users),
             "oper": any(re.search(r"oper|user|maint", u, re.I) for u in users)}
    if all(roles.values()): add(10, "pass", f"账户 {users} 三权齐全")
    elif users: add(10, "fail", f"账户 {users} 未三权分立（缺 {[k for k,v in roles.items() if not v]}）")
    else: add(10, "unknown", "未检测到本地账户")

    ln, ev = _find(lines, r"(?:local-user|username)\s+(admin|root|default)\b.*(?:password|secret)\s+(?:simple\s+)?(admin|123456|password|root)\b")
    if ln: add(11, "fail", f"默认弱口令账户：{ev}", ln)
    elif users: add(11, "pass", "有本地账户，未见明文弱口令（密文强度无法判断）")
    else: add(11, "unknown", "未检测到本地账户")

    ln, ev = _find(lines, r"ntp-service|ntp server")
    add(12, "pass" if ln else "unknown", ev or "未检测到 NTP", ln)

    ln, ev = _find(lines, r"header login|banner (login|motd)")
    add(13, "pass" if ln else "unknown", ev or "未检测到登录 Banner", ln)

    ln, ev = _find(lines, r"http server enable|ip http server(?! secure)")
    if ln: add(14, "fail", f"HTTP 明文管理开启：{ev}", ln)
    elif re.search(r"undo http server|no ip http server|http secure-server", t): add(14, "pass", "HTTP 关闭/仅 HTTPS")
    else: add(14, "unknown", "未检测到 HTTP 管理配置")
    return res
