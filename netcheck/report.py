"""报告导出：HTML（可打印为 PDF）+ CSV 整改清单。默认脱敏选项。
数据安全：脱敏 IP/口令；导出前由 UI 提醒；日志不记原文。
"""
import csv
import html
import io
import re

STATUS_CN = {"pass": "通过", "fail": "不通过", "unknown": "无法判断",
             "not_applicable": "不适用"}


class SensitiveResidueError(RuntimeError):
    """脱敏后仍有高危凭据残留，阻断导出。"""
    def __init__(self, findings):
        self.findings = findings
        super().__init__("脱敏残留扫描发现高危凭据，已阻断导出："
                         + "；".join(f["label"] for f in findings))


# 高危：明文凭据/私钥/PSK/SNMP团体字/Token → 阻断；警告：IP/MAC/序列号残留
_BLOCK = [
    ("私钥", re.compile(r"BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY")),
    ("明文口令", re.compile(r"(?i)\b(?:password|passwd|secret|pre-shared-key|psk)\s+(?:simple\s+|cipher\s+)?(?!(?:simple|cipher)\s)(?!\*+(?:[\s,;，；<]|$)|\[MASKED)[^\s<]{3,}")),
    ("SNMP团体字", re.compile(r"(?i)\bcommunity\s+(?!\*+(?:[\s,;，；<]|$))[^\s<]{2,}")),
    ("Token", re.compile(r"(?i)\b(?:bearer\s+[A-Za-z0-9._-]{16,}|api[_-]?key\s*[:=]\s*\S{8,})")),
]
_WARN = [
    ("IP地址", re.compile(r"\b(?!127\.0\.0\.1\b|0\.0\.0\.0\b)\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")),
    ("MAC地址", re.compile(r"\b[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\b")),
    ("序列号", re.compile(r"(?i)\b(?:serial|sn|device id)\s*[:=]?\s*[A-Z0-9]{8,}")),
]


def scan_residue(text):
    """脱敏残留扫描。返回 {block:[...], warn:[...]}，每项含 label/line。"""
    block, warn = [], []
    for i, line in enumerate(text.splitlines(), 1):
        for label, rx in _BLOCK:
            if rx.search(line):
                block.append({"label": label, "line": i})
        for label, rx in _WARN:
            if rx.search(line):
                warn.append({"label": label, "line": i})
    return {"block": block, "warn": warn}


def _guard(content, mask):
    """导出前二次扫描最终文本：脱敏模式下高危残留阻断，警告附清单注释。"""
    if not mask:
        return content
    r = scan_residue(content)
    if r["block"]:
        raise SensitiveResidueError(r["block"])
    return content


def desensitize(text):
    text = re.sub(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", "x.x.x.x", text)
    text = re.sub(r"\b[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\b", "xx:xx:xx:xx:xx:xx", text)
    text = re.sub(r"(password|passwd|secret|community|pre-shared-key|psk)(\s+(?:simple\s+|cipher\s+)?)\S+",
                  r"\1\2******", text, flags=re.I)
    text = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._-]{8,}", r"\1******", text)
    return text


def build_html(stations_data, compare_results, mask=True):
    """stations_data: [{name, parsed, baseline, anomalies}]"""
    def m(s):
        return html.escape(desensitize(str(s)) if mask else str(s))
    rows = []
    for sd in stations_data:
        p = sd["parsed"]
        rows.append(f"<h2>{m(sd['name'])}（{m(p.hostname)} / {p.vendor}）</h2>")
        rows.append(f"<p>接口 {len(p.interfaces)}，链路 {len(p.active_links)}，"
                    f"邻居 {len(p.neighbors)}，采集{'完整' if p.complete else '不完整'}</p>")
        rows.append("<table border=1 cellspacing=0 cellpadding=4><tr><th>基线项</th><th>层</th>"
                    "<th>结论</th><th>证据</th><th>整改</th></tr>")
        for b in sd["baseline"]:
            rows.append(f"<tr><td>{m(b['name'])}</td><td>{b['layer']}</td>"
                        f"<td>{STATUS_CN[b['status']]}</td><td>{m(b['detail'])}</td>"
                        f"<td>{m(b['remediation'])}</td></tr>")
        rows.append("</table>")
    if compare_results:
        rows.append("<h2>多站标准化比对</h2><table border=1 cellspacing=0 cellpadding=4>"
                    "<tr><th>站</th><th>链路</th><th>偏离</th></tr>")
        for r in compare_results:
            dev = "；".join(d["detail"] for d in r["deviations"]) or "无偏离"
            rows.append(f"<tr><td>{m(r['station'])}</td><td>{r['links']}</td><td>{m(dev)}</td></tr>")
        rows.append("</table>")
    return _guard(("<!DOCTYPE html><html lang=zh-CN><head><meta charset=utf-8>"
            "<title>工控网配置巡检报告</title></head><body>"
            "<h1>工控网配置巡检报告</h1>"
            f"<p>{'已脱敏' if mask else '未脱敏，含敏感信息请妥善保管'}；"
            "结论仅覆盖已执行规则，未检测到不等于已配置。</p>"
            + "\n".join(rows) + "</body></html>"), mask)


def build_csv(stations_data, compare_results, mask=True):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["站", "类型", "项目", "结论/等级", "证据/详情", "整改", "回滚"])
    def m(s):
        return desensitize(str(s)) if mask else str(s)
    for sd in stations_data:
        for b in sd["baseline"]:
            if b["status"] != "pass":
                w.writerow([sd["name"], "基线", b["name"], STATUS_CN[b["status"]],
                            m(b["detail"]), m(b["remediation"]), m(b["rollback"])])
        for a in sd["anomalies"]:
            w.writerow([sd["name"], "异常", a["title"], a["level"], m(a["detail"]), "", ""])
    for r in compare_results or []:
        for d in r["deviations"]:
            w.writerow([r["station"], "标准化偏离", d["type"], d["level"], m(d["detail"]), "", ""])
    return _guard(buf.getvalue(), mask)
