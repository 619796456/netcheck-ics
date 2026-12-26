"""统一数据语义（P0）：五态字段 + 统一检查结果 + 问题指纹/复检四类。

核心原则：解析器能表达"我不知道"，未知绝不等于通过/未配置。
五态：KNOWN 已知有值 / UNCONFIGURED 已知未配置 / UNKNOWN 未知 /
NOT_APPLICABLE 不适用 / PARSE_ERROR 解析失败。
"""
import hashlib
from dataclasses import dataclass, field
from enum import Enum


class FieldState(str, Enum):
    KNOWN = "known"
    UNCONFIGURED = "unconfigured"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"
    PARSE_ERROR = "parse_error"


@dataclass(frozen=True)
class FieldValue:
    state: FieldState
    value: object = None
    source_lines: tuple = ()
    reason: str = ""

    def __post_init__(self):
        if not isinstance(self.state, FieldState):
            raise ValueError(f"state 必须是 FieldState，收到 {self.state!r}")
        if self.state is FieldState.KNOWN and self.value is None:
            raise ValueError("KNOWN 必须有值")
        if self.state is not FieldState.KNOWN and self.value is not None:
            raise ValueError(f"{self.state.value} 不得带值（防未知被当已知）")

    # 构造器
    @classmethod
    def known(cls, value, line=0):
        return cls(FieldState.KNOWN, value, (line,) if line else ())

    @classmethod
    def unconfigured(cls, reason="配置块完整且无此命令"):
        return cls(FieldState.UNCONFIGURED, None, (), reason)

    @classmethod
    def unknown(cls, reason="信息不足，无法判断"):
        return cls(FieldState.UNKNOWN, None, (), reason)

    @classmethod
    def not_applicable(cls, reason="此对象不适用"):
        return cls(FieldState.NOT_APPLICABLE, None, (), reason)

    @classmethod
    def parse_error(cls, line=0, reason="相关配置无法解析"):
        return cls(FieldState.PARSE_ERROR, None, (line,) if line else (), reason)

    @property
    def decidable(self):
        """能否据此判定通过/不通过。"""
        return self.state in (FieldState.KNOWN, FieldState.UNCONFIGURED,
                              FieldState.NOT_APPLICABLE)

    def to_dict(self):
        return {"state": self.state.value, "value": self.value,
                "source_lines": list(self.source_lines), "reason": self.reason}


def legacy_to_field(value, line=0):
    """兼容层：旧 None/空 → UNKNOWN（绝不自动变 UNCONFIGURED），有值 → KNOWN。"""
    if value is None or value == "":
        return FieldValue.unknown("旧字段为空，语义未知")
    return FieldValue.known(value, line)


# 统一检查结果：outcome 与旧 status 兼容（pass/fail/unknown）
OUTCOMES = ("pass", "fail", "unknown", "not_applicable")


@dataclass
class CheckResult:
    rule_id: str
    name: str
    layer: str
    status: str  # pass / fail / unknown / not_applicable
    detail: str = ""
    line: int = 0
    remediation: str = ""
    rollback: str = ""
    warning: str = ""
    field_states: dict = field(default_factory=dict)  # 字段名 -> 五态值

    def __post_init__(self):
        if self.status not in OUTCOMES:
            raise ValueError(f"非法结论 {self.status!r}")
        # 五态护栏：任一关键字段 UNKNOWN/PARSE_ERROR 时不得判 pass
        bad = [k for k, v in self.field_states.items()
               if v in (FieldState.UNKNOWN.value, FieldState.PARSE_ERROR.value)]
        if bad and self.status == "pass":
            self.status = "unknown"
            self.detail += f"（字段 {bad} 未知/解析失败，不能判通过）"

    def to_dict(self):
        return {"rule_id": self.rule_id, "name": self.name, "layer": self.layer,
                "status": self.status, "detail": self.detail, "line": self.line,
                "remediation": self.remediation, "rollback": self.rollback,
                "warning": self.warning, "field_states": dict(self.field_states)}


def issue_fingerprint(rule, station, obj=""):
    """问题指纹 = 规则+站+对象，不含行号（行号变化不产生新问题）。"""
    raw = f"{rule}|{station}|{obj}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def collect_issues(stations_data, compare_results):
    """从分析结果收集问题与正向证据。

    返回 (issues, passes)：issues 指纹->{label,...} 仅 fail/偏离；
    passes 指纹集合 = 本次明确判 pass 的基线项（复检已解决的正向证据）。
    unknown 不进任何一边：消失但无 PASS 证据 → 无法比较。
    """
    issues, passes = {}, set()
    for sd in stations_data:
        for b in sd["baseline"]:
            fp = issue_fingerprint(f"基线:{b['name']}", sd["name"])
            if b["status"] == "fail":
                issues[fp] = {"label": f"{sd['name']} 基线 {b['name']}",
                              "station": sd["name"], "rule": b["name"]}
            elif b["status"] == "pass":
                passes.add(fp)
    for r in compare_results or []:
        for d in r["deviations"]:
            # 对象用偏离类型（detail 含数量会变，不入指纹）
            fp = issue_fingerprint(f"偏离:{d['type']}", r["station"])
            issues[fp] = {"label": f"{r['station']} {d['type']}：{d['detail']}",
                          "station": r["station"], "rule": d["type"]}
    return issues, passes


def classify_recheck(prev_issues, cur_issues, cur_passes, cur_stations=None):
    """复检四类：已解决 / 持续存在 / 新增 / 无法比较。

    已解决须正向证据：旧问题指纹在本次明确 PASS（基线）；
    偏离类无 PASS 概念，以同站本次仍在分析且偏离消失为据；
    站不在本次范围、或结论 unknown → 无法比较，绝不算已解决。
    """
    resolved, persisting, new, incomparable = [], [], [], []
    for fp, info in prev_issues.items():
        if fp in cur_issues:
            persisting.append(info["label"])
        elif fp in cur_passes:
            resolved.append(info["label"])
        elif info["rule"] and cur_stations is not None \
                and info["station"] in cur_stations \
                and info["label"].split(" ")[1:2] != ["基线"]:
            resolved.append(info["label"])  # 偏离消失且该站已复检
        else:
            incomparable.append(info["label"])
    for fp, info in cur_issues.items():
        if fp not in prev_issues:
            new.append(info["label"])
    return {"resolved": resolved, "persisting": persisting,
            "new": new, "incomparable": incomparable}
