"""小白向导 GUI：导入/采集 → 分析 → 看结论 → 整改/复检 → 导出。
tkinter + ttkbootstrap 可选降级；完全离线；字体回退适配 Windows/Linux/信创。
"""
import os
import queue
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

from .parser import parse, anomalies
from .baseline import check_baseline
from .compare import compare_stations, load_template, DEFAULT_TEMPLATE
from .report import build_html, build_csv, STATUS_CN, SensitiveResidueError
from .models import collect_issues, classify_recheck
from .collector import collect_via_ssh

UI_FONTS = ["Microsoft YaHei UI", "Microsoft YaHei", "Noto Sans CJK SC",
            "WenQuanYi Micro Hei", "PingFang SC"]
MONO_FONTS = ["Consolas", "DejaVu Sans Mono", "Noto Sans Mono CJK SC", "Courier New"]


def _pick(root, candidates):
    import tkinter.font as tkfont
    avail = set(tkfont.families(root))
    for c in candidates:
        if c in avail:
            return c
    return candidates[-1]


def _desktop():
    for d in ("Desktop", "桌面"):
        p = os.path.join(os.path.expanduser("~"), d)
        if os.path.isdir(p):
            return p
    return os.path.expanduser("~")


def read_file(path):
    raw = open(path, "rb").read()
    for enc in ("utf-8-sig", "gb18030"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "replace")


class App:
    def __init__(self, root):
        self.root = root
        self.ui_font = _pick(root, UI_FONTS)
        self.mono_font = _pick(root, MONO_FONTS)
        self.stations = []          # [{name,text,parsed,baseline,anomalies}]
        self.compare_results = []
        self.template = dict(DEFAULT_TEMPLATE)
        self.prev_issues = None     # 复检基线 {指纹: 问题}
        self._hl_range = None       # 当前高亮区间（只清上一处）
        self.recheck_result = None
        self.q = queue.Queue()
        root.title("netcheck-ics 工控网配置巡检（离线版）")
        w = min(1320, int(root.winfo_screenwidth() * 0.92))
        h = min(860, int(root.winfo_screenheight() * 0.9))
        root.geometry(f"{w}x{h}")
        root.minsize(900, 600)
        self._style()
        self._build()
        root.bind("<Control-o>", lambda e: self.import_files())
        root.bind("<Control-Return>", lambda e: self.analyze_paste())
        root.bind("<Control-e>", lambda e: self.export())
        self.root.after(100, self._poll)

    def _style(self):
        st = ttk.Style()
        st.configure("Treeview", font=(self.ui_font, 11), rowheight=34)
        st.configure("Treeview.Heading", font=(self.ui_font, 11, "bold"))
        st.configure("TButton", font=(self.ui_font, 11), padding=(12, 7))
        st.configure("TLabel", font=(self.ui_font, 11))
        st.configure("TNotebook.Tab", font=(self.ui_font, 11, "bold"), padding=(14, 7))

    def _build(self):
        ttk.Label(self.root, text="① 导入配置（离线多站/粘贴）或在线 SSH 只读采集 → ② 解析分析 → "
                  "③ 看结论与标准化偏离 → ④ 整改后复检 → ⑤ 导出报告。数据全程本地，不上传。",
                  wraplength=1200).pack(fill="x", padx=10, pady=6)
        bar = ttk.Frame(self.root); bar.pack(fill="x", padx=10)
        for txt, cmd in [("一键体验示例(多站)", self.load_example),
                         ("导入配置(可多选)", self.import_files),
                         ("分析粘贴内容", self.analyze_paste),
                         ("在线采集(SSH)", self.ssh_dialog),
                         ("编辑标准模板", self.template_dialog),
                         ("复检对比", self.recheck),
                         ("导出报告", self.export)]:
            ttk.Button(bar, text=txt, command=cmd).pack(side="left", padx=3)
        self.mask_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(bar, text="报告脱敏", variable=self.mask_var).pack(side="left", padx=8)
        self.banner = tk.Label(self.root, text="尚未分析：点“一键体验示例”或导入一条线多站配置",
                               font=(self.ui_font, 13, "bold"), bg="#e8eef5", anchor="w")
        self.banner.pack(fill="x", padx=10, pady=6)
        kpi = ttk.Frame(self.root); kpi.pack(fill="x", padx=10)
        self.kpi_vars = {}
        for key in ("站数", "链路", "基线不通过", "无法判断", "标准化偏离"):
            f = ttk.LabelFrame(kpi, text=key); f.pack(side="left", expand=True, fill="x", padx=3)
            v = tk.StringVar(value="-"); self.kpi_vars[key] = v
            ttk.Label(f, textvariable=v, font=(self.ui_font, 18, "bold")).pack()
        pane = ttk.PanedWindow(self.root, orient="horizontal")
        pane.pack(fill="both", expand=True, padx=10, pady=6)
        left = ttk.Frame(pane); right = ttk.Frame(pane)
        pane.add(left, weight=1); pane.add(right, weight=2)
        ttk.Label(left, text="配置原文（点异常/基线行定位高亮）").pack(anchor="w")
        self.source = tk.Text(left, font=(self.mono_font, 10), wrap="none")
        self.source.pack(fill="both", expand=True)
        self.source.tag_configure("hl", background="#fecaca", foreground="#7f1d1d")
        self.tabs = ttk.Notebook(right); self.tabs.pack(fill="both", expand=True)
        self.trees = {}
        for name, cols in [("总览", ("站", "厂商", "链路", "结论")),
                           ("接口", ("站", "接口", "IP", "描述", "状态")),
                           ("邻居", ("站", "协议", "对端", "详情")),
                           ("异常", ("站", "等级", "问题", "行号")),
                           ("基线", ("站", "层", "基线项", "结论", "证据/整改")),
                           ("多站比对", ("站", "链路", "偏离类型", "等级", "详情"))]:
            fr = ttk.Frame(self.tabs); self.tabs.add(fr, text=name)
            tv = ttk.Treeview(fr, columns=cols, show="headings")
            for j, c in enumerate(cols):
                tv.heading(c, text=c)
                tv.column(c, width=340 if j == len(cols) - 1 else 110)
            tv.pack(fill="both", expand=True)
            tv.tag_configure("odd", background="#f1f5f9")
            tv.tag_configure("fail", foreground="#b91c1c")
            tv.bind("<<TreeviewSelect>>", self._on_select)
            self.trees[name] = tv
        # 整改状态
        rf = ttk.Frame(self.root); rf.pack(fill="x", padx=10)
        ttk.Label(rf, text="整改状态（选中基线行后设置）：").pack(side="left")
        self.fix_var = tk.StringVar(value="待处理")
        ttk.Combobox(rf, textvariable=self.fix_var, width=12,
                     values=["待处理", "待确认", "整改中", "待复检", "已解决", "误报"]).pack(side="left")
        ttk.Button(rf, text="记录", command=self.record_fix).pack(side="left", padx=4)
        self.fix_label = ttk.Label(rf, text=""); self.fix_label.pack(side="left")
        self.status = ttk.Label(self.root, text="离线就绪 | Ctrl+O 导入 Ctrl+Enter 分析 Ctrl+E 导出")
        self.status.pack(fill="x", padx=10, pady=4)
        self._tooltip = None
        self.trees["基线"].bind("<Motion>", self._hover)
        self.trees["基线"].bind("<Leave>", lambda e: self._hide_tip())

    # ---------- 数据 ----------
    def _analyze(self, items):
        """items: [(name, text, complete)] 后台线程执行。"""
        def work():
            data = []
            for name, text, complete in items:
                p = parse(text, complete=complete)
                data.append({"name": name, "text": text, "parsed": p,
                             "baseline": check_baseline(text, p.vendor, complete),
                             "anomalies": anomalies(p)})
            cmp_res = compare_stations([(d["name"], d["parsed"]) for d in data], self.template)
            self.q.put((data, cmp_res))
        threading.Thread(target=work, daemon=True).start()
        self.status.config(text="分析中…")

    def _poll(self):
        try:
            data, cmp_res = self.q.get_nowait()
            self.stations, self.compare_results = data, cmp_res
            self._refresh()
        except queue.Empty:
            pass
        self.root.after(100, self._poll)

    def _refresh(self):
        for tv in self.trees.values():
            tv.delete(*tv.get_children())
        fails = unknowns = devs = links = 0
        for sd in self.stations:
            p = sd["parsed"]; links += len(p.active_links)
            f = sum(b["status"] == "fail" for b in sd["baseline"])
            u = sum(b["status"] == "unknown" for b in sd["baseline"])
            fails += f; unknowns += u
            self._ins("总览", (sd["name"], p.vendor, len(p.active_links),
                               f"基线不通过{f} 无法判断{u}"), fail=f > 0)
            for i in p.interfaces:
                self._ins("接口", (sd["name"], i.name, i.ip, i.description,
                                   "shutdown" if i.shutdown else "启用"))
            for n in p.neighbors:
                self._ins("邻居", (sd["name"], n.protocol, n.peer, n.detail))
            for a in sd["anomalies"]:
                self._ins("异常", (sd["name"], a["level"], a["title"], a["line"]),
                          fail=a["level"] == "优先", line=a["line"], station=sd["name"])
            for b in sd["baseline"]:
                extra = b["detail"] + (f"｜整改：{b['remediation']}｜回滚：{b['rollback']}"
                                        if b["remediation"] else "")
                self._ins("基线", (sd["name"], b["layer"], b["name"],
                                   STATUS_CN[b["status"]], extra),
                          fail=b["status"] == "fail", line=b["line"], station=sd["name"],
                          warn=b["warning"])
        for r in self.compare_results:
            devs += len(r["deviations"])
            if not r["deviations"]:
                self._ins("多站比对", (r["station"], r["links"], "无偏离", "-", "符合标准模板"))
            for d in r["deviations"]:
                self._ins("多站比对", (r["station"], r["links"], d["type"], d["level"], d["detail"]),
                          fail=d["level"] == "优先")
        self.kpi_vars["站数"].set(str(len(self.stations)))
        self.kpi_vars["链路"].set(str(links))
        self.kpi_vars["基线不通过"].set(str(fails))
        self.kpi_vars["无法判断"].set(str(unknowns))
        self.kpi_vars["标准化偏离"].set(str(devs))
        bad = fails + devs
        self.banner.config(
            text=(f"🔴 发现 {fails} 项基线不通过、{devs} 项标准化偏离，先处理优先项"
                  if bad else "🟢 已覆盖规则未发现不通过/偏离（不等于全网安全）"),
            bg="#fef2f2" if bad else "#ecfdf3")
        if self.stations:
            self.source.delete("1.0", "end")
            self.source.insert("1.0", self.stations[0]["text"])
        self.status.config(text=f"分析完成：{len(self.stations)} 站，数据本地处理，未上传")

    def _ins(self, tab, values, fail=False, line=0, station="", warn=""):
        tv = self.trees[tab]
        tags = []
        if len(tv.get_children()) % 2: tags.append("odd")
        if fail: tags.append("fail")
        iid = tv.insert("", "end", values=values, tags=tags)
        tv.set(iid, tv["columns"][0], values[0])
        # 附加定位信息存 item text 不可见字段用字典
        if not hasattr(self, "_meta"): self._meta = {}
        self._meta[iid] = {"line": line, "station": station, "warn": warn}

    def _on_select(self, event):
        tv = event.widget
        sel = tv.selection()
        if not sel: return
        meta = getattr(self, "_meta", {}).get(sel[0], {})
        station, line = meta.get("station"), meta.get("line", 0)
        for sd in self.stations:
            if sd["name"] == station:
                self.source.delete("1.0", "end")
                self.source.insert("1.0", sd["text"])
                break
        if line:
            if self._hl_range:  # 只清上一区间，不全篇清除（大配置性能）
                self.source.tag_remove("hl", *self._hl_range)
            self._hl_range = (f"{line}.0", f"{line}.end")
            self.source.tag_add("hl", *self._hl_range)
            self.source.see(f"{line}.0")

    def _hover(self, event):
        tv = self.trees["基线"]
        iid = tv.identify_row(event.y)
        meta = getattr(self, "_meta", {}).get(iid, {}) if iid else {}
        warn = meta.get("warn", "")
        if not warn:
            self._hide_tip(); return
        self._hide_tip()
        tip = tk.Label(self.root, text=warn, bg="#fffbe6", relief="solid", borderwidth=1,
                       font=(self.ui_font, 11), wraplength=420)
        tip.place(x=event.x_root - self.root.winfo_rootx() + 14,
                  y=event.y_root - self.root.winfo_rooty() + 14)
        self._tooltip = tip

    def _hide_tip(self):
        if self._tooltip:
            self._tooltip.destroy(); self._tooltip = None

    # ---------- 操作 ----------
    def load_example(self):
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        items = []
        for fn in ("station-a.txt", "station-b.txt", "station-c.txt"):
            path = os.path.join(here, "samples", fn)
            if os.path.exists(path):
                items.append((fn.replace(".txt", ""), read_file(path), True))
        if not items:
            messagebox.showwarning("示例缺失", "samples 目录未找到示例配置")
            return
        tpl = os.path.join(here, "samples", "template.json")
        if os.path.exists(tpl):
            self.template = load_template(tpl)
        self._analyze(items)

    def import_files(self):
        paths = filedialog.askopenfilenames(title="选择配置（可多选，一条线多站）",
                                            filetypes=[("配置文本", "*.txt *.cfg *.log"), ("全部", "*.*")])
        if not paths: return
        items = []
        for path in paths:
            try:
                items.append((os.path.splitext(os.path.basename(path))[0], read_file(path), True))
            except OSError as e:
                messagebox.showerror("读取失败", f"{path}\n{e}\n请确认文件未被占用、有读权限")
        if items: self._analyze(items)

    def analyze_paste(self):
        text = self.source.get("1.0", "end").strip()
        if not text:
            messagebox.showinfo("无内容", "先在左侧粘贴配置，或导入文件/点示例")
            return
        self._analyze([("粘贴配置", text, True)])

    def ssh_dialog(self):
        win = tk.Toplevel(self.root); win.title("在线采集 SSH（只读）")
        vars_ = {}
        for i, (label, default, show) in enumerate([
                ("设备IP", "", ""), ("端口", "22", ""), ("用户名", "", ""),
                ("密码(不保存)", "", "*"), ("厂商 huawei/h3c/cisco", "huawei", "")]):
            ttk.Label(win, text=label).grid(row=i, column=0, sticky="e", padx=6, pady=4)
            v = tk.StringVar(value=default); vars_[label] = v
            ttk.Entry(win, textvariable=v, show=show, width=28).grid(row=i, column=1, padx=6)
        ttk.Label(win, text="仅执行 display/show 只读命令，凭据不落盘").grid(
            row=5, column=0, columnspan=2, pady=4)
        def go():
            host, user = vars_["设备IP"].get(), vars_["用户名"].get()
            pwd, vendor = vars_["密码(不保存)"].get(), vars_["厂商 huawei/h3c/cisco"].get()
            port = int(vars_["端口"].get() or 22)
            win.destroy()
            def work():
                try:
                    kh_path = os.path.join(os.path.expanduser("~"),
                                           ".netcheck-ics-known-hosts.json")
                    def confirm(h, pt, fp, known):
                        msg = (f"设备 {h}:{pt} 主机指纹：\n{fp}\n"
                               + (f"与清单不一致（原 {known}），可能换板/重装，也可能中间人！"
                                  if known else "首次连接，请核对设备标签/交接单指纹。")
                               + "\n确认信任并加入本机清单？")
                        # 回调在采集线程，弹窗须回主线程同步等待
                        done = threading.Event(); ans = {}
                        def ask():
                            ans["ok"] = messagebox.askyesno("主机密钥确认", msg)
                            done.set()
                        self.root.after(0, ask); done.wait(120)
                        return bool(ans.get("ok"))
                    text, complete = collect_via_ssh(
                        host, user, pwd, vendor, port,
                        known_hosts_path=kh_path, confirm_host_key=confirm)
                    self.root.after(0, lambda: self._analyze([(host, text, complete)]))
                except Exception as e:
                    self.root.after(0, lambda: messagebox.showerror(
                        "采集失败", f"{e}\n检查：IP可达？SSH开启？账号密码？"))
            threading.Thread(target=work, daemon=True).start()
        ttk.Button(win, text="连接采集", command=go).grid(row=6, column=0, columnspan=2, pady=8)

    def template_dialog(self):
        win = tk.Toplevel(self.root); win.title("标准模板（黄金配置）")
        ttk.Label(win, text="标准链路数").grid(row=0, column=0, padx=6, pady=6)
        v = tk.StringVar(value=str(self.template["expected_links"]))
        ttk.Entry(win, textvariable=v, width=10).grid(row=0, column=1)
        ttk.Label(win, text="必填服务(逗号分隔)").grid(row=1, column=0, padx=6, pady=6)
        v2 = tk.StringVar(value=",".join(self.template["required_services"]))
        ttk.Entry(win, textvariable=v2, width=36).grid(row=1, column=1)
        ttk.Label(win, text="标准VLAN(逗号分隔,空=按多数站)").grid(row=2, column=0, padx=6, pady=6)
        v3 = tk.StringVar(value=",".join(self.template["expected_vlans"]))
        ttk.Entry(win, textvariable=v3, width=36).grid(row=2, column=1)
        def save():
            try:
                self.template["expected_links"] = int(v.get())
            except ValueError:
                messagebox.showerror("格式错误", "链路数须为数字"); return
            self.template["required_services"] = [s.strip() for s in v2.get().split(",") if s.strip()]
            self.template["expected_vlans"] = [s.strip() for s in v3.get().split(",") if s.strip()]
            win.destroy()
            if self.stations:
                self._analyze([(d["name"], d["text"], d["parsed"].complete) for d in self.stations])
        ttk.Button(win, text="保存并重新比对", command=save).grid(row=3, column=0, columnspan=2, pady=8)

    def recheck(self):
        issues, passes = collect_issues(self.stations, self.compare_results)
        if self.prev_issues is None:
            self.prev_issues = issues
            messagebox.showinfo("复检基线已记录",
                                f"已记录当前 {len(issues)} 个问题（指纹=规则+站+对象，不含行号）。"
                                "整改后重新导入，再点复检对比。")
            return
        cur_stations = {d["name"] for d in self.stations}
        r = classify_recheck(self.prev_issues, issues, passes, cur_stations)
        self.recheck_result = r
        self.banner.config(
            text=(f"复检四类：已解决 {len(r['resolved'])}｜持续存在 {len(r['persisting'])}"
                  f"｜新增 {len(r['new'])}｜无法比较 {len(r['incomparable'])}"
                  "（消失须有正向PASS证据，无证据不算已解决）"),
            bg="#fef2f2" if r["persisting"] or r["new"] else "#ecfdf3")
        messagebox.showinfo(
            "复检对比（四类）",
            f"已解决 {len(r['resolved'])}：{r['resolved'][:5]}\n"
            f"持续存在 {len(r['persisting'])}：{r['persisting'][:5]}\n"
            f"新增 {len(r['new'])}：{r['new'][:5]}\n"
            f"无法比较 {len(r['incomparable'])}：{r['incomparable'][:5]}")
        self.prev_issues = issues

    def record_fix(self):
        tv = self.trees["基线"]
        sel = tv.selection()
        if not sel:
            messagebox.showinfo("未选中", "先在基线页签选中一行")
            return
        vals = tv.item(sel[0], "values")
        self.fix_label.config(text=f"{vals[0]} {vals[2]} → {self.fix_var.get()}（已记录）")

    def export(self):
        if not self.stations:
            messagebox.showinfo("无数据", "先分析配置再导出")
            return
        if not messagebox.askyesno("导出提醒",
                                   "报告含设备配置信息。已勾选脱敏将隐藏IP/口令。确认导出？"):
            return
        mask = self.mask_var.get()
        html_path = filedialog.asksaveasfilename(
            title="保存HTML报告(可打印为PDF)", initialdir=_desktop(),
            defaultextension=".html", filetypes=[("HTML", "*.html")])
        try:
            html_text = build_html(self.stations, self.compare_results, mask)
            csv_text = build_csv(self.stations, self.compare_results, mask)
        except SensitiveResidueError as e:
            messagebox.showerror("导出已阻断",
                                 f"{e}\n请开启脱敏或先处理高危凭据残留。")
            return
        if html_path:
            with open(html_path, "w", encoding="utf-8") as f:
                f.write(html_text)
        csv_path = filedialog.asksaveasfilename(
            title="保存CSV整改清单(Excel可打开)", initialdir=_desktop(),
            defaultextension=".csv", filetypes=[("CSV", "*.csv")])
        if csv_path:
            with open(csv_path, "w", encoding="utf-8-sig", newline="") as f:
                f.write(csv_text)
        self.status.config(text="报告已导出")


def run_gui():
    try:
        import ttkbootstrap
        root = ttkbootstrap.Window(themename="flatly")
    except Exception:
        root = tk.Tk()
    App(root)
    root.mainloop()
