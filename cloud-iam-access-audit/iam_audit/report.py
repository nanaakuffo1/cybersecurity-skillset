"""Build the Excel audit report (dashboard, results by control, findings, identities, evidence log)."""
from __future__ import annotations

import os, re
from pathlib import Path

import openpyxl
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter as L
from openpyxl.worksheet.datavalidation import DataValidation

from .checks import CRITERIA, ENTRA, Auditor
from .loaders import sha256

NAVY = "1F3864"
PAL = {"Fail": "F8CBAD", "Needs Review": "FFE699", "Pass": "C6E0B4", "Pending": "D9D9D9", "N/A": "F2F2F2",
       "High": "F8CBAD", "Medium": "FFE699", "Low": "D9D9D9", "Accepted": "DDEBF7"}


def font(size=10, bold=False, color="000000", italic=False, underline=None):
    return Font(name="Arial", size=size, bold=bold, color=color, italic=italic, underline=underline)


F, FB, FH, FI = font(), font(bold=True), font(bold=True, color="FFFFFF"), font(9, italic=True, color="595959")
FL = font(color="0563C1", underline="single")
HFILL, YEL = PatternFill("solid", fgColor=NAVY), PatternFill("solid", fgColor="FFF2CC")
BOT = Border(bottom=Side(style="thin", color="BFBFBF"))
WRAP = Alignment(wrap_text=True, vertical="top")
CENTER = Alignment(horizontal="center", vertical="center", wrap_text=True)
HDR = 3


def pf(c): return PatternFill("solid", fgColor=c)


def clean(v):
    """House style: no em or en dashes."""
    if not isinstance(v, str): return v
    if v.strip() in ("\u2014", "\u2013"): return "N/A"
    return v.replace(" \u2014 ", ", ").replace("\u2014", "-").replace(" \u2013 ", " to ").replace("\u2013", "-")


def q(s): return s.replace('"', '""')
def ilink(sheet, ref, text): return f'=HYPERLINK("#\'{sheet}\'!{ref}","{q(clean(str(text)))}")'
def flink(path, text): return f'=HYPERLINK("{q(path)}","{q(clean(text))}")'


def put(ws, r, c, v, f=F, al=WRAP, fill=None, border=None):
    cell = ws.cell(r, c, clean(v)); cell.font = f; cell.alignment = al
    if fill: cell.fill = fill
    if border: cell.border = border
    return cell


def nav(ws, title):
    ws.sheet_view.showGridLines = False
    put(ws, 1, 1, ilink("Summary", "A1", "< Summary"), FL, Alignment(vertical="center"))
    put(ws, 1, 2, title, font(13, True, NAVY), Alignment(vertical="center"))
    ws.row_dimensions[1].height = 22


def table(ws, cols, rows, widths, color_cols=(), yellow_cols=(), row_h=None):
    for j, h in enumerate(cols, 1):
        put(ws, HDR, j, h, FH, Alignment(wrap_text=True, vertical="center"), HFILL)
    ws.row_dimensions[HDR].height = 30
    for i, r in enumerate(rows, 1):
        for j, v in enumerate(r, 1):
            isl = isinstance(v, str) and v.startswith("=HYPERLINK")
            c = put(ws, HDR + i, j, v, FL if isl else F, WRAP, border=BOT)
            key = re.sub(r'^=HYPERLINK\(.*,"(.*)"\)$', r"\1", v) if isl else v
            if j in color_cols and key in PAL:
                c.fill = pf(PAL[key]); c.alignment = CENTER
                c.font = font(bold=True, color="0563C1", underline="single") if isl else FB
            if j in yellow_cols: c.fill = YEL
        if row_h: ws.row_dimensions[HDR + i].height = row_h(r)
    for j, w in enumerate(widths, 1): ws.column_dimensions[L(j)].width = w
    ws.freeze_panes = ws.cell(HDR + 1, 1)
    ws.auto_filter.ref = f"A{HDR}:{L(len(cols))}{HDR + max(1, len(rows))}"
    return HDR + len(rows)


def build(aud: Auditor, cfg: dict, out: str | Path, evidence_dir: str | Path) -> Path:
    out = Path(out); out.parent.mkdir(parents=True, exist_ok=True)
    a = cfg["audit"]; FX = aud.findings; NF = len(FX)
    FROW = {f.id: HDR + 1 + i for i, f in enumerate(FX)}
    wb = openpyxl.Workbook()

    # ---------------- Summary dashboard
    ws = wb.active; ws.title = "Summary"; ws.sheet_view.showGridLines = False
    for j in range(1, 13): ws.column_dimensions[L(j)].width = 12.5
    for rr in (1, 2, 3): ws.merge_cells(start_row=rr, start_column=1, end_row=rr, end_column=12)
    put(ws, 1, 1, f"{a['company']} Quarterly IAM Access Audit: {a['quarter']}", font(20, True, NAVY), Alignment(vertical="center"))
    ws.row_dimensions[1].height = 34
    put(ws, 2, 1, "Sample report generated from synthetic data. All names, domains and account IDs are fictional.", font(10, False, "C00000", True))
    put(ws, 3, 1, f"As of {a['audit_date']:%Y-%m-%d}  |  Inactivity threshold {a['inactivity_days']} days  |  SOC 2 CC6.1, CC6.2, CC6.3  |  NIST 800-53 AC-2, AC-6, IA-2, IA-5, PS-4", font(9, color="595959"))
    rng = lambda col: f"Findings!${col}${HDR + 1}:${col}${HDR + NF}"
    r0 = 5
    for k, s in enumerate(["Fail", "Needs Review", "Pass", "Pending"]):
        c1, c2 = 1 + 3 * k, 3 + 3 * k
        for rr in range(r0, r0 + 4):
            for cc in range(c1, c2 + 1): ws.cell(rr, cc).fill = pf(PAL[s])
        ws.merge_cells(start_row=r0, start_column=c1, end_row=r0, end_column=c2)
        ws.merge_cells(start_row=r0 + 1, start_column=c1, end_row=r0 + 2, end_column=c2)
        ws.merge_cells(start_row=r0 + 3, start_column=c1, end_row=r0 + 3, end_column=c2)
        put(ws, r0, c1, s.upper(), font(10, True, "404040"), CENTER)
        put(ws, r0 + 1, c1, f'=COUNTIF({rng("E")},"{s}")', font(30, True, "262626"), CENTER)
        put(ws, r0 + 3, c1, f'="Entra "&COUNTIFS({rng("E")},"{s}",{rng("B")},"{ENTRA}")&"   |   AWS "&COUNTIFS({rng("E")},"{s}",{rng("B")},"AWS")', font(9, color="404040"), CENTER)
    ws.row_dimensions[r0 + 1].height = 26; ws.row_dimensions[r0 + 2].height = 26
    r1 = 10
    ws.merge_cells(start_row=r1, start_column=1, end_row=r1, end_column=12)
    put(ws, r1, 1, "Open findings by severity (Fail + Needs Review)", font(11, True, NAVY), Alignment(vertical="center"))
    for k, sv in enumerate(["High", "Medium", "Low"]):
        c1, c2 = 1 + 4 * k, 4 + 4 * k
        for rr in (r1 + 1, r1 + 2):
            for cc in range(c1, c2 + 1): ws.cell(rr, cc).fill = pf(PAL[sv])
            ws.merge_cells(start_row=rr, start_column=c1, end_row=rr, end_column=c2)
        put(ws, r1 + 1, c1, sv.upper(), font(10, True, "404040"), CENTER)
        put(ws, r1 + 2, c1, f'=COUNTIFS({rng("F")},"{sv}",{rng("E")},"Fail")+COUNTIFS({rng("F")},"{sv}",{rng("E")},"Needs Review")', font(22, True, "262626"), CENTER)
    ws.row_dimensions[r1 + 2].height = 34
    r = r1 + 4
    ws.merge_cells(start_row=r, start_column=1, end_row=r, end_column=12)
    put(ws, r, 1, "Top risks", font(11, True, NAVY)); r += 1
    for j in range(1, 13): ws.cell(r, j).fill = HFILL
    put(ws, r, 1, "Severity", FH, CENTER, HFILL); put(ws, r, 2, "Risk", FH, Alignment(vertical="center"), HFILL)
    put(ws, r, 11, "Finding", FH, CENTER, HFILL)
    ws.merge_cells(start_row=r, start_column=2, end_row=r, end_column=10); ws.merge_cells(start_row=r, start_column=11, end_row=r, end_column=12); r += 1
    top = [f for f in FX if f.status in ("Fail", "Needs Review") and f.severity == "High"][:6]
    for f in top:
        put(ws, r, 1, f.severity, FB, CENTER, pf(PAL[f.severity]))
        ws.merge_cells(start_row=r, start_column=2, end_row=r, end_column=10)
        put(ws, r, 2, f"{f.title} ({len(f.open_items)} affected)", F, Alignment(wrap_text=True, vertical="center"))
        ws.merge_cells(start_row=r, start_column=11, end_row=r, end_column=12)
        put(ws, r, 11, ilink("Findings", f"A{FROW[f.id]}", f.id), font(bold=True, color="0563C1", underline="single"), CENTER)
        for cc in range(1, 13): ws.cell(r, cc).border = BOT
        ws.row_dimensions[r].height = 30; r += 1
    TABS = [("Results by Control", "Each check against Entra and every AWS account"), ("Findings", "All findings, with owner and response columns"),
            ("Affected Identities", "Every identity behind every finding"), ("Exceptions", "Accepted exceptions (allowlist) applied this run"),
            ("Criteria & Controls", "What was tested and the SOC 2 / NIST mapping"), ("Evidence Log", "Evidence files with links and SHA-256")]
    r += 1; ws.merge_cells(start_row=r, start_column=1, end_row=r, end_column=12)
    put(ws, r, 1, "Contents (click to open)", font(11, True, NAVY)); r += 1
    for name, desc in TABS:
        ws.merge_cells(start_row=r, start_column=1, end_row=r, end_column=3); put(ws, r, 1, ilink(name, "A1", name), FL)
        ws.merge_cells(start_row=r, start_column=4, end_row=r, end_column=12); put(ws, r, 4, desc); r += 1
    r += 1; ws.merge_cells(start_row=r, start_column=1, end_row=r, end_column=12)
    put(ws, r, 1, "Audit targets", font(11, True, NAVY)); r += 1
    heads = [("Target", 1, 3), ("ID", 4, 5), ("Role used", 6, 7), ("Population", 8, 12)]
    for h, c1, c2 in heads:
        for cc in range(c1, c2 + 1): ws.cell(r, cc).fill = HFILL
        ws.merge_cells(start_row=r, start_column=c1, end_row=r, end_column=c2); put(ws, r, c1, h, FH, Alignment(vertical="center"), HFILL)
    r += 1
    ev = aud.ev
    rows = [(ENTRA, cfg["identity_provider"]["tenant"], "Graph read scopes",
             f"{len(ev.entra_users)} accounts ({sum(u['UserType'] == 'Member' for u in ev.entra_users)} members, {sum(u['UserType'] == 'Guest' for u in ev.entra_users)} guests)")]
    for x in ev.aws:
        n = [u for u in x.cred_report if u["user"] != "<root_account>"]
        rows.append((f"AWS: {x.name}", x.id, x.role, f"{x.purpose}. Root + {len(n)} IAM user(s), {sum(u['password_enabled'] == 'true' for u in n)} with console passwords"))
    for row in rows:
        for (h, c1, c2), v in zip(heads, row):
            ws.merge_cells(start_row=r, start_column=c1, end_row=r, end_column=c2); put(ws, r, c1, v, F, Alignment(wrap_text=True, vertical="center"))
            for cc in range(c1, c2 + 1): ws.cell(r, cc).border = BOT
        ws.row_dimensions[r].height = 26; r += 1

    # ---------------- Results by Control
    wr = wb.create_sheet("Results by Control"); nav(wr, "Results by control (click a status to open the finding)")
    first_for = {}
    for f in FX:
        for t in aud.targets:
            if (f.check, t) not in first_for and (f.status != "Pass") and (t in {i.target for i in f.open_items} or not f.items):
                first_for[(f.check, t)] = f.id
    rows = []
    for c in CRITERIA:
        row = [c[0], c[1], c[3], c[4]]
        for t in aud.targets:
            s = aud.matrix.get((c[0], t), "N/A")
            fid = first_for.get((c[0], t))
            row.append(ilink("Findings", f"A{FROW[fid]}", s) if fid and s not in ("Pass", "N/A") else s)
        rows.append(row)
    last = table(wr, ["#", "Check", "SOC 2", "NIST"] + aud.targets, rows, [6, 30, 12, 18] + [15] * len(aud.targets),
                 color_cols=tuple(range(5, 5 + len(aud.targets))), row_h=lambda _: 28)
    wr.freeze_panes = "E4"; wr.auto_filter.ref = None
    put(wr, last + 2, 2, "Fail count", FB)
    for j in range(5, 5 + len(aud.targets)):
        put(wr, last + 2, j, f'=COUNTIF({L(j)}{HDR + 1}:{L(j)}{last},"Fail")', FB, CENTER)

    # ---------------- Findings
    wf = wb.create_sheet("Findings"); nav(wf, "Findings")
    IDROW = {}
    frows = []
    for f in FX:
        affected = "; ".join(f"{i.identity} ({i.target})" if f.platform == "AWS" else i.identity for i in f.open_items[:8])
        if len(f.open_items) > 8: affected += f"; +{len(f.open_items) - 8} more"
        frows.append([f.id, f.platform, f.area, f.check, f.status, f.severity, f.title, len(f.open_items), affected,
                      f.soc2, f.nist, f.recommendation, ilink("Affected Identities", "A1", "Filter by " + f.id) if f.items else "", f.evidence, "", "", "", ""])
    table(wf, ["ID", "Platform", "Area", "Check #", "Status", "Severity", "Finding", "Count", "Affected (first 8)", "SOC 2", "NIST 800-53",
               "Recommendation", "Details", "Evidence", "Owner", "Due date", "Jira", "Owner response"],
          frows, [16, 9, 15, 7, 13, 10, 50, 7, 50, 10, 16, 42, 22, 22, 16, 12, 10, 36], color_cols=(5, 6), yellow_cols=(15, 16, 17, 18),
          row_h=lambda r: min(200, max(42, 14 * (1 + max(len(r[6]) // 60, len(r[8]) // 60, len(r[11]) // 50)))))
    dv = DataValidation(type="list", formula1='"Pass,Fail,Needs Review,Pending"'); wf.add_data_validation(dv); dv.add(f"E{HDR + 1}:E{HDR + NF}")

    # ---------------- Affected Identities
    wi = wb.create_sheet("Affected Identities"); nav(wi, "Affected identities (filter the Finding column)")
    irows = []
    for f in FX:
        for i in f.items:
            irows.append([ilink("Findings", f"A{FROW[f.id]}", f.id), f.severity if not i.accepted else "Accepted", i.target, i.identity, i.detail, i.accepted, "", ""])
    table(wi, ["Finding", "Severity", "Target", "Identity", "Detail", "Accepted exception", "Owner", "Action (keep / remove)"], irows,
          [18, 11, 20, 42, 55, 40, 16, 16], color_cols=(2,), yellow_cols=(7, 8))

    # ---------------- Exceptions
    wx = wb.create_sheet("Exceptions"); nav(wx, "Accepted exceptions (allowlist from config)")
    used = {}
    for e in aud.exceptions_used:
        used.setdefault(e["identity"].lower(), []).append(f"{e['matched_check']}: " + ("Applied" if e["status"] == "active" else "Expired, still counted"))
    xrows = [[e["identity"], ", ".join(e["check"]) if isinstance(e["check"], list) else e["check"], e["reason"], e["owner"], str(e["expires"]),
              "; ".join(dict.fromkeys(used.get(e["identity"].lower(), []))) or "Not matched this run"]
             for e in cfg.get("accepted_exceptions") or []]
    table(wx, ["Identity", "Check ID", "Reason", "Owner", "Expires", "Status this run"], xrows, [42, 14, 60, 30, 12, 24])

    # ---------------- Criteria & Controls
    wc = wb.create_sheet("Criteria & Controls"); nav(wc, "Audit criteria and control mapping")
    table(wc, ["#", "Check", "Pass criterion", "SOC 2", "NIST 800-53"], [list(c) for c in CRITERIA], [6, 30, 70, 14, 24])

    # ---------------- Evidence Log
    we = wb.create_sheet("Evidence Log"); nav(we, "Evidence log (click a file to open it)")
    rel = os.path.relpath(Path(evidence_dir).resolve(), out.parent.resolve()).replace(os.sep, "/")
    erows = [[flink(f"{rel}/{p.name}", p.name), f"{p.stat().st_size:,} bytes", sha256(p)] for p in aud.ev.files]
    table(we, ["File", "Size", "SHA-256"], erows, [60, 14, 70])

    wb.save(out)
    return out
