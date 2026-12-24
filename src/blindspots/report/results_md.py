"""docs/RESULTS.md, docs/PATCHES.md and the generated block of README.md, from results/*.json."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

from .figures import CONFIG_ORDER, LABEL1, load, segment_counts

LEVEL_VI = {"informational": "thông tin", "low": "thấp", "medium": "trung bình", "high": "cao",
            "critical": "nghiêm trọng"}
MODE_VI = {"include": "include", "exclude-only": "chỉ loại trừ", "disabled": "include rỗng (tắt)",
           "not-configured": "không nhắc tới (không ghi)"}
VARIANT_VI = {"all": "mọi mức", "high": "cao + nghiêm trọng"}


def n(v) -> str:
    return f"{v:,}".replace(",", ".")


def pct(a, b, nd=1) -> str:
    if not b:
        return "–"
    v = 100.0 * a / b
    txt = f"{v:.2f}" if 0 < v < 1 else f"{v:.{nd}f}"
    return txt.replace(".", ",") + "%"


def num(v: float, nd=1) -> str:
    return f"{v:.{nd}f}".replace(".", ",")


def row_level(row) -> int:
    return -list(LEVEL_VI).index(row["level"])


def _cell(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def headline(r: dict) -> list[str]:
    st, rp = r["static"], r["replay"]
    N = st["rules"]
    cs = st["configs"]
    dead = {c: cs[c]["status"].get("dead", 0) for c in CONFIG_ORDER}
    cov = {c: cs[c]["status"].get("covered", 0) for c in CONFIG_ORDER}
    dhigh = {c: sum(cs[c]["by_level"].get(lv, {}).get("dead", 0) for lv in ("high", "critical")) for c in CONFIG_ORDER}
    bad = sum(len(rp["configs"][c]["validation"]["dead_rules_with_kept_alerts"]) +
              len(rp["configs"][c]["validation"]["covered_rules_losing_alerts"]) for c in CONFIG_ORDER)
    rep = r["repair"]
    lines = [
        f"- **{n(N)} luật Sigma** cho kênh Sysmon (SigmaHQ `{r['meta']['sigma'][:7]}`) được phân tích tĩnh dưới "
        f"**5 cấu hình Sysmon công khai**. Mỗi cấu hình khiến **{min(dead.values())}–{max(dead.values())} luật chết** "
        f"(được chứng minh là không sự kiện nào luật có thể cảnh báo được ghi lại), trong đó "
        f"{min(dhigh.values())}–{max(dhigh.values())} luật mức cao/nghiêm trọng; chỉ "
        f"{min(cov.values())}–{max(cov.values())} luật được chứng minh là phủ trọn.",
        f"- **Phát lại {n(rp['events'])} sự kiện Sysmon** của OTRF Security-Datasets "
        f"({rp['reference']['rules_firing']} luật có cảnh báo khi ghi mọi thứ): "
        + ("không luật \"chết\" nào còn giữ cảnh báo và không luật \"phủ trọn\" nào mất cảnh báo — không trường hợp "
           "nào trái với phân loại tĩnh." if bad == 0 else f"{bad} trường hợp trái với phân loại tĩnh."),
    ]
    rows = []
    for c in CONFIG_ORDER:
        a = rep[f"{c}+all"]
        p = rp["configs"][f"{c}+all"]
        rows.append(f"{LABEL1[c]}: {a['dead_before']} → {a['dead_after']} luật chết, sự kiện được ghi "
                    f"{num(rp['configs'][c]['events_kept_pct'], 2)}% → {num(p['events_kept_pct'], 2)}%, "
                    f"+{n(p['alerts_recovered'])} cảnh báo")
    stuck = sorted({i for k, v in rep.items() for i in v["still_dead"]})
    lines.append("- **Bản vá cấu hình tự sinh** (thêm include suy ra từ luật, thu hẹp loại trừ), được bộ phân tích "
                 "kiểm lại, không làm mất sự kiện nào đang được ghi: " + "; ".join(rows) + f". {len(stuck)} luật còn "
                 "chết vì chỉ sống được khi ghi toàn bộ một loại sự kiện — bản vá không tự bật cả loại.")
    return lines


def readme_table(r: dict) -> list[str]:
    st, rp, rep = r["static"], r["replay"], r["repair"]
    N = st["rules"]
    out = ["| Cấu hình | Quy tắc lọc | Phủ trọn | Một phần | Chết | % sự kiện ghi | % luật có cảnh báo còn kích hoạt "
           "| Chết sau vá |",
           "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for c in CONFIG_ORDER:
        s = st["configs"][c]["status"]
        p = rp["configs"][c]
        out.append(f"| {LABEL1[c]} | {n(st['configs'][c]['elements'])} | {n(s.get('covered', 0))} | "
                   f"{n(s.get('partial', 0))} | **{n(s.get('dead', 0))}** | {num(p['events_kept_pct'])}% | "
                   f"{num(p['rules_firing_pct'])}% | {rep[f'{c}+all']['dead_after']} |")
    out.append(f"\n*{n(N)} luật; số sự kiện và cảnh báo tính trên {n(rp['events'])} sự kiện Sysmon của "
               f"{rp['files']} bộ dữ liệu.*")
    return out


def results_md(r: dict) -> str:
    st, rp, rep, meta = r["static"], r["replay"], r["repair"], r["meta"]
    N = st["rules"]
    L: list[str] = ["# Kết quả", "",
                    "<!-- Tệp này được sinh bởi `blindspots report` từ results/*.json; đừng sửa tay. -->", ""]
    L += ["## Tóm tắt", ""] + headline(r) + [""]
    L += ["## 1. Dữ liệu và cấu hình", "",
          f"- SigmaHQ commit `{meta['sigma']}`: {n(N)} luật dành cho kênh `Microsoft-Windows-Sysmon/Operational` "
          f"(rules, rules-threat-hunting, rules-emerging-threats). Theo mức: "
          + ", ".join(f"{LEVEL_VI[k]} {n(v)}" for k, v in st["by_level"].items()) + ".",
          f"- OTRF Security-Datasets commit `{meta['security_datasets']}`: {rp['files']} bộ dữ liệu Windows, "
          f"{n(rp['events'])} sự kiện Sysmon được phát lại.", ""]
    L += ["| Cấu hình | Commit | Tệp | Quy tắc lọc | Schema | Giấy phép |", "|---|---|---|---:|---|---|"]
    for c in CONFIG_ORDER:
        m = meta["configs"][c]
        L.append(f"| {LABEL1[c]} | [`{m['commit'][:7]}`]({m['repo'].removesuffix('.git')}/blob/{m['commit']}/"
                 f"{m['path']}) | `{m['path']}` | {n(st['configs'][c]['elements'])} | {st['configs'][c]['schema']} "
                 f"| {m['license']} |")
    L += ["", "Chế độ ghi của từng loại sự kiện có luật Sigma (loại không nhắc tới thì Sysmon không ghi):", ""]
    cats = Counter()
    for row in r["verdicts"]:
        for e in row["event_ids"].split():
            cats[int(e)] += 1
    from ..sysmon import ID_TAG
    tags = sorted({ID_TAG[e] for e in cats if e in ID_TAG}, key=lambda t: min(e for e in ID_TAG if ID_TAG[e] == t))
    L += ["| Loại sự kiện | " + " | ".join(LABEL1[c] for c in CONFIG_ORDER) + " |",
          "|---|" + "---|" * len(CONFIG_ORDER)]
    for t in tags:
        L.append(f"| {t} | " + " | ".join(MODE_VI[st["configs"][c]["event_types"][t]] for c in CONFIG_ORDER) + " |")
    L += ["", "## 2. Phân loại tĩnh", "",
          "Mỗi luật được xếp vào một lớp, chứng minh bằng bộ giải SAT trên phép trừu tượng hoá chuỗi (docs/METHOD.md):",
          "**phủ trọn** — mọi sự kiện luật có thể cảnh báo đều được ghi; **chết** — không sự kiện nào như thế được "
          "ghi; **một phần** — có cả hai; **chưa quyết định** — bộ giải hết hạn mức tài nguyên.", "",
          "![Phân loại tĩnh](figures/fig1_classes.png)", "",
          "Hình 1. (a) Tỷ lệ luật theo lớp tĩnh dưới mỗi cấu hình; (b) số luật chết theo nguyên nhân. Một luật một phần "
          "\"chỉ do loại trừ\" có sự kiện bị quy tắc loại trừ bỏ; \"có khe include\" có sự kiện không khớp include nào; "
          "\"chết ở một số Event ID\" sống ở ID này nhưng chết ở ID khác (luật registry, file delete).", ""]
    L += ["| Cấu hình | Phủ trọn | Một phần: chỉ loại trừ | Một phần: có khe include | Một phần: chết ở vài ID "
          "| Chết | Chưa quyết định | Luật có lá xấp xỉ |", "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for c in CONFIG_ORDER:
        sc = segment_counts(st["configs"][c], r["verdicts"], c)
        s = st["configs"][c]["status"]
        L.append(f"| {LABEL1[c]} | {n(sc['covered'])} | {n(sc['exposed'])} | {n(sc['gap'])} | {n(sc['eid'])} | "
                 f"**{n(s.get('dead', 0))}** | {n(s.get('unknown', 0) + s.get('rule-unsat', 0))} | "
                 f"{st['configs'][c]['inexact_rules']} |")
    L += ["", "*Lá xấp xỉ: điều kiện ngoài phân mảnh chính xác (regex, CIDR, so sánh số, từ khoá…) được mã hoá "
          "thành biến tự do; điều này chỉ làm phép chứng minh \"chết\" và \"phủ trọn\" thận trọng hơn, không sai.*", ""]
    L += ["### Luật chết theo nguyên nhân và mức", "",
          "| Cấu hình | Loại sự kiện không nhắc tới | Include rỗng | Lọt mọi include | Bị loại trừ | Chết: nghiêm trọng "
          "| Chết: cao | Chết: trung bình | Chết: thấp/thông tin |", "|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for c in CONFIG_ORDER:
        d = st["configs"][c]["dead_causes"]
        bl = st["configs"][c]["by_level"]
        L.append(f"| {LABEL1[c]} | {d.get('not-configured', 0)} | {d.get('disabled', 0)} | {d.get('include', 0)} | "
                 f"{d.get('exclude', 0)} | {bl.get('critical', {}).get('dead', 0)} | {bl.get('high', {}).get('dead', 0)} "
                 f"| {bl.get('medium', {}).get('dead', 0)} | "
                 f"{bl.get('low', {}).get('dead', 0) + bl.get('informational', {}).get('dead', 0)} |")
    L += ["", "*Một luật có thể có nhiều nguyên nhân (ví dụ luật registry chết ở Event ID 12 vì loại trừ và ở 13 vì "
          "include), nên tổng các cột nguyên nhân có thể lớn hơn số luật chết.*", ""]
    L += ["### Luật chết theo nhóm logsource", ""]
    allcats = sorted({k for c in CONFIG_ORDER for k, v in st["configs"][c]["by_category"].items() if v.get("dead")},
                     key=lambda k: -sum(st["configs"][c]["by_category"].get(k, {}).get("dead", 0) for c in CONFIG_ORDER))
    L += ["| Nhóm (số luật) | " + " | ".join(LABEL1[c] for c in CONFIG_ORDER) + " |",
          "|---|" + "---:|" * len(CONFIG_ORDER)]
    for k in allcats:
        L.append(f"| `{k}` ({st['by_category'].get(k, 0)}) | " +
                 " | ".join(str(st["configs"][c]["by_category"].get(k, {}).get("dead", 0)) for c in CONFIG_ORDER) + " |")
    widely = []
    for row in r["verdicts"]:
        k = sum(row[c].startswith("dead") for c in CONFIG_ORDER)
        if k >= 4:
            widely.append((k, row))
    if widely:
        L += ["", "### Luật chết dưới ít nhất bốn trong năm cấu hình", "",
              "| Luật | Mức | Số cấu hình | Nguyên nhân (theo cấu hình) |", "|---|---|---:|---|"]
        for k, row in sorted(widely, key=lambda x: (-x[0], row_level(x[1]), x[1]["path"])):
            causes = "; ".join(f"{LABEL1[c]}: {row[c].split(':', 1)[1]}" for c in CONFIG_ORDER if row[c].startswith("dead"))
            L.append(f"| `{row['path']}` | {LEVEL_VI[row['level']]} | {k} | {causes} |")
    L += ["", "### Quy tắc loại trừ giết nhiều luật nhất", "",
          "Mỗi quy tắc dưới đây nằm trong lõi không thoả được (unsat core) của ít nhất một luật chết: bỏ hoặc thu hẹp "
          "nó là điều kiện cần để luật đó sống lại.", ""]
    L += ["| Cấu hình | Quy tắc (id) | Điều kiện | Số luật chết |", "|---|---|---|---:|"]
    for c in CONFIG_ORDER:
        for b in st["configs"][c]["blocking_exclusions"][:6]:
            L.append(f"| {LABEL1[c]} | `{b['element']}` | `{_cell(b['text'])}` | {b['rules']} |")
    L += ["", "## 3. Kiểm chứng bằng phát lại dữ liệu tấn công", "",
          f"Mỗi sự kiện Sysmon của bộ dữ liệu được khớp với mọi luật (cảnh báo tham chiếu: như thể mọi sự kiện đều được "
          f"ghi) rồi lọc qua từng cấu hình bằng bộ mô phỏng chính xác ngữ nghĩa lọc của Sysmon. Có "
          f"{n(rp['reference']['alerts'])} cảnh báo tham chiếu trên {n(rp['reference']['alert_events'])} sự kiện, "
          f"từ {rp['reference']['rules_firing']} luật.", "",
          "![Kiểm chứng bằng phát lại](figures/fig2_replay.png)", "",
          "Hình 2. (a) Tỷ lệ cảnh báo tham chiếu còn giữ, cộng theo lớp tĩnh của luật; \"–\" là lớp không có luật nào "
          "có cảnh báo. (b) Luật một phần có cảnh báo tham chiếu, chia theo phần cảnh báo cấu hình còn giữ: không cảnh "
          "báo nào, một phần, hay tất cả — phần lớn rơi vào hai đầu.", ""]
    L += ["| Cấu hình | % sự kiện ghi | % cảnh báo giữ | Luật còn kích hoạt | Luật chết còn cảnh báo "
          "| Luật phủ trọn mất cảnh báo |", "|---|---:|---:|---:|---:|---:|"]
    for c in CONFIG_ORDER:
        p = rp["configs"][c]
        v = p["validation"]
        L.append(f"| {LABEL1[c]} | {num(p['events_kept_pct'], 2)}% | {num(p['alerts_kept_pct'])}% | "
                 f"{p['rules_firing']}/{rp['reference']['rules_firing']} | {len(v['dead_rules_with_kept_alerts'])} | "
                 f"{len(v['covered_rules_losing_alerts'])} |")
    L += ["", "| Cấu hình | Lớp tĩnh | Luật có cảnh báo | Cảnh báo tham chiếu | Cảnh báo giữ |",
          "|---|---|---:|---:|---:|"]
    for c in CONFIG_ORDER:
        for s, d in rp["configs"][c]["by_static_status"].items():
            L.append(f"| {LABEL1[c]} | {s} | {d['rules']} | {n(d['alerts'])} | {n(d['kept'])} "
                     f"({pct(d['kept'], d['alerts'])}) |")
    L += ["", "![Đánh đổi khối lượng và phát hiện](figures/fig3_tradeoff.png)", "",
          "Hình 3. Mỗi cấu hình là một điểm: trục ngang là tỷ lệ sự kiện Sysmon của bộ dữ liệu được ghi (thang log), trục "
          "dọc là tỷ lệ luật có cảnh báo tham chiếu còn kích hoạt. Mũi tên chỉ tới cấu hình đã vá.", ""]
    L += ["## 4. Tự sinh bản vá cấu hình", "",
          "Với mỗi luật chết: nếu bị include chặn (hoặc loại sự kiện không được ghi), thêm các quy tắc include suy ra "
          "từ chính luật (luật kéo theo chúng, nên mọi sự kiện luật cảnh báo đều được ghi); nếu bị loại trừ chặn, thu "
          "hẹp quy tắc loại trừ `E` thành `E AND NOT N` với `N` là điều kiện trên một trường mà luật kéo theo, hoặc xoá "
          "`E` khi không có `N`. Cả hai phép sửa chỉ làm tập sự kiện được ghi lớn lên; bộ phân tích kiểm lại cấu hình "
          "đã vá sau mỗi vòng. Danh sách sửa đầy đủ: [PATCHES.md](PATCHES.md) và `results/repair.json`.", ""]
    L += ["| Cấu hình | Biến thể | Chết trước → sau | Vòng | Thu hẹp | Xoá | Nhóm include thêm | Quy tắc include thêm "
          "| Sự kiện thêm (so với gốc) | % sự kiện ghi: gốc → vá | Cảnh báo khôi phục | Luật hồi sinh có cảnh báo: "
          "tham chiếu → sau vá | Vi phạm đơn điệu |",
          "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for c in CONFIG_ORDER:
        for v in ("all", "high"):
            a = rep[f"{c}+{v}"]
            p = rp["configs"][f"{c}+{v}"]
            e = Counter(x["kind"] for x in a["edits"])
            L.append(f"| {LABEL1[c]} | {VARIANT_VI[v]} | {a['dead_before']} → {a['dead_after']} | {a['rounds']} | "
                     f"{e.get('narrow', 0)} | {e.get('remove', 0)} | {e.get('include', 0)} | {a['include_rules_added']} "
                     f"| +{n(p['events_added'])} ({pct(p['events_added'], rp['configs'][c]['events_kept'])}) | "
                     f"{num(rp['configs'][c]['events_kept_pct'], 2)}% → {num(p['events_kept_pct'], 2)}% | "
                     f"+{n(p['alerts_recovered'])} | {p['revived_rules_firing_in_reference']} → "
                     f"{p['revived_rules_firing_after_patch']} | {p['monotone_violations']} |")
    L += ["", "Sự kiện thêm theo Event ID (biến thể mọi mức / cao + nghiêm trọng):", ""]
    for c in CONFIG_ORDER:
        base = rp["configs"][c]["by_event_id"]
        parts = []
        for v in ("all", "high"):
            pt = rp["configs"][f"{c}+{v}"]["by_event_id"]
            add = sorted(((k, pt.get(k, 0) - base.get(k, 0)) for k in pt if pt.get(k, 0) != base.get(k, 0)),
                         key=lambda x: (-x[1], int(x[0])))
            parts.append(", ".join(f"ID {k}: +{n(d)}" for k, d in add) or "không có")
        L.append(f"- {LABEL1[c]}: {parts[0]} / {parts[1]}")
    rows = {row["rule_id"]: row for row in r["verdicts"]}
    stuck = sorted({i for k, v in rep.items() for i in v["still_dead"]}, key=lambda i: rows[i]["path"])
    if stuck:
        L += ["", "Luật vẫn chết sau vá: luật không kéo theo điều kiện nào trên trường (chỉ có `EventID`, hoặc chỉ có "
              "điều kiện phủ định), nên chỉ sống khi ghi *toàn bộ* loại sự kiện. Bản vá không tự bật cả một loại sự kiện "
              "(khối lượng có thể rất lớn) mà để người vận hành quyết định:", ""]
        for i in stuck:
            where = [f"{LABEL1[k.split('+')[0]]}" for k, v in rep.items() if i in v["still_dead"] and k.endswith("+all")]
            L.append(f"- `{rows[i]['path']}` (Event ID {rows[i]['event_ids']}, mức {LEVEL_VI[rows[i]['level']]}): "
                     f"{', '.join(where)}")
    L += ["", "## 5. Ghi chú dữ liệu", ""]
    rest = rp.get("event_type_restored", {})
    excl = rp.get("excluded_event_type_unknown", {})
    L.append("- Một số bản ghi NXLog trong bộ dữ liệu mất trường `EventType` của Sysmon (NXLog ghi đè bằng trường "
             "cùng tên của nó, sau đó bị đổi thành `EventTypeOrignal`). Với Event ID mà `EventType` cố định theo ID, "
             "giá trị được khôi phục: " + (", ".join(f"ID {k}: {n(v)}" for k, v in rest.items()) or "không có") +
             ". Bản ghi Event ID 12 (CreateKey/DeleteKey/DeleteValue) không khôi phục được nên bị loại khỏi phát lại: "
             + (", ".join(f"ID {k}: {n(v)}" for k, v in excl.items()) or "không có") + ".")
    fo = rp.get("fields_outside_schema", {})
    names = sorted({f for v in fo.values() for f in v})
    L.append("- Kiểm tra danh sách trường của schema (dùng để sinh bản vá) với sự kiện Sysmon của bộ dữ liệu: mọi trường "
             "dữ liệu sự kiện đều có trong schema; ngoài schema chỉ còn " + (", ".join(f"`{x}`" for x in names) or
                                                                             "không có trường nào") +
             " — trường do pipeline thu thập thêm (`type`; `ProcessId` trong bản ghi NXLog của Event ID 8 và 10, cùng "
             "giá trị với `SourceProcessId` ở bản ghi đã xem) hoặc lỗi hiển thị thông điệp (`ERROR_EVT_UNRESOLVED`), "
             "không phải trường Sysmon lọc được.")
    L.append(f"- Bản ghi thuộc các kênh khác (Security, PowerShell…) không dùng: {n(rp['other_channel_events'])}.")
    L.append(f"- Phiên bản: Python {meta['versions']['python']}, z3-solver {meta['versions']['z3-solver']}, "
             f"pySigma {meta['versions']['pySigma']}.")
    return "\n".join(L) + "\n"


def patches_md(r: dict) -> str:
    rep, st = r["repair"], r["static"]
    L = ["# Bản vá tự sinh cho năm cấu hình", "",
         "<!-- Tệp này được sinh bởi `blindspots report` từ results/repair.json; đừng sửa tay. -->", "",
         "Mỗi mục là một phép sửa của biến thể \"mọi mức\". `narrow` thêm điều kiện phủ định vào quy tắc loại trừ "
         "(theo id của tệp gốc); `remove` xoá quy tắc; `include` thêm một nhóm include mới. Cấu hình đã vá đầy đủ "
         "được sinh lại bằng `make experiment` (thư mục `.cache/patches/`) hoặc `blindspots check … --patch`.", ""]
    for c in CONFIG_ORDER:
        a = rep[f"{c}+all"]
        texts = {b["element"]: b["text"] for b in st["configs"][c]["blocking_exclusions"]}
        L += [f"## {LABEL1[c]}", "", f"Luật chết {a['dead_before']} → {a['dead_after']} sau {a['rounds']} vòng.", ""]
        for e in a["edits"]:
            if e["kind"] == "include":
                alts = e["conditions"]
                L.append(f"- **include** `{e['target']}`: {len(alts)} quy tắc cho {len(e['rules'])} luật, ví dụ: "
                         + "; ".join("`" + _cell(" AND ".join(x)) + "`" for x in alts[:4]) + ("; …" if len(alts) > 4
                                                                                             else ""))
            else:
                orig = texts.get(e["target"], "")
                extra = " AND ".join(e["conditions"][0]) if e["conditions"] and e["conditions"][0] else ""
                what = f"thêm `AND {_cell(extra)}`" if e["kind"] == "narrow" else "xoá"
                L.append(f"- **{e['kind']}** `{e['target']}` (`{_cell(orig)}`): {what} — cho {len(e['rules'])} luật")
        L.append("")
    return "\n".join(L)


def _replace_block(text: str, name: str, lines: list[str]) -> str:
    pat = re.compile(rf"(<!-- BEGIN:{name} -->\n).*?(<!-- END:{name} -->)", re.S)
    return pat.sub(lambda m: m.group(1) + "\n".join(lines) + "\n" + m.group(2), text)


def build(results, root=".") -> None:
    results, root = Path(results), Path(root)
    r = load(results)
    (root / "docs").mkdir(exist_ok=True)
    (root / "docs" / "RESULTS.md").write_text(results_md(r), encoding="utf-8")
    (root / "docs" / "PATCHES.md").write_text(patches_md(r), encoding="utf-8")
    readme = root / "README.md"
    if readme.exists():
        text = readme.read_text(encoding="utf-8")
        text = _replace_block(text, "headline", headline(r))
        text = _replace_block(text, "table", readme_table(r))
        readme.write_text(text, encoding="utf-8")
