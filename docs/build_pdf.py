#!/usr/bin/env python3
"""Assemble cover + TOC + manual body into one HTML and render MANUAL.pdf (weasyprint)."""
import re, pathlib
from weasyprint import HTML

HERE = pathlib.Path(__file__).parent
cover = (HERE / "_cover.html").read_text()
manual = (HERE / "_manual.html").read_text()

# --- extract inner <body> of each ---
def body(html):
    return re.search(r"<body[^>]*>(.*)</body>", html, re.S).group(1)

cover_body = body(cover)
manual_body = body(manual)

# --- add ids to h1s and build a TOC ---
sections = re.findall(r"<h1>(\d+)\.\s*([^<]+)</h1>", manual_body)
def add_id(m):
    num = m.group(1)
    return f'<h1 id="sec{num}">{num}. {m.group(2)}</h1>'
manual_body = re.sub(r"<h1>(\d+)\.\s*([^<]+)</h1>", add_id, manual_body)
toc_items = "\n".join(
    f'<li><a href="#sec{n}"><span class="tn">{n}.</span> {t.strip()}</a></li>'
    for n, t in sections)

css = """
@page { size: A4; margin: 18mm 16mm 16mm 16mm;
  @bottom-center { content: "Vanguard-RedSim — Engineering & Operations Manual   ·   " counter(page);
                   font-size: 7.5pt; color: #8899aa; } }
@page cover { margin: 0; @bottom-center { content: none; } }
@page toc  { @bottom-center { content: none; } }
.coverpage { page: cover; }
.tocpage { page: toc; page-break-after: always; }
.coverpage { background:#0a0e14; color:#e6edf3; height:263mm; padding:60mm 20mm 0 20mm;
  text-align:center; font-family:'Helvetica Neue',Arial,sans-serif; }
.coverpage .brand{font-size:46px;font-weight:800;} .coverpage .brand span{color:#4aa3ff;}
.coverpage .sub{font-size:19px;color:#9fb0c3;margin-top:8px;}
.coverpage .rule{width:110px;height:3px;background:#4aa3ff;margin:26px auto;}
.coverpage .meta{font-size:13px;color:#8899aa;line-height:1.9;}
.coverpage .tag{margin-top:36px;font-size:11px;color:#6b7688;line-height:1.6;}
.tocpage h2{font-size:17pt;color:#0b2e52;border-bottom:3px solid #4aa3ff;padding-bottom:5px;}
.tocpage ul{list-style:none;padding:0;margin-top:16px;font-size:12pt;line-height:2.1;}
.tocpage a{color:#1a4d7a;text-decoration:none;}
.tocpage .tn{display:inline-block;width:28px;color:#4aa3ff;font-weight:700;}
"""

# pull the manual's own <style> too
manual_style = re.search(r"<style>(.*)</style>", manual, re.S).group(1)

html = f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<style>{manual_style}\n{css}</style></head><body>
<div class="coverpage">{re.search(r'<div class="wrap">(.*)</div>', cover_body, re.S).group(1)}</div>
<div class="tocpage"><h2>Contents</h2><ul>{toc_items}</ul></div>
{manual_body}
</body></html>"""

out = HERE / "MANUAL.pdf"
HTML(string=html, base_url=str(HERE)).write_pdf(str(out))
print("wrote", out)
