import re
from docx import Document
from docx.shared import Pt, Inches, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.section import WD_SECTION
from docx.oxml.ns import qn
from docx.oxml import OxmlElement
import content as C

TNR = "Times New Roman"
doc = Document()
st = doc.styles["Normal"]; st.font.name = TNR; st.font.size = Pt(10)
st.element.rPr.rFonts.set(qn("w:eastAsia"), TNR)
pf = st.paragraph_format; pf.space_before = Pt(0); pf.space_after = Pt(0); pf.line_spacing = 1.0

sec = doc.sections[0]
sec.page_width, sec.page_height = Inches(8.5), Inches(11)
sec.top_margin, sec.bottom_margin = Inches(0.75), Inches(1.0)
sec.left_margin = sec.right_margin = Inches(0.625)

def run(p, text, size=None, bold=None, italic=None, font=TNR, caps=False):
    r = p.add_run(text); r.font.name = font
    r._element.get_or_add_rPr().get_or_add_rFonts().set(qn("w:eastAsia"), font)
    if size: r.font.size = Pt(size)
    if bold is not None: r.bold = bold
    if italic is not None: r.italic = italic
    if caps: r.font.small_caps = True
    r.font.color.rgb = RGBColor(0, 0, 0)
    return r

def rich(p, text, size=10, base_bold=False, base_italic=False):
    for part in re.split(r"(\*\*[^*]+\*\*|\*[^*]+\*|`[^`]+`)", text):
        if not part: continue
        if part.startswith("**"): run(p, part[2:-2], size, True, base_italic)
        elif part.startswith("`"): run(p, part[1:-1], size - 1, base_bold, base_italic, font="Courier New")
        elif part.startswith("*"): run(p, part[1:-1], size, base_bold, True)
        else: run(p, part, size, base_bold, base_italic)

def para(align=WD_ALIGN_PARAGRAPH.JUSTIFY, indent=0.125, before=0, after=0):
    p = doc.add_paragraph(); f = p.paragraph_format
    p.alignment = align; f.first_line_indent = Inches(indent); f.space_before = Pt(before); f.space_after = Pt(after)
    return p

# ---- title and authors (one column)
p = para(WD_ALIGN_PARAGRAPH.CENTER, 0, 0, 12); run(p, C.TITLE, 24)
t = doc.add_table(rows=1, cols=len(C.AUTHORS)); t.autofit = True
for cell, (name, aff) in zip(t.rows[0].cells, C.AUTHORS):
    cp = cell.paragraphs[0]; cp.alignment = WD_ALIGN_PARAGRAPH.CENTER; run(cp, name, 11)
    for line in aff.split("\n"):
        q = cell.add_paragraph(); q.alignment = WD_ALIGN_PARAGRAPH.CENTER; run(q, line, 10, italic=(line != "[email]"))
p = para(WD_ALIGN_PARAGRAPH.CENTER, 0, 0, 6)

# ---- two columns from here
s2 = doc.add_section(WD_SECTION.CONTINUOUS)
cols = s2._sectPr.xpath("./w:cols")
c = cols[0] if cols else OxmlElement("w:cols")
if not cols: s2._sectPr.append(c)
c.set(qn("w:num"), "2"); c.set(qn("w:space"), str(int(0.25 * 1440)))

p = para(indent=0.125, after=6); run(p, "Abstract—", 9, True, True); run(p, C.ABSTRACT, 9, True)
p = para(indent=0.125, after=8); run(p, "Index Terms—", 9, True, True); run(p, C.KEYWORDS, 9, True)

def heading(text):
    p = para(WD_ALIGN_PARAGRAPH.CENTER, 0, 8, 4); p.paragraph_format.keep_with_next = True
    num, _, rest = text.partition(" ")
    run(p, num + " ", 10); run(p, rest, 10, caps=True)

def heading2(text):
    p = para(WD_ALIGN_PARAGRAPH.LEFT, 0, 6, 2); p.paragraph_format.keep_with_next = True
    run(p, text, 10, italic=True)

def borders(tbl):
    tblPr = tbl._element.tblPr
    b = OxmlElement("w:tblBorders")
    for e, v in (("top", "single"), ("left", "nil"), ("bottom", "single"), ("right", "nil"), ("insideH", "nil"), ("insideV", "nil")):
        x = OxmlElement("w:" + e); x.set(qn("w:val"), v); x.set(qn("w:sz"), "6"); x.set(qn("w:color"), "000000"); b.append(x)
    tblPr.append(b)

def table(num, title, header, rows, widths):
    p = para(WD_ALIGN_PARAGRAPH.CENTER, 0, 6, 0); p.paragraph_format.keep_with_next = True; run(p, f"TABLE {num}", 8, caps=True)
    p = para(WD_ALIGN_PARAGRAPH.CENTER, 0, 0, 3); p.paragraph_format.keep_with_next = True; run(p, title, 8, caps=True)
    t = doc.add_table(rows=1 + len(rows), cols=len(header))
    tblPr = t._element.tblPr
    tw = tblPr.find(qn("w:tblW"))
    if tw is None: tw = OxmlElement("w:tblW"); tblPr.append(tw)
    tw.set(qn("w:type"), "dxa"); tw.set(qn("w:w"), str(int(sum(widths) * 1440)))
    jc = OxmlElement("w:jc"); jc.set(qn("w:val"), "center"); tblPr.append(jc)
    borders(t)
    lay = OxmlElement("w:tblLayout"); lay.set(qn("w:type"), "fixed"); tblPr.append(lay)
    order = ["tblStyle", "tblpPr", "tblOverlap", "bidiVisual", "tblStyleRowBandSize", "tblStyleColBandSize", "tblW", "jc",
             "tblCellSpacing", "tblInd", "tblBorders", "shd", "tblLayout", "tblCellMar", "tblLook"]
    kids = list(tblPr)
    for k in kids: tblPr.remove(k)
    for k in sorted(kids, key=lambda e: order.index(e.tag.split("}")[1]) if e.tag.split("}")[1] in order else 99): tblPr.append(k)
    for gc, w in zip(t._element.find(qn("w:tblGrid")).findall(qn("w:gridCol")), widths):
        gc.set(qn("w:w"), str(int(w * 1440)))
    for i, row in enumerate([header] + rows):
        tr = t.rows[i]._tr; trPr = tr.get_or_add_trPr(); trPr.append(OxmlElement("w:cantSplit"))
        for j, val in enumerate(row):
            cell = t.rows[i].cells[j]; cell.width = Inches(widths[j])
            cp = cell.paragraphs[0]; cp.alignment = WD_ALIGN_PARAGRAPH.LEFT
            cp.paragraph_format.keep_with_next = i < len(rows)
            rich(cp, val, 8, base_bold=(i == 0))
            if i == 0:  # rule under header
                tcPr = cell._tc.get_or_add_tcPr(); tb = OxmlElement("w:tcBorders"); bt = OxmlElement("w:bottom")
                bt.set(qn("w:val"), "single"); bt.set(qn("w:sz"), "4"); bt.set(qn("w:color"), "000000"); tb.append(bt); tcPr.append(tb)
    p = para(indent=0, after=4)

fig_no = 0
for title, items in C.SECTIONS:
    heading(title)
    first = True
    for it in items:
        kind = it[0]
        if kind == "h2": heading2(it[1]); first = True; continue
        if kind == "p":
            p = para(indent=0.125); rich(p, it[1])
        elif kind == "b":
            p = para(indent=0, after=2); p.paragraph_format.left_indent = Inches(0.15); rich(p, it[1])
        elif kind == "table":
            table(*it[1:])
        elif kind == "fig":
            fig_no += 1
            p = para(WD_ALIGN_PARAGRAPH.CENTER, 0, 6, 2); p.paragraph_format.keep_with_next = True
            p.add_run().add_picture(it[1], width=Inches(3.4))
            p = para(WD_ALIGN_PARAGRAPH.JUSTIFY, 0, 0, 6); run(p, f"Fig. {fig_no}. ", 8); run(p, it[2], 8)

heading("References")
for i, ref in enumerate(C.REFERENCES, 1):
    p = para(WD_ALIGN_PARAGRAPH.JUSTIFY, 0, 0, 1)
    p.paragraph_format.left_indent = Inches(0.25); p.paragraph_format.first_line_indent = Inches(-0.25)
    run(p, f"[{i}]\t", 8); run(p, ref, 8)
    p.paragraph_format.tab_stops.add_tab_stop(Inches(0.25))

# draft page numbers in the footer (remove for camera-ready)
for s in doc.sections[:1]:
    fp = s.footer.paragraphs[0]; fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = fp.add_run(); f1 = OxmlElement("w:fldChar"); f1.set(qn("w:fldCharType"), "begin"); r._element.append(f1)
    r2 = fp.add_run(); it = OxmlElement("w:instrText"); it.set(qn("xml:space"), "preserve"); it.text = "PAGE"; r2._element.append(it)
    r3 = fp.add_run(); f2 = OxmlElement("w:fldChar"); f2.set(qn("w:fldCharType"), "end"); r3._element.append(f2)
    for x in (r, r2, r3): x.font.size = Pt(9); x.font.name = TNR
z = doc.settings.element.find(qn("w:zoom"))
if z is not None: z.set(qn("w:percent"), "100")
doc.core_properties.title = C.TITLE
doc.core_properties.author = "Duclas Argentina Francisco Matsinhe; Dharmendrasinh Zala"
doc.save("SecureGate_Conference_Paper_Draft_2026-12-02.docx")
print("saved")
