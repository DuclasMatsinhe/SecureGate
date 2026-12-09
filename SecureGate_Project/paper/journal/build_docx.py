"""Build the formatted Word manuscript from the revised markdown.
Usage: python3 build_docx.py paper.md out.docx"""
import re, sys, subprocess
from docx import Document
from docx.shared import Pt, Cm, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_LINE_SPACING
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

src, out = sys.argv[1], sys.argv[2]
FIG = '/home/claude/securegate/SecureGate_Project/paper/figures/'
md = open(src).read()
md = re.sub(r'^\[embedded content: (Figure 1\.[^\]]*?)( ·[^\]]*)?\]$',
            lambda m: f'![Figure 1. SecureGate pipeline for one run: the policy file, scanner execution, evidence validation (highlighted), the decision, the run manifest, and the exit code that gates CI.]({FIG}fig1_pipeline.png){{width=6.2in}}', md, flags=re.M)
md = re.sub(r'^\[embedded content: (Figure 2\.[^\]]*\))\]$',
            lambda m: f'![{m.group(1)}]({FIG}fig2_silent_pass.png){{width=6.2in}}', md, flags=re.M)
assert '[embedded content' not in md
md = md.replace('\\_', '_')
open('/tmp/build_in.md', 'w').write(md)
subprocess.run(['pandoc', '/tmp/build_in.md', '-f', 'markdown+tex_math_dollars', '-o', '/tmp/build_raw.docx'], check=True)

d = Document('/tmp/build_raw.docx')
FONT = 'Times New Roman'

def set_font(run, size=None, bold=None):
    run.font.name = FONT
    rpr = run._element.get_or_add_rPr()
    rf = rpr.find(qn('w:rFonts'))
    if rf is None:
        rf = OxmlElement('w:rFonts'); rpr.insert(0, rf)
    for a in ('w:ascii', 'w:hAnsi', 'w:cs', 'w:eastAsia'):
        rf.set(qn(a), FONT)
    if size: run.font.size = Pt(size)
    if bold is not None: run.font.bold = bold
    run.font.color.rgb = RGBColor(0, 0, 0)

for st in d.styles:
    try:
        st.font.name = FONT; st.font.color.rgb = RGBColor(0, 0, 0)
    except Exception:
        pass

sec = d.sections[0]
sec.page_height, sec.page_width = Cm(29.7), Cm(21.0)
for side in ('left_margin', 'right_margin', 'top_margin', 'bottom_margin'):
    setattr(sec, side, Cm(2.54))

def fld(par, instr):
    r = par.add_run(); set_font(r, 10)
    for t, txt in (('begin', None), (None, instr), ('separate', None), (None, '1'), ('end', None)):
        if t:
            e = OxmlElement('w:fldChar'); e.set(qn('w:fldCharType'), t); r._element.append(e)
        elif txt == '1':
            tt = OxmlElement('w:t'); tt.text = '1'; r._element.append(tt)
        else:
            it = OxmlElement('w:instrText'); it.set(qn('xml:space'), 'preserve'); it.text = f' {txt} '; r._element.append(it)

hp = sec.header.paragraphs[0]; hp.text = ''
hr = hp.add_run(sys.argv[3] if len(sys.argv) > 3 else 'Evidence-Aware Security Gating for CI/CD Pipelines'); set_font(hr, 10); hr.italic = True
hp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
fp = sec.footer.paragraphs[0]; fp.text = ''; fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
fld(fp, 'PAGE')

in_refs = False
for p in d.paragraphs:
    sname = p.style.name
    if sname.startswith('Heading') and p.text.strip() == 'References': in_refs = True
    pf = p.paragraph_format
    pf.line_spacing_rule = WD_LINE_SPACING.ONE_POINT_FIVE
    is_head = sname.startswith('Heading') or sname == 'Title'
    is_caption = sname in ('Image Caption', 'Caption') or (p.text.startswith('Table ') and all(r.italic for r in p.runs if r.text.strip()))
    if sname == 'Title':
        pf.alignment = WD_ALIGN_PARAGRAPH.CENTER
    elif is_head or is_caption or sname == 'Captioned Figure' or p._element.find('.//' + qn('w:drawing')) is not None:
        pf.alignment = WD_ALIGN_PARAGRAPH.CENTER if not is_head else WD_ALIGN_PARAGRAPH.LEFT
    elif p._element.find('.//' + qn('m:oMathPara')) is not None:
        pf.alignment = WD_ALIGN_PARAGRAPH.CENTER
    else:
        pf.alignment = WD_ALIGN_PARAGRAPH.LEFT if in_refs else WD_ALIGN_PARAGRAPH.JUSTIFY
    if is_head:
        pf.keep_with_next = True; pf.space_before = Pt(12); pf.space_after = Pt(6)
    else:
        pf.space_after = Pt(6)
    if is_caption: pf.keep_with_next = p.text.startswith('Table')
    size = 16 if sname == 'Title' else 14 if is_head else 11 if is_caption else 12
    for r in list(p.runs):
        set_font(r, size, True if is_head else None)
        if '{{' in r.text:
            parts = re.split(r'(\{\{[A-Z_]+\}\})', r.text)
            r.text = parts[0]
            anchor = r._element
            for part in parts[1:]:
                if not part: continue
                import copy
                ne = copy.deepcopy(r._element); anchor.addnext(ne); anchor = ne
                from docx.text.run import Run
                nr = Run(ne, p); nr.text = part
                if part.startswith('{{'):
                    nr.font.highlight_color = 7  # yellow: field the authors must fill in

BODY = 9026
for t in d.tables:
    tbl = t._tbl
    tblPr = tbl.tblPr
    for tag in ('w:tblW', 'w:jc', 'w:tblBorders', 'w:tblLayout'):
        e = tblPr.find(qn(tag))
        if e is not None: tblPr.remove(e)
    w = OxmlElement('w:tblW'); w.set(qn('w:w'), str(BODY)); w.set(qn('w:type'), 'dxa')
    jc = OxmlElement('w:jc'); jc.set(qn('w:val'), 'center')
    b = OxmlElement('w:tblBorders')
    for side in ('top', 'left', 'bottom', 'right', 'insideH', 'insideV'):
        e = OxmlElement(f'w:{side}'); e.set(qn('w:val'), 'single'); e.set(qn('w:sz'), '4'); e.set(qn('w:color'), '000000'); b.append(e)
    lay = OxmlElement('w:tblLayout'); lay.set(qn('w:type'), 'fixed')
    # schema order inside tblPr: tblStyle, ..., tblW, jc, ..., tblBorders, ..., tblLayout, ..., tblLook
    style = tblPr.find(qn('w:tblStyle'))
    pos = list(tblPr).index(style) + 1 if style is not None else 0
    for e in (w, jc, b, lay):
        tblPr.insert(pos, e); pos += 1
    ncol = len(t.columns)
    lens = [max(len(c.text) for c in col.cells) + 4 for col in t.columns]
    minw = [max(900, 125 * max((len(w_) for c in col.cells for w_ in c.text.split()), default=4) + 200) for col in t.columns]
    grid = tbl.tblGrid
    for gc in list(grid): grid.remove(gc)
    tot = sum(lens); widths = [max(mw, int(BODY * l / tot)) for l, mw in zip(lens, minw)]
    over = sum(widths) - BODY
    if over > 0:
        flex = [i for i in range(len(widths)) if widths[i] > minw[i]]
        room = sum(widths[i] - minw[i] for i in flex)
        for i in flex: widths[i] -= int(over * (widths[i] - minw[i]) / room)
    widths[-1] += BODY - sum(widths)
    for wd in widths:
        gc = OxmlElement('w:gridCol'); gc.set(qn('w:w'), str(wd)); grid.append(gc)
    for ri, row in enumerate(t.rows):
        trPr = row._tr.get_or_add_trPr()
        cs = OxmlElement('w:cantSplit'); trPr.append(cs)
        for ci, cell in enumerate(row.cells):
            cell.width = Cm(widths[ci] / 567)
            for p in cell.paragraphs:
                p.paragraph_format.line_spacing = 1.0
                p.paragraph_format.space_after = Pt(2)
                p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
                if ri < len(t.rows) - 1: p.paragraph_format.keep_with_next = True
                for r in p.runs:
                    set_font(r, 10, True if ri == 0 else None)

d.settings.element.find(qn('w:zoom')) is None and d.settings.element.append(OxmlElement('w:zoom'))
z = d.settings.element.find(qn('w:zoom')); z.set(qn('w:percent'), '100')
d.save(out)
print('saved', out)

# ---- schema clean-up (pandoc and python-docx element order) ----
import zipfile, shutil
from lxml import etree
W = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'
M = 'http://schemas.openxmlformats.org/officeDocument/2006/math'
def q(ns, t): return '{%s}%s' % (ns, t)
PPR_ORDER = ['pStyle','keepNext','keepLines','pageBreakBefore','framePr','widowControl','numPr','suppressLineNumbers','pBdr','shd','tabs','suppressAutoHyphens','kinsoku','wordWrap','overflowPunct','topLinePunct','autoSpaceDE','autoSpaceDN','bidi','adjustRightInd','snapToGrid','spacing','ind','contextualSpacing','mirrorIndents','suppressOverlap','jc','textDirection','textAlignment','textboxTightWrap','outlineLvl','divId','cnfStyle','rPr','sectPr','pPrChange']
TCPR_ORDER = ['cnfStyle','tcW','gridSpan','hMerge','vMerge','tcBorders','shd','noWrap','tcMar','textDirection','tcFitText','vAlign','hideMark']
SETTINGS_ORDER = 'writeProtection view zoom removePersonalInformation removeDateAndTime doNotDisplayPageBoundaries displayBackgroundShape printPostScriptOverText printFractionalCharacterWidth printFormsData embedTrueTypeFonts embedSystemFonts saveSubsetFonts saveFormsData mirrorMargins alignBordersAndEdges bordersDoNotSurroundHeader bordersDoNotSurroundFooter gutterAtTop hideSpellingErrors hideGrammaticalErrors activeWritingStyle proofState formsDesign attachedTemplate linkStyles stylePaneFormatFilter stylePaneSortMethod documentType mailMerge revisionView trackRevisions doNotTrackMoves doNotTrackFormatting documentProtection autoFormatOverride styleLockTheme styleLockQFSet defaultTabStop autoHyphenation consecutiveHyphenLimit hyphenationZone doNotHyphenateCaps showEnvelope summaryLength clickAndTypeStyle defaultTableStyle evenAndOddHeaders bookFoldRevPrinting bookFoldPrinting bookFoldPrintingSheets drawingGridHorizontalSpacing drawingGridVerticalSpacing displayHorizontalDrawingGridEvery displayVerticalDrawingGridEvery doNotUseMarginsForDrawingGridOrigin drawingGridHorizontalOrigin drawingGridVerticalOrigin doNotShadeFormData noPunctuationKerning characterSpacingControl printTwoOnOne strictFirstAndLastChars noLineBreaksAfter noLineBreaksBefore savePreviewPicture doNotValidateAgainstSchema saveInvalidXml ignoreMixedContent alwaysShowPlaceholderText doNotDemarcateInvalidXml saveXmlDataOnly useXSLTWhenSaving saveThroughXslt showXMLTags alwaysMergeEmptyNamespace updateFields hdrShapeDefaults footnotePr endnotePr compat docVars rsids mathPr attachedSchema themeFontLang clrSchemeMapping doNotIncludeSubdocsInStats doNotAutoCompressPictures forceUpgrade captions readModeInkLockDown smartTagType schemaLibrary shapeDefaults doNotEmbedSmartTags decimalSymbol listSeparator'.split()
STYLE_ORDER = ['name','aliases','basedOn','next','link','autoRedefine','hidden','uiPriority','semiHidden','unhideWhenUsed','qFormat','locked','personal','personalCompose','personalReply','rsid','pPr','rPr','tblPr','trPr','tcPr','tblStylePr']
def reorder(el, order):
    kids = list(el)
    def key(k):
        ln = etree.QName(k).localname
        return order.index(ln) if ln in order else len(order)
    kids.sort(key=key)
    for k in kids: el.remove(k)
    for k in kids: el.append(k)
tmp = out + '.tmp'
zin = zipfile.ZipFile(out); zout = zipfile.ZipFile(tmp, 'w', zipfile.ZIP_DEFLATED)
for item in zin.infolist():
    data = zin.read(item.filename)
    if item.filename in ('word/document.xml', 'word/styles.xml', 'word/numbering.xml', 'word/settings.xml'):
        root = etree.fromstring(data)
        for ppr in root.iter(q(W, 'pPr')): reorder(ppr, PPR_ORDER)
        for tcpr in root.iter(q(W, 'tcPr')): reorder(tcpr, TCPR_ORDER)
        if item.filename == 'word/styles.xml':
            for st in root.iter(q(W, 'style')): reorder(st, STYLE_ORDER)
        for mc in root.iter(q(M, 'mcPr')): reorder(mc, ['count', 'mcJc'])
        for pm in root.iter(q(W, 'pgMar')):
            for a_, v_ in (('gutter', '0'), ('header', '708'), ('footer', '708')):
                pm.set(q(W, a_), pm.get(q(W, a_), v_))
        for dpr in root.iter(q(M, 'dPr')): reorder(dpr, ['begChr', 'sepChr', 'endChr', 'grow', 'shp', 'ctrlPr'])
        for mrpr in root.iter(q(M, 'rPr')):
            if mrpr.find(q(M, 'nor')) is not None:
                for t_ in ('sty', 'scr'):
                    e_ = mrpr.find(q(M, t_))
                    if e_ is not None: mrpr.remove(e_)
            reorder(mrpr, ['lit', 'nor', 'scr', 'sty', 'brk', 'aln'])
        for ns_ in root.iter(q(W, 'nsid')):
            v = ns_.get(q(W, 'val')); ns_.set(q(W, 'val'), v.zfill(8)[-8:].upper())
        if item.filename == 'word/settings.xml':
            reorder(root, SETTINGS_ORDER)
        data = etree.tostring(root, xml_declaration=True, encoding='UTF-8', standalone=True)
    zout.writestr(item, data)
zout.close(); zin.close(); shutil.move(tmp, out)
print('cleaned')
