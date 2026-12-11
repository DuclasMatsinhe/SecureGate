"""Build the SQJ LaTeX manuscript (Springer Nature sn-jnl, APA author-year) from the markdown master.

Usage: python3 build_latex.py paper.md num2key.json outdir
Writes outdir/manuscript.tex (and expects refs.bib, sn-jnl.cls, sn-apacite.bst, Fig1.eps, Fig2.eps there).
"""
import json, re, subprocess, sys
from pathlib import Path

src, mapfile, outdir = sys.argv[1], sys.argv[2], Path(sys.argv[3])
md = open(src).read()
num2key = json.load(open(mapfile))

# ---- split the master into parts -------------------------------------------------------------
title = re.search(r'^# (.+)$', md, re.M).group(1).strip()
abstract = md.split('## Abstract\n\n', 1)[1].split('\n', 1)[0].strip()
keywords = re.search(r'^\*\*Keywords:\*\* (.+)$', md, re.M).group(1).strip()
body = md[md.index('## 1 Introduction'):md.index('## Declarations')]
decl = md[md.index('## Declarations'):md.index('\n## References')]

def para(label):
    m = re.search(r'^\*\*' + re.escape(label) + r'[^*]*\*\* (.+)$', decl, re.M)
    return m.group(1).strip() if m else None

funding = para('Funding.')
competing = para('Competing interests.')
ethics = para('Ethics approval and consent to participate.')
data = para('Data availability.')
code = para('Code availability.')
ai_use = para('Use of generative AI.')
contrib = para('Author contributions (CRediT).')

# ---- body transformations (markdown level) ---------------------------------------------------
# section headings: drop the manual numbers, LaTeX numbers them
body = re.sub(r'^## \d+ (.+)$', lambda m: '# ' + m.group(1), body, flags=re.M)
body = re.sub(r'^### \d+\.\d+ (.+)$', lambda m: '## ' + m.group(1), body, flags=re.M)

# citations: [1], [2] or [1], [2], [3] -> \citep{...}
def cites(m):
    nums = re.findall(r'\d+', m.group(0))
    return '`\\citep{' + ','.join(num2key[n] for n in nums) + '}`{=latex}'
# in table rows, "Name et al. 2026 [6]" names the work twice; let \citet print it once
def table_cites(line):
    if not line.startswith('|'):
        return line
    def tc(m):
        nums = re.findall(r'\d+', m.group(3))
        keys = ','.join(num2key[n] for n in nums)
        name = m.group(1).strip()
        if name.endswith('et al.') or ' & ' in name or '/' in name:   # author names: author (year)
            return '| `\\citet{' + keys + '}`{=latex}'
        return '| ' + name + ' `\\citep{' + keys + '}`{=latex}'  # tool name: keep it
    return re.sub(r'\| ([^|\[]+?)(\s\d{4})?\s(\[\d+\](?:,\s*\[\d+\])*)(?=\s*\|)', tc, line, count=1)
body = '\n'.join(table_cites(l) for l in body.split('\n'))
body = re.sub(r'\[\d+\](?:,\s*\[\d+\])*(?!\()', cites, body)

# equations: $$ ... \qquad\qquad (n)$$ -> numbered equation environments
def eq(m):
    tex, n = m.group(1).strip(), m.group(2)
    return '\n```{=latex}\n\\begin{equation}\\label{eq' + n + '}\n' + tex + '\n\\end{equation}\n```\n'
body = re.sub(r'^\$\$(.+?)\s*\\qquad\\qquad \((\d)\)\$\$$', eq, body, flags=re.M)

# figures (captions without final punctuation, as SQJ asks)
FIG = {
    '1': 'SecureGate pipeline for one run: the policy file, scanner execution, evidence validation (highlighted), the decision, the run manifest, and the exit code that gates CI',
    '2': None,
}
def fig(m):
    n = m.group(1)
    cap = FIG[n] or re.sub(r'^Figure \d\.\s*', '', m.group(0)[len('[embedded content: '):-1]).rstrip('.')
    cap = re.sub(r'\s*·.*$', '', cap) if n == '1' and FIG[n] is None else cap
    return ('\n```{=latex}\n\\begin{figure}[t]\n\\centering\n\\includegraphics[width=\\textwidth]{Fig' + n + '}\n'
            '\\caption{' + cap.replace('%', '\\%') + '}\\label{fig' + n + '}\n\\end{figure}\n```\n')
body = re.sub(r'^\[embedded content: Figure (\d)\..*\]$', fig, body, flags=re.M)

# table captions: "*Table N. text.*" above a pipe table -> pandoc caption + label
def tabcap(m):
    n, text = m.group(1), m.group(2).rstrip('.').rstrip()
    return '\n: ' + text + ' {#tab' + n + '}\n'
caps = {}
def grab(m):
    caps[m.group(1)] = m.group(2).rstrip('.').rstrip()
    return '<<TABCAP' + m.group(1) + '>>'
body = re.sub(r'^\*Table (\d+)\. (.+?)\*$', grab, body, flags=re.M)
# move each caption marker to just after its table (pandoc table caption syntax)
lines = body.split('\n'); out = []; pending = None
for i, line in enumerate(lines):
    mm = re.fullmatch(r'<<TABCAP(\d+)>>', line.strip())
    if mm:
        pending = mm.group(1); continue
    out.append(line)
    if pending and line.startswith('|') and (i + 1 == len(lines) or not lines[i + 1].startswith('|')):
        out.append('')
        out.append('Table: ' + caps[pending] + ' {#tab' + pending + '}')
        pending = None
body = '\n'.join(out)

# in-text references to figures, tables and equations
body = re.sub(r'\bFigure (\d)\b', lambda m: '`Fig.~\\ref{fig' + m.group(1) + '}`{=latex}', body)
body = re.sub(r'\bFigures (\d) and (\d)\b', lambda m: '`Figs.~\\ref{fig' + m.group(1) + '} and~\\ref{fig' + m.group(2) + '}`{=latex}', body)
body = re.sub(r'\bTables (\d) and (\d)\b', lambda m: '`Tables~\\ref{tab' + m.group(1) + '} and~\\ref{tab' + m.group(2) + '}`{=latex}', body)
body = re.sub(r'\bTable (\d)\b', lambda m: '`Table~\\ref{tab' + m.group(1) + '}`{=latex}', body)

# give pipe-table columns widths proportional to their content (pandoc reads the dash counts)
def size_tables(text):
    out, block = [], []
    def flush():
        if not block: return
        rows = [[c.strip() for c in r.strip().strip('|').split('|')] for r in block]
        sep = [i for i, r in enumerate(rows) if all(re.fullmatch(r':?-{3,}:?', c) for c in r)]
        if sep:
            data = [r for i, r in enumerate(rows) if i != sep[0]]
            n = len(rows[sep[0]])
            def w(c):  # longest word or a share of the cell, whichever is larger
                txt = re.sub(r'`[^`]*`\{=latex\}', 'xxxxxxxxxxxxxxxx', c)
                return max(max((len(x) for x in txt.split()), default=1), len(txt) // 3)
            lens = [max(w(r[j]) for r in data if j < len(r)) for j in range(n)]
            block[sep[0]] = '|' + '|'.join('-' * max(3, L) for L in lens) + '|'
        out.extend(block); block.clear()
    for line in text.split('\n'):
        if line.startswith('|'):
            block.append(line)
        else:
            flush(); out.append(line)
    flush()
    return '\n'.join(out)
body = size_tables(body)
Path('/tmp/body_for_pandoc.md').write_text(body)
latex_body = subprocess.run(['pandoc', '/tmp/body_for_pandoc.md', '-f', 'markdown+tex_math_dollars+raw_attribute+table_captions+pipe_tables',
                             '-t', 'latex', '--wrap=preserve', '--columns=60'], check=True, capture_output=True, text=True).stdout
# pandoc writes table labels as \label{tabN} inside longtable captions
latex_body = re.sub(r' \\\{\\#(tab\d+)\\\}\}', r'}\\label{\1}', latex_body)
# a cell that starts with a long word cannot hyphenate it; give TeX a break point
latex_body = latex_body.replace('& Infrastructure and', '& Infra\\-structure and')

def tex(s):
    """Inline markdown text -> LaTeX via pandoc."""
    if s is None:
        return ''
    return subprocess.run(['pandoc', '-f', 'markdown', '-t', 'latex', '--wrap=preserve'], input=s,
                          capture_output=True, text=True, check=True).stdout.strip()

def strip_bold_title(s):
    return s

# ---- declarations ---------------------------------------------------------------------------
# split data/code availability into the template's separate headings
code_part = data
data_text = tex(data)

doc = r"""%% SecureGate manuscript for Software Quality Journal (Springer Nature sn-jnl template, Version 3, Oct 2023)
\documentclass[pdflatex,sn-apa]{sn-jnl}% APA author-year reference style

\usepackage{graphicx}%
\usepackage{multirow}%
\usepackage{amsmath,amssymb,amsfonts}%
\usepackage{xcolor}%
\usepackage{textcomp}%
\usepackage{booktabs}%
\usepackage{longtable}%
\usepackage{etoolbox}%
\AtBeginEnvironment{longtable}{\small}%
\usepackage{array}%
\usepackage{calc}%
\usepackage[T1]{fontenc}%
\usepackage{lmodern}%
\usepackage{url}%
\providecommand{\tightlist}{\setlength{\itemsep}{0pt}\setlength{\parskip}{0pt}}%
\newcommand{\real}[1]{\mathbb{R}}%
\def\LTcaptype{table}%
\raggedbottom

\begin{document}

\title[Evidence-aware security gating for CI/CD pipelines]{""" + tex(title) + r"""}

\author*[1]{\fnm{Dharmendrasinh} \sur{Zala}}\email{dharmendrasinh.zala@marwadieducation.edu.in}

\author[1]{\fnm{Duclas Argentina Francisco} \sur{Matsinhe}}

\affil*[1]{\orgdiv{Department of Information and Communication Technology, Faculty of Engineering and Technology}, \orgname{Marwadi University}, \orgaddress{\city{Rajkot}, \state{Gujarat}, \country{India}}}

\abstract{""" + tex(abstract) + r"""}

\keywords{""" + keywords.replace(', ', ', ') + r"""}

\maketitle

""" + latex_body + r"""

\backmatter

\section*{Declarations}

\bmhead{Funding} """ + tex(funding) + r"""

\bmhead{Competing interests} """ + tex(competing) + r"""

\bmhead{Ethics approval and consent to participate} """ + tex(ethics) + r"""

\bmhead{Consent for publication} Not applicable.

\bmhead{Author contributions} """ + tex(contrib) + r"""

\bmhead{Use of generative AI} """ + tex(ai_use) + r"""

\bmhead{Data availability} """ + tex(data) + r"""

\bmhead{Code availability} """ + tex(code) + r"""

\bmhead{ORCID} Dharmendrasinh Zala: 0000-0002-6247-9091; Duclas Argentina Francisco Matsinhe: 0009-0005-2339-7148.

\bibliography{refs}

\end{document}
"""
(outdir / 'manuscript.tex').write_text(doc)
print('written', outdir / 'manuscript.tex')
