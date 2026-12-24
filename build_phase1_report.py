"""
CY261 Term Project - Phase 1 report builder.

Re-runs both Phase 1 analyses (by importing vigenere_cipher.py and
playfair_cipher.py), so every number in the report comes straight from the
code, then writes report/Team<section>_<team>_Phase1.html and prints it to PDF
with Microsoft Edge / Google Chrome (headless).

Usage:
    1. Put the student names / IDs in team_info.json.
    2. python build_phase1_report.py
"""

import html
import json
import os
import shutil
import subprocess

import vigenere_cipher as vig
import playfair_cipher as pf

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "output")
REPORT = os.path.join(HERE, "report")

# ----------------------------------------------------------------------------
# Readable versions of the plaintexts (spaces/punctuation restored by hand).
# The ciphertexts contained letters only, so digits were lost; "…" marks them.
# build() checks that these contain exactly the recovered letters.
# ----------------------------------------------------------------------------
VIGENERE_READABLE = (
    "… set up Alice's access permissions and audit her activity. Because Alice's ID is not secret, "
    "system users can send her email, but because her password is secret, no one can pretend to be "
    "Alice. In essence, identification is the means by which a user provides a claimed identity to "
    "the system; user authentication is the means of establishing the validity of the claim. Note "
    "that user authentication is distinct from message authentication. As defined in Chapter …, "
    "message authentication is a procedure that allows communicating parties to verify that the "
    "contents of a received message have not been altered and that the source is authentic. This "
    "chapter is concerned solely with user authentication. The NIST Model for Electronic User "
    "Authentication: NIST SP …-…-… (Electronic Authentication Guideline, August …) defines electronic "
    "user authentication as the process of establishing confidence in user identities that are "
    "presented electronically to an information system. Systems can use the authenticated identity "
    "to determine if the authenticated individual is authorized to perform particular functions, "
    "such as database transactions or access to system resources. In many cases, the authentication "
    "and transaction, or other authorized function, takes place across an open network such as the "
    "Internet. Equally, authentication and subsequent authorization can take place locally, such as "
    "across a local area network. SP …-…-… defines a general model for user authentication that "
    "involves a number of entities and procedures. We discuss this model with reference to "
    "Figure …. The initial requirement for performing user …"
)

PLAYFAIR_READABLE = (
    "… limited security. There are a number of other enforcement methods available from vendors. "
    "The ones in the preceding list are perhaps the most common, and IEEE …X is by far the most "
    "commonly implemented solution. The Extensible Authentication Protocol (EAP), defined in RFC …, "
    "acts as a framework for network access and authentication protocols. EAP provides a set of "
    "protocol messages that can encapsulate various authentication methods to be used between a "
    "client and an authentication server. EAP can operate over a variety of network and link level "
    "facilities, including point-to-point links, LANs, and other networks, and can accommodate the "
    "authentication needs of the various links and networks. Figure … illustrates the protocol "
    "layers that form the context for EAP. Authentication Methods: EAP supports multiple "
    "authentication methods. This is what is meant by referring to EAP as extensible. EAP provides "
    "a generic transport service for the exchange of authentication information between a client "
    "system and an authentication server. The basic EAP transport service is extended by using a "
    "specific authentication protocol, or method, that is installed in both the EAP client and the "
    "authentication server. EAP Exchanges: Whatever method is used for authentication, the "
    "authentication information and authentication protocol information are carried in EAP "
    "messages. RFC … defines the goal of the exchange of EAP messages to be successful "
    "authentication. In the context of RFC …, successful authentication is an exchange of EAP "
    "messages as a result of which the authenticator decides to allow access by the peer, and the "
    "peer …"
)

CSS = """
@page { size: A4; margin: 16mm 16mm 16mm 16mm; }
body { font-family: 'Segoe UI', Calibri, Arial, sans-serif; font-size: 10pt; line-height: 1.38;
       color: #1b1b1b; margin: 0; }
h1 { font-size: 17pt; color: #1f3a5f; margin: 0 0 6px 0; }
h2 { font-size: 13.5pt; color: #1f3a5f; border-bottom: 2px solid #1f3a5f; padding-bottom: 2px;
     margin: 16px 0 6px 0; }
h3 { font-size: 11pt; color: #24507a; margin: 11px 0 4px 0; }
p { margin: 4px 0 6px 0; text-align: justify; }
ul, ol { margin: 3px 0 6px 0; padding-left: 20px; }
li { margin: 1px 0; }
table { border-collapse: collapse; margin: 6px 0 8px 0; font-size: 9pt; width: 100%; }
th, td { border: 1px solid #9aa5b1; padding: 2px 5px; text-align: left; vertical-align: top; }
th { background: #e8eef5; }
td.num, th.num { text-align: right; }
code, .mono { font-family: Consolas, 'Courier New', monospace; font-size: 8.8pt; }
.mono-block { font-family: Consolas, 'Courier New', monospace; font-size: 8.2pt; word-break: break-all;
              background: #f6f8fa; border: 1px solid #d0d7de; padding: 5px 7px; margin: 5px 0; }
.result { background: #eaf6ec; border-left: 4px solid #2e7d32; padding: 5px 9px; margin: 6px 0; }
.todo { background: #fff3b0; border: 2px dashed #c9a400; padding: 8px; color: #5c4a00;
        font-size: 8.8pt; }
figure { margin: 7px 0; text-align: center; page-break-inside: avoid; }
figure img { max-width: 100%; border: 1px solid #d0d7de; }
figcaption { font-size: 8.6pt; color: #444; margin-top: 2px; }
.shots { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
.shots figure { margin: 0; }
.shots img { max-height: 56mm; object-fit: contain; }
.shots .todo { height: 40mm; display: flex; flex-direction: column; justify-content: center; }
.grid5 { border-collapse: collapse; width: auto; margin: 4px auto; font-size: 12pt; }
.grid5 td { width: 24px; height: 22px; text-align: center; font-weight: 600; font-family: Consolas, monospace;
            border: 1px solid #1f3a5f; padding: 0; }
.grid5 td.kw { background: #c0392b; color: white; }
.title-page { height: 255mm; display: flex; flex-direction: column; justify-content: center;
              text-align: center; page-break-after: always; }
.title-page .uni { font-size: 15pt; color: #a31515; }
.title-page .fac { font-size: 11.5pt; color: #a31515; margin-bottom: 30mm; }
.title-page .ttl { font-size: 22pt; font-weight: 700; color: #1f3a5f; margin: 0 15mm 6mm 15mm; }
.title-page .sub { font-size: 13pt; margin-bottom: 18mm; }
.title-page table { width: 70%; margin: 0 auto; font-size: 11pt; }
.title-page .meta { margin-top: 14mm; font-size: 11pt; }
.pb { page-break-before: always; }
.two { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; align-items: start; }
.small { font-size: 8.6pt; color: #444; }
table, .two, .mono-block, .result, .grid5 { page-break-inside: avoid; break-inside: avoid; }
"""


def esc(s):
    return html.escape(str(s))


def letters(s):
    return "".join(c for c in s.upper() if "A" <= c <= "Z")


def img(path_rel, caption, width="100%"):
    return (f'<figure><img src="{path_rel}" style="width:{width}">'
            f'<figcaption>{esc(caption)}</figcaption></figure>')


# ----------------------------------------------------------------------------
# Analyses
# ----------------------------------------------------------------------------
def run_vigenere():
    with open(os.path.join(HERE, "input", "vigenere_cipher_text_Section_2_Team_09.txt"), encoding="utf-8") as f:
        ct = vig.clean_text(f.read())
    repeats = vig.kasiski(ct, 3)
    factors = vig.kasiski_factor_counts(repeats)
    key_len, iocs = vig.find_key_length(ct)
    key, details = vig.recover_key(ct, key_len)
    pt = vig.vigenere_decrypt(ct, key)
    assert vig.vigenere_encrypt(pt, key) == ct
    assert letters(VIGENERE_READABLE) == pt, "Vigenere readable text does not match the decryption"
    vig.make_diagrams(ct, key, iocs, factors, OUT)
    return dict(ct=ct, repeats=repeats, factors=factors, key_len=key_len, iocs=iocs,
                key=key, details=details, pt=pt)


def run_playfair():
    with open(os.path.join(HERE, "input", "playfair_cipher_text_Section_2_Team_09.txt"), encoding="utf-8") as f:
        ct = pf.clean_text(f.read())
    ranked, distinct = pf.brute_force(ct)
    score, kw, grid, raw = ranked[0]
    assert pf.playfair_encrypt_digraphs(raw, grid) == ct
    clean = pf.remove_fillers(raw)
    assert letters(PLAYFAIR_READABLE) == clean, "Playfair readable text does not match the decryption"
    pf.make_diagrams(ct, raw, ranked, OUT)
    scores = sorted(s for s, *_ in ranked)
    return dict(ct=ct, ranked=ranked, distinct=distinct, kw=kw, grid=grid, raw=raw, clean=clean,
                median=scores[len(scores) // 2], digraphs=pf.digraph_counts(ct))


# ----------------------------------------------------------------------------
# HTML sections
# ----------------------------------------------------------------------------
def title_page(team, subtitle):
    members = "".join(f"<tr><td>{esc(m['name'])}</td><td>{esc(m['id'])}</td></tr>" for m in team["members"])
    instr = f"<div>Instructor: {esc(team['instructor'])}</div>" if team.get("instructor") else ""
    return f"""
<div class="title-page">
  <div class="uni">{esc(team['university'])}</div>
  <div class="fac">{esc(team['faculty'])}<br>{esc(team['course'])}</div>
  <div class="ttl">{esc(team['project_title'])}</div>
  <div class="sub">{esc(subtitle)}</div>
  <table><tr><th>Student name</th><th>Student ID</th></tr>{members}</table>
  <div class="meta">Section {esc(team['section'])} &nbsp;|&nbsp; Team {esc(team['team'])}
  &nbsp;|&nbsp; {esc(team['semester'])}</div>{instr}
</div>"""


def intro_section():
    return """
<h2>1. Introduction and objectives</h2>
<p>This report documents Phase 1 of the project: ciphertext-only cryptanalysis of the two ciphertexts
assigned to our team, one encrypted with the Vigenère cipher and one with the Playfair cipher. Our
objectives were to recover both plaintexts and their keys without being given the keys, and to show
<i>why</i> the attacks work using statistics of the English language.</p>
<p>All code is plain Python 3 with no cryptographic libraries (matplotlib [5] is used only for the
diagrams). Both scripts run from the command line and print their results; every number in this
report was produced by them.</p>"""


def phase1_section(v, p, num="2"):
    # --- Vigenere tables ---
    top_rep = sorted(v["repeats"].items(), key=lambda kv: -len(kv[1]))[:6]
    rep_rows = "".join(f"<tr><td class='mono'>{s}</td><td>{', '.join(map(str, d[:6]))}{' …' if len(d) > 6 else ''}</td>"
                       f"<td>{', '.join(str(k) for k in (2, 4, 8) if all(x % k == 0 for x in d))}</td></tr>"
                       for s, d in top_rep)
    fac = sorted(v["factors"].items(), key=lambda kv: (-kv[1], kv[0]))[:8]
    fac_txt = ", ".join(f"{k} ({c})" for k, c in fac)
    ioc_cells = "".join(f"<th class='num'>{k}</th>" for k in range(1, 13))
    ioc_vals = "".join(
        f"<td class='num' style='{'background:#f9d6d2;font-weight:700' if k % v['key_len'] == 0 else ''}'>{v['iocs'][k]:.4f}</td>"
        for k in range(1, 13))
    key_rows = "".join(
        f"<tr><td>{i}</td><td class='mono'><b>{l}</b></td><td class='num'>{vig.ALPHABET.index(l)}</td>"
        f"<td class='num'>{b:.1f}</td><td class='num'>{s:.1f}</td></tr>"
        for i, (l, b, s) in enumerate(v["details"], 1))
    col_iocs = [vig.index_of_coincidence(c) for c in vig.split_columns(v["ct"], v["key_len"])]

    # --- Playfair tables ---
    dg = p["digraphs"].most_common(10)
    dg_txt = ", ".join(f"{d} ({c})" for d, c in dg)
    pt_dg = pf.digraph_counts(p["raw"]).most_common(6)
    top_rows = "".join(
        f"<tr><td>{i}</td><td class='mono'><b>{k}</b></td><td class='num'>{s:.1f}</td>"
        f"<td class='mono'>{esc(t[:44])}…</td></tr>"
        for i, (s, k, g, t) in enumerate(p["ranked"][:6], 1))
    kwset = set(p["kw"])
    grid_html = "<table class='grid5'>" + "".join(
        "<tr>" + "".join(f"<td class='{'kw' if ch in kwset else ''}'>{ch}</td>" for ch in row) + "</tr>"
        for row in pf.grid_rows(p["grid"])) + "</table>"
    margin = p["ranked"][0][0] - p["ranked"][1][0]
    fillers = len(p["raw"]) - len(p["clean"])

    return f"""
<h2>{num}. Phase 1 – Classical cryptanalysis</h2>
<h3>{num}.1 Vigenère cipher</h3>
<p><b>Input:</b> <code>vigenere_cipher_text_Section_2_Team_09.txt</code>, {len(v['ct'])} letters.
The ciphertext's Index of Coincidence (IoC) is {vig.index_of_coincidence(v['ct']):.4f}: between English
(≈0.0667) and random text (≈0.0385), the signature of a polyalphabetic cipher.</p>
<p><b>Step 1 – Kasiski examination [4].</b> Repeated trigrams in the ciphertext usually come from the same
plaintext encrypted at the same key position, so their distances are multiples of the key length.</p>
<table><tr><th>Repeated trigram</th><th>Distances from first occurrence</th><th>Common factors</th></tr>{rep_rows}</table>
<p>Counting how many of all repeat distances each number divides gives: {fac_txt}. The factors 2 and 4
dominate, while 8 has fewer than half as many hits, so the key length is 4 (or 2).</p>
<p><b>Step 2 – Index of Coincidence [3].</b> For each candidate length L the ciphertext is split into L
columns (letters encrypted with the same key letter) and the average column IoC is computed. Only the
true length and its multiples give English-like columns:</p>
<table><tr><th>L</th>{ioc_cells}</tr><tr><th>Avg IoC</th>{ioc_vals}</tr></table>
<p>L = 4 is the smallest length with IoC ≈ 0.075 (columns {', '.join(f'{x:.3f}' for x in col_iocs)});
8, 12 and 16 are only multiples of 4. Both methods agree: <b>key length = {v['key_len']}</b>.</p>
{img('../output/vigenere_ioc.png', 'Figure 1 – Average column IoC for key lengths 1–20 (red = multiples of 4).', '62%')}
<p><b>Step 3 – Key recovery by frequency analysis.</b> Each column is a Caesar cipher. For each column we
tried all 26 shifts and computed the chi-squared statistic χ² = Σ (O<sub>i</sub> − E<sub>i</sub>)² / E<sub>i</sub>
between the shifted column and standard English frequencies [2]; the shift with the smallest χ² is
the key letter.</p>
<table><tr><th>Column</th><th>Key letter</th><th class='num'>Shift</th><th class='num'>Best χ²</th><th class='num'>2nd best χ²</th></tr>{key_rows}</table>
<p>In every column the best χ² is {min(s / b for _, b, s in v['details']):.0f}–{max(s / b for _, b, s in v['details']):.0f} times smaller than the next candidate, so each letter is unambiguous.
Figure 2 shows each column's frequencies before and after the shift: after decryption with the
recovered key letter every column matches the English profile (E, T, A, O, I, N high; J, Q, X, Z low).</p>
{img('../output/vigenere_column_frequencies.png', 'Figure 2 – Ciphertext column frequencies vs standard English (left) and after shifting by the recovered key letter (right).', '86%')}
<div class="result"><b>Recovered keyword: {v['key']}</b> &nbsp;(shifts {', '.join(str(vig.ALPHABET.index(c)) for c in v['key'])}).
Plaintext IoC = {vig.index_of_coincidence(v['pt']):.4f} (English). Re-encrypting the plaintext with the key reproduces the ciphertext exactly.</div>
<p><b>Plaintext (beginning, spaces added):</b> <i>“{esc(VIGENERE_READABLE[:330])}…”</i> The text is an
excerpt on user authentication and the NIST electronic authentication model (Stallings [1]); the full
plaintext is in Appendix A.</p>

<h3>{num}.2 Playfair cipher</h3>
<p><b>Input:</b> <code>playfair_cipher_text_Section_2_Team_09.txt</code>, {len(p['ct'])} letters
({len(p['ct']) // 2} digraphs). Three properties confirm Playfair: the length is even, the letter J
never appears (25-letter grid, I = J), and no digraph consists of two identical letters (Playfair
inserts a filler X between doubled letters).</p>
<p><b>Digraph frequency analysis.</b> Only {len(p['digraphs'])} of the 600 possible digraphs occur. The most
frequent ciphertext digraphs are {dg_txt}. As in English (TH, HE, IN, ER, AN…), the distribution is very uneven,
which shows the cipher works on digraphs and keeps digraph statistics. Playfair also maps a pair XY and its reverse YX to reversed
ciphertext pairs, which explains the frequent reversed pairs we observed (e.g. KW/WK).
After decryption the top plaintext digraphs are {', '.join(f'{d} ({c})' for d, c in pt_dg)}, matching English.</p>
{img('../output/playfair_digraphs.png', 'Figure 3 – Most frequent ciphertext digraphs (left) and plaintext digraphs after decryption (right).', '80%')}
<p><b>Brute force of the three-letter keyword.</b> The program tries every keyword AAA…ZZZ
(26³ = 17,576). The grid is built by writing the keyword (duplicates removed, J→I) followed by the
remaining letters; keywords that give the same grid (e.g. with repeated letters) are tested once,
leaving {p['distinct']:,} distinct grids. Each decryption uses a pre-computed 25×25 digraph table, so the
whole search takes a few seconds.</p>
<p><b>English scoring.</b> Each candidate plaintext is scored as
Σ log<sub>10</sub>(English frequency of each letter) + 2 × (number of common English trigrams such
as THE, AND, ING, ION, TIO, ENT). Real English has many frequent letters and trigrams and scores high;
wrong keys produce near-random text that scores low.</p>
<table><tr><th>Rank</th><th>Keyword</th><th class='num'>Score</th><th>Start of decryption</th></tr>{top_rows}</table>
<p>The correct keyword scores {margin:.1f} points above the runner-up and {p['ranked'][0][0] - p['median']:.0f} above the median of all
grids (Figure 4). The close runners-up (PAM, PAL, LAP) are grids that differ from the correct one
by swapping a few letters, so they decrypt part of the text correctly.</p>
{img('../output/playfair_bruteforce_scores.png', 'Figure 4 – The 30 best of all tested keywords, measured above the median score.', '74%')}
<div class="two"><div>
<div class="result"><b>Recovered keyword: {p['kw']}</b><br>Key grid (keyword letters in red):</div>
{grid_html}</div><div>
<p><b>Plaintext recovery.</b> The raw decryption contains {fillers} filler letters X: one between
doubled letters inside a digraph (e.g. <span class="mono">ACXCESXS → ACCESS</span>,
<span class="mono">COMXMON → COMMON</span>, <span class="mono">IEEXEXIS → IEEEXIS</span>). The program
removes an X only when it is the second letter of a digraph and sits between two equal letters.
Re-encrypting the raw decryption with the grid reproduces the ciphertext exactly.</p></div></div>
<p><b>Plaintext (beginning, spaces added):</b> <i>“{esc(PLAYFAIR_READABLE[:320])}…”</i> The text is an
excerpt on the Extensible Authentication Protocol (EAP) (Stallings [1]); see Appendix A.</p>
<h3>{num}.3 Discussion</h3>
<p>Both classical ciphers fail for the same reason: they leave the statistics of the plaintext language
visible. The Vigenère cipher hides single-letter frequencies only across the whole text; once the key
period is known, each column is a Caesar cipher broken by frequency analysis. The Playfair cipher hides
single-letter frequencies but keeps digraph statistics, and a three-letter keyword gives only 17,576
candidate keys, which a computer can test in seconds with an English-fitness score.</p>"""


def conclusion_section(v, p, num):
    return f"""
<h2>{num}. Conclusion and key findings</h2><ul>
<li>The Vigenère ciphertext was broken without the key: Kasiski examination and the Index of
Coincidence both gave a key length of {v['key_len']}, chi-squared frequency analysis gave the keyword
<b>{v['key']}</b>, and the plaintext is an excerpt about user authentication.</li>
<li>The Playfair ciphertext was broken by brute-forcing all 17,576 three-letter keywords with an English
fitness score; the keyword <b>{p['kw']}</b> clearly scored highest and gives a plaintext on EAP.</li>
<li>Both results were verified by re-encrypting the recovered plaintext with the recovered key, which
reproduces each ciphertext exactly.</li></ul>"""


def contribution_section(team, num):
    rows = "".join(f"<tr><td>{esc(c['member'])}</td><td>{esc(c['tasks'])}</td><td>{esc(c['percent'])}</td></tr>"
                   for c in team["contributions"])
    return (f"<h2>{num}. Individual contribution table</h2>"
            f"<table><tr><th style='width:22%'>Member</th><th>Contribution</th><th style='width:9%'>Share</th></tr>{rows}</table>")


REFERENCES = [
    "W. Stallings, <i>Cryptography and Network Security: Principles and Practice</i>, 8th ed. Pearson, 2020 (source of both recovered plaintexts).",
    "R. E. Lewand, <i>Cryptological Mathematics</i>. Mathematical Association of America, 2000 (English letter frequencies).",
    "W. F. Friedman, <i>The Index of Coincidence and Its Applications in Cryptography</i>. Riverbank Laboratories, 1922.",
    "F. W. Kasiski, <i>Die Geheimschriften und die Dechiffrir-Kunst</i>. Berlin: Mittler und Sohn, 1863.",
    "J. D. Hunter, “Matplotlib: A 2D graphics environment,” <i>Computing in Science &amp; Engineering</i>, 9(3), 2007.",
]


def references_section():
    li = "".join(f"<li>{r}</li>" for r in REFERENCES)
    return f"<h2 class='pb'>References</h2><ol>{li}</ol>"


def appendix(v, p):
    def block(t):
        return "<div class='mono-block'>" + "<br>".join(t[i:i + 100] for i in range(0, len(t), 100)) + "</div>"
    return f"""
<h2 class="pb">Appendix A – Full recovered plaintexts</h2>
<h3>A.1 Vigenère (keyword {v['key']}) – raw decryption</h3>{block(v['pt'])}
<p><b>Readable form</b> (spaces and punctuation added; … marks digits that were removed before encryption):</p>
<p><i>{esc(VIGENERE_READABLE)}</i></p>
<h3>A.2 Playfair (keyword {p['kw']}) – raw decryption with filler X</h3>{block(p['raw'])}
<p><b>Readable form</b> (fillers removed):</p><p><i>{esc(PLAYFAIR_READABLE)}</i></p>
<h2 class="pb">Appendix B – Source files and how to run them</h2>
<table><tr><th>File</th><th>Purpose</th><th>Command</th></tr>
<tr><td>vigenere_cipher.py</td><td>Kasiski, IoC, chi-squared key recovery, decryption, 4 diagrams</td><td class="mono">python vigenere_cipher.py</td></tr>
<tr><td>playfair_cipher.py</td><td>Digraph analysis, brute force of 3-letter keywords, grid, decryption, 3 diagrams</td><td class="mono">python playfair_cipher.py</td></tr>
<tr><td>build_phase1_report.py</td><td>Re-runs both analyses and builds this report</td><td class="mono">python build_phase1_report.py</td></tr>
</table>
<p>Requirements: Python 3.8+ and matplotlib (diagrams only). Input files are in <code>input/</code>, results and diagrams in <code>output/</code>.</p>
{img('../output/vigenere_kasiski.png', 'Figure B1 – Kasiski examination: how many repeat distances each factor divides.', '80%')}
{img('../output/vigenere_overall_frequencies.png', 'Figure B2 – Vigenère: overall letter frequencies of ciphertext, plaintext and English.', '80%')}
{img('../output/playfair_letter_frequencies.png', 'Figure B3 – Playfair: letter frequencies of ciphertext, plaintext and English.', '80%')}"""


def document(title, body):
    return (f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>{esc(title)}</title>"
            f"<style>{CSS}</style></head><body>{body}</body></html>")


def find_browser():
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ]
    for c in candidates:
        if os.path.exists(c):
            return c
    for name in ("msedge", "google-chrome", "chromium", "chrome"):
        p = shutil.which(name)
        if p:
            return p
    return None


def to_pdf(browser, html_path, pdf_path):
    url = "file:///" + html_path.replace("\\", "/")
    cmd = [browser, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
           "--print-to-pdf-no-header", f"--print-to-pdf={pdf_path}", url]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)


def build():
    with open(os.path.join(HERE, "team_info.json"), encoding="utf-8") as f:
        team = json.load(f)
    os.makedirs(REPORT, exist_ok=True)
    tag = f"Team{team['section']}_{team['team']}"

    print("Running Vigenere analysis ...")
    v = run_vigenere()
    print("Running Playfair brute force ...")
    p = run_playfair()

    name = f"{tag}_Phase1"
    content = document(f"{tag} Phase 1", title_page(team, "Phase 1 Report – Classical Cryptanalysis")
                       + intro_section() + phase1_section(v, p, "2") + conclusion_section(v, p, "3")
                       + contribution_section(team, "4") + references_section() + appendix(v, p))
    hp = os.path.join(REPORT, name + ".html")
    with open(hp, "w", encoding="utf-8") as f:
        f.write(content)
    browser = find_browser()
    if browser:
        to_pdf(browser, hp, os.path.join(REPORT, name + ".pdf"))
        print(f"  wrote report/{name}.html and report/{name}.pdf")
    else:
        print(f"  wrote report/{name}.html (no Edge/Chrome found: open it and print to PDF)")

    if any(m["name"].startswith("Student Name") for m in team["members"]):
        print("\nTO DO: team_info.json still has placeholder student names/IDs")


if __name__ == "__main__":
    build()
