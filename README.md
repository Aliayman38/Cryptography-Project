# CY 261 Cryptography – Term Project (Section 2, Team 09)

Jordan University of Science and Technology – Fall 2026

The project has three phases:

1. **Phase 1:** classical cryptanalysis of a Vigenère ciphertext and a Playfair ciphertext.
2. **Phase 2:** CrypTool experiments with AES, RSA and SHA-256.
3. **Phase 3:** Fermat and Miller–Rabin primality tests.

## Task division and status

| Member | Main task | Secondary task | Status |
|--------|-----------|----------------|--------|
| Person 1 (Team Leader) | Vigenère: key length (Kasiski / IoC), keyword, column frequency diagrams, `vigenere_cipher.py` | Compile the final report and submit all files on E-learning | ✅ Phase 1 done |
| Person 2 | Playfair: digraph analysis, brute force of the 3-letter keyword, English scoring, 5×5 grid, `playfair_cipher.py` | Introduction and conclusion of the final report | ✅ Done |
| Person 3 | Phase 2: CrypTool with AES, RSA and SHA-256, parameter experiments, screenshots and project files | Security and performance analysis | ⏳ To do |
| Person 4 | Phase 3: `fermat.py`, `miller_rabin.py`, the test numbers, accuracy, reliability and timing comparison | References, contribution table, code review | ⏳ To do |

## Phase 1 results

| | Vigenère | Playfair |
|---|---|---|
| Ciphertext length | 1336 letters | 1364 letters (682 digraphs) |
| Method | Kasiski + Index of Coincidence → key length 4; chi-squared per column | Brute force of all 17,576 three-letter keywords (13,800 distinct grids), English fitness score |
| **Keyword** | **KEEP** | **MAP** |
| Plaintext | Stallings: user authentication / NIST e-authentication model | Stallings: Extensible Authentication Protocol (EAP) |
| Check | Re-encrypting the plaintext gives the ciphertext exactly | Re-encrypting the raw decryption gives the ciphertext exactly |

Playfair key grid (keyword letters first, I = J):

```
M A P B C
D E F G H
I K L N O
Q R S T U
V W X Y Z
```

## Repository layout

| Path | Contents | Owner |
|------|----------|-------|
| `vigenere_cipher.py` | Kasiski examination, IoC, chi-squared key recovery, decryption, 4 diagrams | Person 1 |
| `playfair_cipher.py` | Digraph analysis, keyword brute force, English scoring, 5×5 grid, decryption, 3 diagrams | Person 2 |
| `build_phase1_report.py` | Re-runs both analyses and builds the Phase 1 report (HTML + PDF) | Persons 1 & 2 |
| `input/` | The two ciphertexts assigned to Team 09 | – |
| `output/` | Recovered plaintexts and all Phase 1 diagrams | Persons 1 & 2 |
| `report/Team2_09_Phase1.pdf` | Phase 1 report | Persons 1 & 2 |
| `docs/final_report_introduction.md` | Introduction for the final report | Person 2 |
| `docs/final_report_conclusion.md` | Conclusion for the final report (Phase 2/3 points still to add) | Person 2 |
| `phase2/` | CrypTool screenshots and project files | Person 3 |
| `docs/phase2_section.md` | Phase 2 section of the final report | Person 3 |
| `fermat.py`, `miller_rabin.py` | Primality tests | Person 4 |
| `docs/phase3_section.md` | Phase 3 section of the final report | Person 4 |
| `team_info.json` | Names, IDs and the contribution table used in the reports | All |

## How to run (Phase 1)

Requires Python 3.8+. matplotlib is used only for the diagrams; no cryptographic libraries are used.

```
pip install -r requirements.txt
python vigenere_cipher.py
python playfair_cipher.py
python build_phase1_report.py
```

Each script also accepts another ciphertext file: `python vigenere_cipher.py path/to/file.txt`.
`build_phase1_report.py` needs Microsoft Edge or Google Chrome to print the PDF. Without one, it writes only the HTML.

## Deliverables (submitted by the team leader)

| File | Responsible |
|------|-------------|
| `Team2_09_Phase1.pdf` | Persons 1 & 2 |
| `Team2_09_Phase2.pdf` | Person 3 |
| `Team2_09_AllPhases.pdf` (≤ 10 pages without references and appendices) | Person 1 (compiling) + everyone |
| `Team2_09_SourceCode.zip` (`vigenere_cipher.py`, `playfair_cipher.py`, `fermat.py`, `miller_rabin.py` + CrypTool files) | Each member for their own code |
