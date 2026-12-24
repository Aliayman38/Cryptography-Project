"""
CY261 Cryptography - Term Project, Phase 1, Task 2
Playfair cipher cryptanalysis (ciphertext-only attack).

Steps:
  1. Read and clean the ciphertext; check Playfair properties
     (even length, no 'J', no digraph made of two identical letters).
  2. Digraph frequency analysis of the ciphertext (with a diagram).
  3. Brute-force every three-letter keyword AAA..ZZZ (26^3 = 17,576 keywords).
     Keywords that produce the same 5x5 grid are tested only once.
  4. Score each candidate plaintext with an English-language fitness function
     (log-probabilities of English letters + bonus for common English trigrams).
  5. Print the top candidates, the recovered keyword, the 5x5 key grid,
     the raw decryption and a cleaned plaintext (filler X removed).

Grid convention: keyword letters first (duplicates removed, J -> I),
then the rest of the alphabet without J, filled row by row.

No cryptographic libraries are used; matplotlib is used only for the diagrams.

Usage:
    python playfair_cipher.py [ciphertext_file]
"""

import math
import os
import sys
import time
from collections import Counter
from itertools import product

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
GRID_ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ"   # 25 letters, J merged into I

# Standard English letter frequencies (percent), Lewand (2000).
ENGLISH_FREQ = {
    'A': 8.167, 'B': 1.492, 'C': 2.782, 'D': 4.253, 'E': 12.702, 'F': 2.228,
    'G': 2.015, 'H': 6.094, 'I': 6.966, 'J': 0.153, 'K': 0.772, 'L': 4.025,
    'M': 2.406, 'N': 6.749, 'O': 7.507, 'P': 1.929, 'Q': 0.095, 'R': 5.987,
    'S': 6.327, 'T': 9.056, 'U': 2.758, 'V': 0.978, 'W': 2.360, 'X': 0.150,
    'Y': 1.974, 'Z': 0.074,
}
LOG_FREQ = {ch: math.log10(p / 100) for ch, p in ENGLISH_FREQ.items()}

# Most frequent English trigrams (Lewand / Norvig counts), each worth a bonus.
COMMON_TRIGRAMS = {
    "THE", "AND", "ING", "ION", "TIO", "ENT", "ATI", "FOR", "HER", "TER",
    "HAT", "THA", "ERE", "ATE", "HIS", "CON", "RES", "VER", "ALL", "ONS",
    "NCE", "MEN", "ITH", "TED", "ERS", "PRO", "THI", "WIT", "ARE", "ESS",
    "NOT", "IVE", "WAS", "ECT", "REA", "COM", "EVE", "PER", "INT", "EST",
    "STA", "CTI", "ICA", "IST", "EAR", "AIN", "ONE", "OUR", "ITI", "RAT",
}
TRIGRAM_BONUS = 2.0

# Most frequent English digraphs (for the digraph-analysis comparison).
ENGLISH_TOP_DIGRAPHS = ["TH", "HE", "IN", "ER", "AN", "RE", "ND", "AT", "ON", "NT",
                        "HA", "ES", "ST", "EN", "ED", "TO", "IT", "OU", "EA", "HI"]


# --------------------------------------------------------------------------
# Playfair primitives
# --------------------------------------------------------------------------
def clean_text(text):
    return "".join(ch for ch in text.upper() if ch in ALPHABET)


def build_grid(keyword):
    """Return the 25-letter key square (row-major) for a keyword."""
    seen = []
    for ch in clean_text(keyword).replace("J", "I") + GRID_ALPHABET:
        if ch not in seen:
            seen.append(ch)
    return "".join(seen)


def grid_rows(grid):
    return [grid[r * 5:(r + 1) * 5] for r in range(5)]


def decrypt_table(grid):
    """Precompute the decryption of all 25 x 25 digraphs for a grid."""
    pos = {ch: divmod(i, 5) for i, ch in enumerate(grid)}
    table = {}
    for a in grid:
        ra, ca = pos[a]
        for b in grid:
            if a == b:
                continue
            rb, cb = pos[b]
            if ra == rb:                       # same row: move left
                p = grid[ra * 5 + (ca - 1) % 5] + grid[rb * 5 + (cb - 1) % 5]
            elif ca == cb:                     # same column: move up
                p = grid[((ra - 1) % 5) * 5 + ca] + grid[((rb - 1) % 5) * 5 + cb]
            else:                              # rectangle: swap columns
                p = grid[ra * 5 + cb] + grid[rb * 5 + ca]
            table[a + b] = p
    return table


def playfair_decrypt(ciphertext, grid):
    table = decrypt_table(grid)
    return "".join(table[ciphertext[i:i + 2]] for i in range(0, len(ciphertext), 2))


def playfair_encrypt_digraphs(plain_digraph_text, grid):
    """Encrypt text already split into valid digraphs (used to verify the result)."""
    pos = {ch: divmod(i, 5) for i, ch in enumerate(grid)}
    out = []
    for i in range(0, len(plain_digraph_text), 2):
        a, b = plain_digraph_text[i], plain_digraph_text[i + 1]
        ra, ca = pos[a]
        rb, cb = pos[b]
        if ra == rb:
            out.append(grid[ra * 5 + (ca + 1) % 5] + grid[rb * 5 + (cb + 1) % 5])
        elif ca == cb:
            out.append(grid[((ra + 1) % 5) * 5 + ca] + grid[((rb + 1) % 5) * 5 + cb])
        else:
            out.append(grid[ra * 5 + cb] + grid[rb * 5 + ca])
    return "".join(out)


def remove_fillers(text):
    """
    Remove the padding 'X' Playfair inserts:
      * between two equal letters of a digraph (e.g. 'LXL' -> 'LL'),
      * at the very end to make the length even.
    """
    out = []
    i = 0
    while i < len(text):
        if (text[i] == 'X' and i % 2 == 1 and 0 < i < len(text) - 1
                and text[i - 1] == text[i + 1]):
            i += 1
            continue
        out.append(text[i])
        i += 1
    if out and out[-1] == 'X':
        out.pop()
    return "".join(out)


# --------------------------------------------------------------------------
# English scoring
# --------------------------------------------------------------------------
def english_score(text):
    """Higher is more English-like."""
    score = sum(LOG_FREQ[c] for c in text)
    trigram_hits = sum(1 for i in range(len(text) - 2) if text[i:i + 3] in COMMON_TRIGRAMS)
    return score + TRIGRAM_BONUS * trigram_hits


# --------------------------------------------------------------------------
# Digraph analysis
# --------------------------------------------------------------------------
def digraph_counts(text):
    return Counter(text[i:i + 2] for i in range(0, len(text) - 1, 2))


def brute_force(ciphertext):
    """Try every 3-letter keyword; return ranked [(score, keyword, grid, plaintext)]."""
    results = {}
    for letters in product(ALPHABET, repeat=3):
        keyword = "".join(letters)
        grid = build_grid(keyword)
        if grid in results:        # same grid as an earlier keyword -> same plaintext
            continue
        plain = playfair_decrypt(ciphertext, grid)
        results[grid] = (english_score(plain), keyword, grid, plain)
    return sorted(results.values(), reverse=True), len(results)


def make_diagrams(ciphertext, plaintext, ranked, out_dir):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    os.makedirs(out_dir, exist_ok=True)
    files = []

    # (a) Top ciphertext digraphs vs top plaintext digraphs
    n = len(ciphertext) // 2
    c_top = digraph_counts(ciphertext).most_common(20)
    p_top = digraph_counts(plaintext).most_common(20)
    fig, axes = plt.subplots(1, 2, figsize=(14, 4.5))
    axes[0].bar([d for d, _ in c_top], [100 * c / n for _, c in c_top], color="#c0392b")
    axes[0].set_title("20 most frequent ciphertext digraphs")
    axes[0].set_ylabel("Frequency (% of digraphs)")
    axes[1].bar([d for d, _ in p_top], [100 * c / n for _, c in p_top], color="#27ae60")
    axes[1].set_title("20 most frequent digraphs in the recovered plaintext")
    for ax in axes:
        ax.tick_params(axis="x", rotation=60)
    fig.suptitle("Playfair digraph frequency analysis")
    fig.tight_layout()
    path = os.path.join(out_dir, "playfair_digraphs.png")
    fig.savefig(path, dpi=150)
    plt.close(fig)
    files.append(path)

    # (b) Score of the 30 best keywords: the correct one stands out
    # Plot how far each score lies above the median score of all tested grids.
    all_scores = sorted(s for s, *_ in ranked)
    median = all_scores[len(all_scores) // 2]
    top = ranked[:30]
    fig, ax = plt.subplots(figsize=(12, 4.5))
    ax.bar(range(len(top)), [s - median for s, *_ in top],
           color=["#c0392b"] + ["#7f8c8d"] * (len(top) - 1))
    ax.set_xticks(range(len(top)))
    ax.set_xticklabels([k for _, k, _, _ in top], rotation=70, fontsize=8)
    ax.set_ylabel("Score above median of all grids")
    ax.set_title(f"Brute force: 30 best of {len(ranked)} distinct grids "
                 f"(median score {median:.0f}); '{top[0][1]}' stands out")
    fig.tight_layout()
    path = os.path.join(out_dir, "playfair_bruteforce_scores.png")
    fig.savefig(path, dpi=150)
    plt.close(fig)
    files.append(path)

    # (c) Letter frequencies: ciphertext vs plaintext vs English
    x = list(range(26))
    def pct(t):
        c = Counter(t)
        return [100 * c.get(ch, 0) / len(t) for ch in ALPHABET]
    fig, ax = plt.subplots(figsize=(12, 4.5))
    ax.bar([v - 0.27 for v in x], pct(ciphertext), width=0.27, label="Ciphertext", color="#c0392b")
    ax.bar(x, pct(plaintext), width=0.27, label="Recovered plaintext", color="#27ae60")
    ax.bar([v + 0.27 for v in x], [ENGLISH_FREQ[c] for c in ALPHABET], width=0.27,
           label="English", color="#2980b9")
    ax.set_xticks(x)
    ax.set_xticklabels(list(ALPHABET))
    ax.set_ylabel("Frequency (%)")
    ax.set_title("Playfair: letter frequencies (no J in ciphertext; I/J merged)")
    ax.legend()
    fig.tight_layout()
    path = os.path.join(out_dir, "playfair_letter_frequencies.png")
    fig.savefig(path, dpi=150)
    plt.close(fig)
    files.append(path)
    return files


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def main():
    here = os.path.dirname(os.path.abspath(__file__))
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        here, "input", "playfair_cipher_text_Section_2_Team_09.txt")
    with open(path, encoding="utf-8") as f:
        ciphertext = clean_text(f.read())

    print("=" * 70)
    print("PLAYFAIR CIPHER CRYPTANALYSIS")
    print("=" * 70)
    print(f"Ciphertext file   : {os.path.basename(path)}")
    print(f"Ciphertext length : {len(ciphertext)} letters ({len(ciphertext) // 2} digraphs)")
    doubles = sum(1 for i in range(0, len(ciphertext) - 1, 2) if ciphertext[i] == ciphertext[i + 1])
    print(f"Even length       : {len(ciphertext) % 2 == 0}")
    print(f"Contains 'J'      : {'J' in ciphertext}")
    print(f"Doubled digraphs  : {doubles}")
    print("  -> consistent with Playfair (25-letter grid, no AA-type digraphs)")

    # --- digraph analysis ---
    dc = digraph_counts(ciphertext)
    print("\n[1] Digraph frequency analysis")
    print(f"    Distinct digraphs: {len(dc)} of 600 possible")
    print("    Top 15 ciphertext digraphs:")
    print("    " + ", ".join(f"{d}:{c}" for d, c in dc.most_common(15)))
    rev = [(d, c, dc.get(d[::-1], 0)) for d, c in dc.most_common(40) if dc.get(d[::-1], 0) > 0]
    print("    Reversed pairs (XY and YX both frequent - typical for Playfair, e.g. ER/RE):")
    print("    " + ", ".join(f"{d}/{d[::-1]}={a}/{b}" for d, a, b in rev[:8]))

    # --- brute force ---
    print("\n[2] Brute-forcing all 26^3 = 17,576 three-letter keywords ...")
    t0 = time.perf_counter()
    ranked, distinct = brute_force(ciphertext)
    elapsed = time.perf_counter() - t0
    print(f"    Distinct key grids tested: {distinct}   time: {elapsed:.1f} s")
    print("    Top 10 candidates (English fitness score):")
    for score, kw, grid, plain in ranked[:10]:
        print(f"    {kw}  score = {score:9.2f}   {plain[:40]}...")
    best_score, keyword, grid, raw_plain = ranked[0]
    print(f"    Margin over 2nd best: {best_score - ranked[1][0]:.2f}")

    # Keywords that all give the same grid as the winner
    same = ["".join(p) for p in product(ALPHABET, repeat=3) if build_grid("".join(p)) == grid]
    unique_kw = build_grid(keyword)[:len(set(keyword.replace('J', 'I')))]

    # verify: re-encrypt the raw plaintext
    assert playfair_encrypt_digraphs(raw_plain, grid) == ciphertext

    print("\n" + "=" * 70)
    print(f"RECOVERED KEYWORD: {keyword}")
    if len(same) > 1:
        print(f"  (equivalent keywords producing the same grid: {', '.join(same)})")
    print("=" * 70)
    print("5x5 KEY GRID:")
    for row in grid_rows(grid):
        print("    " + " ".join(row))
    print("\nRAW DECRYPTION (digraphs):")
    for i in range(0, len(raw_plain), 70):
        print(raw_plain[i:i + 70])
    clean_plain = remove_fillers(raw_plain)
    print("\nPLAINTEXT (filler X removed):")
    for i in range(0, len(clean_plain), 70):
        print(clean_plain[i:i + 70])

    out_dir = os.path.join(here, "output")
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "playfair_plaintext.txt"), "w", encoding="utf-8") as f:
        f.write(f"Keyword: {keyword}\n\nKey grid:\n")
        f.write("\n".join(" ".join(r) for r in grid_rows(grid)))
        f.write(f"\n\nRaw decryption:\n{raw_plain}\n\nPlaintext (fillers removed):\n{clean_plain}\n")
    try:
        files = make_diagrams(ciphertext, raw_plain, ranked, out_dir)
        print("\nDiagrams saved:")
        for p in files:
            print("   ", os.path.relpath(p, here))
    except ImportError:
        print("\n(matplotlib not installed - diagrams skipped)")


if __name__ == "__main__":
    main()
