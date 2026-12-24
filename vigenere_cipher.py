"""
CY261 Cryptography - Term Project, Phase 1, Task 1
Vigenere cipher cryptanalysis (ciphertext-only attack).

Steps:
  1. Read and clean the ciphertext (keep A-Z only).
  2. Kasiski examination: find repeated trigrams and the distances between them.
  3. Index of Coincidence (IoC): average IoC of the columns for every candidate
     key length; English text gives ~0.066, random text ~0.038.
  4. For the chosen key length, find each key letter with the chi-squared
     statistic against standard English letter frequencies.
  5. Decrypt, print the keyword and plaintext, and save frequency diagrams.

No cryptographic libraries are used; matplotlib is used only for the diagrams.

Usage:
    python vigenere_cipher.py [ciphertext_file]
"""

import os
import sys
from collections import Counter, defaultdict

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# Standard English letter frequencies (percent), Lewand, "Cryptological Mathematics" (2000).
ENGLISH_FREQ = {
    'A': 8.167, 'B': 1.492, 'C': 2.782, 'D': 4.253, 'E': 12.702, 'F': 2.228,
    'G': 2.015, 'H': 6.094, 'I': 6.966, 'J': 0.153, 'K': 0.772, 'L': 4.025,
    'M': 2.406, 'N': 6.749, 'O': 7.507, 'P': 1.929, 'Q': 0.095, 'R': 5.987,
    'S': 6.327, 'T': 9.056, 'U': 2.758, 'V': 0.978, 'W': 2.360, 'X': 0.150,
    'Y': 1.974, 'Z': 0.074,
}
ENGLISH_IOC = 0.0667   # expected IoC of English text
RANDOM_IOC = 1 / 26    # expected IoC of uniformly random text (~0.0385)
MAX_KEY_LEN = 20


# --------------------------------------------------------------------------
# Basic helpers
# --------------------------------------------------------------------------
def clean_text(text):
    """Keep only alphabetic characters, upper-cased."""
    return "".join(ch for ch in text.upper() if ch in ALPHABET)


def index_of_coincidence(text):
    """IoC = sum f_i (f_i - 1) / (N (N - 1))."""
    n = len(text)
    if n < 2:
        return 0.0
    counts = Counter(text)
    return sum(c * (c - 1) for c in counts.values()) / (n * (n - 1))


def split_columns(text, key_len):
    """Column i holds every letter encrypted with key letter i."""
    return [text[i::key_len] for i in range(key_len)]


def letter_percentages(text):
    counts = Counter(text)
    n = len(text)
    return [100.0 * counts.get(ch, 0) / n for ch in ALPHABET]


# --------------------------------------------------------------------------
# Step 1: Kasiski examination
# --------------------------------------------------------------------------
def kasiski(text, seq_len=3):
    """Return {sequence: [distances]} for every repeated sequence of seq_len letters."""
    positions = defaultdict(list)
    for i in range(len(text) - seq_len + 1):
        positions[text[i:i + seq_len]].append(i)
    repeats = {}
    for seq, pos in positions.items():
        if len(pos) > 1:
            repeats[seq] = [pos[j] - pos[0] for j in range(1, len(pos))]
    return repeats


def kasiski_factor_counts(repeats, max_len=MAX_KEY_LEN):
    """Count how often each candidate key length divides a repeat distance."""
    factor_counts = Counter()
    for distances in repeats.values():
        for d in distances:
            for k in range(2, max_len + 1):
                if d % k == 0:
                    factor_counts[k] += 1
    return factor_counts


# --------------------------------------------------------------------------
# Step 2: Index of Coincidence per key length
# --------------------------------------------------------------------------
def average_column_ioc(text, key_len):
    cols = split_columns(text, key_len)
    return sum(index_of_coincidence(c) for c in cols) / key_len


def find_key_length(text, max_len=MAX_KEY_LEN):
    """
    Choose the smallest key length whose average column IoC is close to English.
    (Multiples of the true length also score high, so the smallest one is taken.)
    """
    iocs = {k: average_column_ioc(text, k) for k in range(1, max_len + 1)}
    best = max(iocs.values())
    threshold = max(0.06, best * 0.9)
    for k in range(1, max_len + 1):
        if iocs[k] >= threshold:
            return k, iocs
    return max(iocs, key=iocs.get), iocs


# --------------------------------------------------------------------------
# Step 3: Recover each key letter by chi-squared frequency analysis
# --------------------------------------------------------------------------
def chi_squared(column, shift):
    """Chi-squared of the column decrypted with the given shift vs English."""
    n = len(column)
    counts = Counter(ALPHABET[(ALPHABET.index(c) - shift) % 26] for c in column)
    total = 0.0
    for ch in ALPHABET:
        expected = ENGLISH_FREQ[ch] / 100 * n
        total += (counts.get(ch, 0) - expected) ** 2 / expected
    return total


def recover_key(text, key_len):
    key = ""
    details = []
    for col in split_columns(text, key_len):
        scores = [(chi_squared(col, s), s) for s in range(26)]
        scores.sort()
        best_score, best_shift = scores[0]
        key += ALPHABET[best_shift]
        details.append((ALPHABET[best_shift], best_score, scores[1][0]))
    return key, details


# --------------------------------------------------------------------------
# Encryption / decryption
# --------------------------------------------------------------------------
def vigenere_decrypt(ciphertext, key):
    out = []
    for i, c in enumerate(ciphertext):
        shift = ALPHABET.index(key[i % len(key)])
        out.append(ALPHABET[(ALPHABET.index(c) - shift) % 26])
    return "".join(out)


def vigenere_encrypt(plaintext, key):
    out = []
    for i, p in enumerate(plaintext):
        shift = ALPHABET.index(key[i % len(key)])
        out.append(ALPHABET[(ALPHABET.index(p) + shift) % 26])
    return "".join(out)


# --------------------------------------------------------------------------
# Diagrams
# --------------------------------------------------------------------------
def make_diagrams(text, key, iocs, factor_counts, out_dir):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    os.makedirs(out_dir, exist_ok=True)
    key_len = len(key)
    cols = split_columns(text, key_len)
    eng = [ENGLISH_FREQ[ch] for ch in ALPHABET]
    x = list(range(26))
    files = []

    # (a) IoC per candidate key length
    fig, ax = plt.subplots(figsize=(10, 4.5))
    ks = sorted(iocs)
    bars = ax.bar(ks, [iocs[k] for k in ks], color=["#c0392b" if k % key_len == 0 else "#7f8c8d" for k in ks])
    ax.axhline(ENGLISH_IOC, color="green", ls="--", label=f"English IoC ({ENGLISH_IOC})")
    ax.axhline(RANDOM_IOC, color="blue", ls=":", label=f"Random IoC ({RANDOM_IOC:.4f})")
    ax.set_xticks(ks)
    ax.set_xlabel("Candidate key length")
    ax.set_ylabel("Average column IoC")
    ax.set_title(f"Index of Coincidence by key length (chosen length = {key_len})")
    ax.legend()
    fig.tight_layout()
    path = os.path.join(out_dir, "vigenere_ioc.png")
    fig.savefig(path, dpi=150)
    plt.close(fig)
    files.append(path)

    # (b) Kasiski factor counts
    fig, ax = plt.subplots(figsize=(10, 4.5))
    ks = list(range(2, MAX_KEY_LEN + 1))
    ax.bar(ks, [factor_counts.get(k, 0) for k in ks],
           color=["#c0392b" if k % key_len == 0 else "#7f8c8d" for k in ks])
    ax.set_xticks(ks)
    ax.set_xlabel("Factor (candidate key length)")
    ax.set_ylabel("Number of repeat distances divisible")
    ax.set_title("Kasiski examination: factors of distances between repeated trigrams")
    fig.tight_layout()
    path = os.path.join(out_dir, "vigenere_kasiski.png")
    fig.savefig(path, dpi=150)
    plt.close(fig)
    files.append(path)

    # (c) Per column: ciphertext frequencies vs English, and after shifting back by key letter
    rows = key_len
    fig, axes = plt.subplots(rows, 2, figsize=(14, 2.6 * rows), squeeze=False)
    for i, col in enumerate(cols):
        cf = letter_percentages(col)
        shift = ALPHABET.index(key[i])
        shifted = [cf[(j + shift) % 26] for j in range(26)]
        ax = axes[i][0]
        ax.bar([v - 0.2 for v in x], cf, width=0.4, label="Ciphertext column", color="#c0392b")
        ax.bar([v + 0.2 for v in x], eng, width=0.4, label="English", color="#2980b9")
        ax.set_xticks(x)
        ax.set_xticklabels(list(ALPHABET), fontsize=7)
        ax.set_title(f"Column {i + 1}: raw ciphertext vs English", fontsize=9)
        ax.legend(fontsize=7)
        ax = axes[i][1]
        ax.bar([v - 0.2 for v in x], shifted, width=0.4, label=f"Column shifted by '{key[i]}' ({shift})", color="#27ae60")
        ax.bar([v + 0.2 for v in x], eng, width=0.4, label="English", color="#2980b9")
        ax.set_xticks(x)
        ax.set_xticklabels(list(ALPHABET), fontsize=7)
        ax.set_title(f"Column {i + 1}: after decryption with key letter '{key[i]}'", fontsize=9)
        ax.legend(fontsize=7)
    fig.suptitle("Vigenere: ciphertext column frequencies vs standard English frequencies", fontsize=12)
    fig.tight_layout(rect=[0, 0, 1, 0.98])
    path = os.path.join(out_dir, "vigenere_column_frequencies.png")
    fig.savefig(path, dpi=130)
    plt.close(fig)
    files.append(path)

    # (d) Whole ciphertext vs recovered plaintext vs English
    plain = vigenere_decrypt(text, key)
    fig, ax = plt.subplots(figsize=(12, 4.5))
    ax.bar([v - 0.27 for v in x], letter_percentages(text), width=0.27, label="Whole ciphertext", color="#c0392b")
    ax.bar(x, letter_percentages(plain), width=0.27, label="Recovered plaintext", color="#27ae60")
    ax.bar([v + 0.27 for v in x], eng, width=0.27, label="English", color="#2980b9")
    ax.set_xticks(x)
    ax.set_xticklabels(list(ALPHABET))
    ax.set_ylabel("Frequency (%)")
    ax.set_title("Overall letter frequencies: ciphertext is flattened, plaintext matches English")
    ax.legend()
    fig.tight_layout()
    path = os.path.join(out_dir, "vigenere_overall_frequencies.png")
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
        here, "input", "vigenere_cipher_text_Section_2_Team_09.txt")
    with open(path, encoding="utf-8") as f:
        ciphertext = clean_text(f.read())

    print("=" * 70)
    print("VIGENERE CIPHER CRYPTANALYSIS")
    print("=" * 70)
    print(f"Ciphertext file  : {os.path.basename(path)}")
    print(f"Ciphertext length: {len(ciphertext)} letters")
    print(f"Ciphertext IoC   : {index_of_coincidence(ciphertext):.4f} "
          f"(English {ENGLISH_IOC}, random {RANDOM_IOC:.4f})")

    # --- Kasiski ---
    repeats = kasiski(ciphertext, 3)
    factor_counts = kasiski_factor_counts(repeats)
    print("\n[1] Kasiski examination (repeated trigrams)")
    shown = sorted(repeats.items(), key=lambda kv: -len(kv[1]))[:10]
    for seq, d in shown:
        print(f"    {seq}: distances {d}")
    print("    Factor counts (factor: how many distances it divides):")
    top = sorted(factor_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:8]
    print("    " + ", ".join(f"{k}:{v}" for k, v in top))

    # --- IoC ---
    key_len, iocs = find_key_length(ciphertext)
    print("\n[2] Average column Index of Coincidence per key length")
    for k in sorted(iocs):
        mark = "  <-- chosen" if k == key_len else ""
        print(f"    L = {k:2d}: {iocs[k]:.4f}{mark}")
    print(f"    Key length = {key_len}")

    # --- key recovery ---
    key, details = recover_key(ciphertext, key_len)
    print("\n[3] Key letters from chi-squared frequency analysis")
    for i, (letter, best, second) in enumerate(details, 1):
        print(f"    Column {i}: key letter '{letter}' (shift {ALPHABET.index(letter):2d})"
              f"  chi2 = {best:7.2f}  (next best {second:7.2f})")

    plaintext = vigenere_decrypt(ciphertext, key)
    assert vigenere_encrypt(plaintext, key) == ciphertext  # round-trip check

    print("\n" + "=" * 70)
    print(f"RECOVERED KEYWORD: {key}")
    print("=" * 70)
    print("RECOVERED PLAINTEXT:")
    for i in range(0, len(plaintext), 70):
        print(plaintext[i:i + 70])
    print(f"\nPlaintext IoC: {index_of_coincidence(plaintext):.4f}")

    out_dir = os.path.join(here, "output")
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "vigenere_plaintext.txt"), "w", encoding="utf-8") as f:
        f.write(f"Keyword: {key}\n\n{plaintext}\n")
    try:
        files = make_diagrams(ciphertext, key, iocs, factor_counts, out_dir)
        print("\nDiagrams saved:")
        for p in files:
            print("   ", os.path.relpath(p, here))
    except ImportError:
        print("\n(matplotlib not installed - diagrams skipped)")


if __name__ == "__main__":
    main()
