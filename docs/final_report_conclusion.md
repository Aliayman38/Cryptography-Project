# Final report – Conclusion and key findings

Owner: Person 2

- **Vigenère.** The ciphertext was broken without the key. Kasiski examination and the Index of Coincidence both gave a key length of 4, chi-squared frequency analysis recovered the keyword **KEEP**, and the plaintext is an excerpt on user authentication and the NIST electronic authentication model.
- **Playfair.** Brute-forcing all 17,576 three-letter keywords (13,800 distinct grids) with an English fitness score gave the keyword **MAP** with a clear margin over every other candidate; the plaintext is an excerpt on the Extensible Authentication Protocol (EAP).
- **Why the classical ciphers fail.** Both leave the statistics of the plaintext language visible. Once the Vigenère period is known, each column is a Caesar cipher broken by frequency analysis; Playfair keeps digraph statistics and a three-letter keyword gives a key space small enough to search in seconds.
- **Phase 2 (CrypTool):** _to be completed after Person 3 finishes the experiments._
- **Phase 3 (primality testing):** _to be completed after Person 4 finishes the comparison._
