# Final report – Introduction and objectives

Owner: Person 2

This report documents the three phases of our CY 261 term project:

1. **Phase 1 – Classical cryptanalysis.** Ciphertext-only attacks on two ciphertexts assigned to our team, one encrypted with the Vigenère cipher and one with the Playfair cipher.
2. **Phase 2 – Modern cryptography.** Practical experiments in CrypTool with one symmetric cipher, one asymmetric cryptosystem and one hash function, and an analysis of their security and performance.
3. **Phase 3 – Primality testing.** Implementation and comparison of the Fermat and Miller–Rabin probabilistic primality tests.

Our objectives were to:

- recover both plaintexts and their keys without being given the keys, and explain *why* the attacks work using the statistics of the English language;
- study how parameters such as key size, mode of operation and input size affect the security and performance of modern algorithms;
- compare the accuracy, reliability and execution time of two probabilistic primality tests on the same inputs, and show the limitation of the Fermat test on Carmichael numbers.

The Phase 1 and Phase 3 code is plain Python 3 and uses no high-level cryptographic libraries; matplotlib is used only to draw the diagrams. Every script runs from the command line and prints its results, and the numbers in this report were produced by those scripts.
