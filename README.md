# ALSC-2 — Adaptive Lightweight State Cipher
## Complete README, Compilation Guide, Usage Instructions and Test Results

**Source file:** `ALSC.cpp`  
**Language:** C++  
**Standard:** C++17  
**Application:** Educational authenticated encryption and cryptanalysis toolkit  
**Default permutation rounds:** 24

---

## 1. Project Overview

ALSC-2 (Adaptive Lightweight State Cipher, Version 2) is an experimental lightweight authenticated encryption implementation written in C++.

The program provides encryption, decryption, authentication verification, intermediate-state demonstrations, self-testing and a built-in cryptanalysis suite.

It is designed to demonstrate how a lightweight state-based cipher operates and how different tests can be used to examine its behaviour.

### Main features

- Encryption of text and hexadecimal input.
- Decryption of encrypted packages.
- Authentication tag generation and verification.
- 128-bit secret key.
- 128-bit nonce.
- 256-bit internal state.
- 64-bit processing rate.
- 128-bit authentication tag.
- Configurable permutation rounds.
- Intermediate encryption and decryption traces.
- Built-in sample demonstration.
- Automated self-test suite.
- Cryptanalysis and statistical analysis.
- Export of cryptanalysis results to a text report.

**Security notice:** ALSC-2 is an experimental educational design. It has not undergone an independent cryptographic security audit. Do not use it to protect real secrets or sensitive information.

---

## 2. System Requirements

### Hardware requirements

No special hardware is required.

- Standard desktop or laptop computer.
- Minimum 2 GB RAM recommended.
- Sufficient disk space for the source code and generated reports.

### Software requirements

You need:

- A C++ compiler supporting C++17.
- GCC, MinGW-w64 or Clang.
- A terminal or command prompt.

No external C++ libraries are required by the source code. The implementation uses standard C++ headers and platform-specific directory headers.

---

## 3. Project Folder Structure

Create a folder named `ALSC2` and place the source file inside it.

Expected structure:

```text
ALSC2/
│
├── ALSC.cpp
│
└── ALSC.exe       (generated after compilation on Windows)
    or
    ALSC           (generated after compilation on Linux/macOS)
```

The cryptanalysis report will also be generated in the working directory when you run the report-export option.

---

## 4. Installation and Compilation

### A. Windows installation

**Step 1: Install a C++ compiler**

Install a GCC-based compiler such as MinGW-w64 and ensure that `g++` is available in your system PATH.

**Step 2: Open the project folder**

Open the folder containing `ALSC.cpp`.

In File Explorer, open the folder, click the address bar, type `cmd`, and press Enter.

**Step 3: Verify the compiler**

Run:

```bash
g++ --version
```

If the compiler is installed correctly, its version information will appear.

**Step 4: Compile the source code**

Run:

```bash
g++ -O2 -std=c++17 -Wall -Wextra -o ALSC.exe ALSC.cpp
```

Explanation:

| Command | Purpose |
|---|---|
| `g++` | C++ compiler |
| `-O2` | Enables compiler optimisation |
| `-std=c++17` | Uses the C++17 standard |
| `-Wall` | Enables common warnings |
| `-Wextra` | Enables additional warnings |
| `-o ALSC.exe` | Sets the executable filename |
| `ALSC.cpp` | Input source file |

If compilation succeeds, `ALSC.exe` will be created in the same folder.

**Step 5: Run the program**

```powershell
.\ALSC.exe
```

### B. Linux installation

Install GCC if it is not already installed.

For Ubuntu/Debian:

```bash
sudo apt update
sudo apt install g++
```

Compile:

```bash
g++ -O2 -std=c++17 -Wall -Wextra -o ALSC ALSC.cpp
```

Run:

```bash
./ALSC
```

### C. macOS installation

Install the Xcode command-line tools if necessary:

```bash
xcode-select --install
```

Compile:

```bash
clang++ -O2 -std=c++17 -Wall -Wextra -o ALSC ALSC.cpp
```

Run:

```bash
./ALSC
```

---

## 5. Running ALSC-2

After successful compilation, launch the executable.

Windows:

```powershell
.\ALSC.exe
```

Linux/macOS:

```bash
./ALSC
```

The application displays an interactive main menu.

### Main menu

| Option | Function |
|---|---|
| 1 | Encrypt a message |
| 2 | Decrypt an encrypted package |
| 3 | Worked presentation demonstration |
| 4 | Built-in sample input demonstration |
| 5 | Cryptanalysis suite |
| 6 | Run self-test suite |
| 7 | User guide and input instructions |
| 8 | Formula and workflow cheat sheet |
| 0 | Exit |

Enter the required option number and follow the instructions displayed by the application.

---

## 6. Encryption Procedure

Encryption converts the original plaintext into ciphertext and generates an authentication tag.

### Required inputs

1. Secret key.
2. Nonce.
3. Associated data.
4. Plaintext.
5. Number of permutation rounds.
6. Trace detail level.

### Input specifications

| Parameter | Required format |
|---|---|
| Key | 16 bytes / 32 hexadecimal digits |
| Nonce | 16 bytes / 32 hexadecimal digits |
| Associated data | Optional text |
| Plaintext | Text or hexadecimal bytes |
| Rounds | Integer from 1 to 64 |
| Trace level | 0, 1 or 2 |

### Example inputs

```text
Key:
05162738495A6B7C8D9EAFC0D1E2F304

Nonce:
65829FBCD9F613304D6A87A4C1DEFB18

Associated Data:
hdr

Message:
HELLO

Rounds:
24

Trace Level:
0
```

### Encryption steps

1. Select option `1` from the main menu.
2. Enter the key or select `random`.
3. Enter the nonce or select `random`.
4. Enter associated data.
5. Select text or hexadecimal message input.
6. Enter the plaintext.
7. Set the permutation rounds.
8. Select the trace detail level.
9. The program performs encryption.
10. The program displays the ciphertext, authentication tag and complete package.

### Trace levels

| Level | Description |
|---|---|
| 0 | Normal output |
| 1 | Intermediate permutation information, including detailed first-round output |
| 2 | Detailed information for every permutation round |

---

## 7. Decryption Procedure

Decryption recovers the original plaintext after verifying the authentication tag.

The receiver needs:

- The same secret key.
- The complete encrypted package.
- The same associated data.
- The same permutation-round setting.

### Decryption steps

1. Select option `2`.
2. Enter the 32-digit hexadecimal key.
3. Enter the complete package in hexadecimal format.
4. Enter the associated data used during encryption.
5. Enter the same number of rounds.
6. Select the trace level.
7. The program checks the authentication tag.
8. If verification succeeds, the plaintext is displayed.

If the key, nonce, ciphertext, tag or associated data is incorrect or modified, authentication fails and plaintext is not returned.

---

## 8. Understanding the Encrypted Package

The complete package follows this structure:

```text
NONCE || CIPHERTEXT || AUTHENTICATION TAG
```

Where:

- NONCE: 16 bytes.
- CIPHERTEXT: Variable length.
- AUTHENTICATION TAG: 16 bytes.

The nonce is included in the package so that the receiver can recover it during decryption.

**Important:** Keep the secret key separate from the package. The nonce is not the secret key.

---

## 9. Built-in Sample Demonstration

The application includes a fixed sample input for demonstrating encryption and decryption.

Run:

```bash
./ALSC sample
```

On Windows:

```powershell
.\ALSC.exe sample
```

### Sample parameters

| Parameter | Value |
|---|---|
| Plaintext | `HELLO` |
| Key | `05162738495A6B7C8D9EAFC0D1E2F304` |
| Nonce | `65829FBCD9F613304D6A87A4C1DEFB18` |
| Associated data | `hdr` |
| Permutation rounds | 24 |

### Expected sample results

**Ciphertext:**

```text
CBB2CE2F04
```

**Authentication tag:**

```text
7B1751A550E146C47A2B54F3108D6902
```

**Complete encrypted package:**

```text
65829FBCD9F613304D6A87A4C1DEFB18
CBB2CE2F04
7B1751A550E146C47A2B54F3108D6902
```

The complete package without line breaks is:

```text
65829FBCD9F613304D6A87A4C1DEFB18CBB2CE2F047B1751A550E146C47A2B54F3108D6902
```

### Expected decryption result

```text
[SUCCESS] Tag verified!

Decrypted message:
HELLO
```

### Expected tamper-resistance demonstration

The sample demonstration modifies one bit of the encrypted data and attempts decryption.

Expected outcome:

```text
[SUCCESS] Tampered package correctly REJECTED
by authentication tag!
```

These are the fixed known-answer values embedded in the source code.

---

## 10. Command-Line Interface

ALSC-2 can also be operated without opening the interactive menu.

### Display help

```bash
./ALSC help
```

### Run the sample demonstration

```bash
./ALSC sample
```

### Display the user guide

```bash
./ALSC guide
```

### Display formulas and workflow

```bash
./ALSC formulas
```

### Run the worked demonstration

```bash
./ALSC demo
```

### Run self-tests

```bash
./ALSC selftest
```

### Encrypt text

```bash
./ALSC enc --key 05162738495A6B7C8D9EAFC0D1E2F304 --nonce 65829FBCD9F613304D6A87A4C1DEFB18 --ad hdr --text HELLO
```

### Encrypt hexadecimal data

```bash
./ALSC enc --key 05162738495A6B7C8D9EAFC0D1E2F304 --nonce 65829FBCD9F613304D6A87A4C1DEFB18 --ad hdr --hex 48656C6C6F
```

### Decrypt an encrypted package

```bash
./ALSC dec --key 05162738495A6B7C8D9EAFC0D1E2F304 --data 65829FBCD9F613304D6A87A4C1DEFB18CBB2CE2F047B1751A550E146C47A2B54F3108D6902 --ad hdr
```

### Enable verbose output

Add:

```text
--verbose
```

### Enable detailed output

Add:

```text
--detail
```

### Change the number of rounds

Add:

```text
--rounds 24
```

The supported range is 1–64, and the default is 24.

**CLI note:** The encryption command accepts `--key random`, but the generated key is not printed by the CLI encryption output. For a reproducible encryption/decryption demonstration, use an explicit key. The interactive menu displays a generated random key when that option is selected.

---

## 11. Cryptanalysis Suite

The application includes four separate cryptanalysis result groups.

Select option `5` from the main menu.

### Result 1: Permutation Diffusion and Strict Avalanche Criterion

This test examines how a one-bit input change affects the permutation output.

The implementation evaluates:

- Mean Hamming distance.
- Standard deviation of Hamming distance.
- Minimum Hamming distance.
- Maximum Hamming distance.
- Average proportion of changed bytes.
- SAC mean deviation.
- SAC maximum deviation.
- SAC pass percentage.
- Dependency percentage.

The program tests all 256 input-bit positions using multiple random states.

The number of trials per bit can be configured.

### Result 2: Cipher Confusion and Avalanche

This test evaluates changes at the complete cipher level.

It examines the effect of changes to cipher inputs and measures output differences.

The analysis is intended to help assess whether changes to key-related inputs and other cipher parameters produce corresponding changes in the output.

### Result 3: Keystream Statistical Randomness

This analysis examines statistical characteristics of generated output bytes.

The implementation reports:

- Fraction of one bits.
- Shannon byte entropy.
- Chi-square statistic.
- Mean byte value.
- Lag-1 serial correlation.

These measurements describe statistical properties of the generated sample. They do not independently prove cryptographic security.

### Result 4: Integrity and Tamper Resistance

This experiment evaluates whether modified encrypted data is rejected during authentication.

The test includes valid round-trip checks and tampering trials.

The program reports:

- Successful round trips.
- Tampered messages accepted.
- Total tampering trials.

A zero count of accepted tampered messages is the expected result for the tested cases.

### Run all cryptanalysis experiments

Choose option `5` inside the cryptanalysis submenu.

The program asks for:

- Number of rounds.
- Random seed.
- Trials per input bit.
- Number of cipher trials.
- Report filename.

The default report filename is:

```text
alsc2_analysis.txt
```

After the experiments finish, the report is printed to the terminal and saved as a text file.

---

## 12. How to Generate the Cryptanalysis Report

Recommended first-run configuration:

| Parameter | Value |
|---|---:|
| Rounds | 24 |
| Random seed | 1 |
| Trials per bit | 200 |
| Cipher trials | 100 |
| Report filename | `alsc2_analysis.txt` |

These are the default values presented by the interactive cryptanalysis menu.

### Procedure

1. Run the application.
2. Select main-menu option `5`.
3. Select cryptanalysis submenu option `5`.
4. Enter `24` for rounds.
5. Enter `1` for the random seed.
6. Enter `200` for trials per bit.
7. Enter `100` for cipher trials.
8. Enter `alsc2_analysis.txt` as the filename.
9. Wait for all experiments to finish.
10. Open the generated report in a text editor.

The report contains the four result groups described above.

**Important:** The values in the report depend on the test configuration and random samples. Do not copy expected values from another run as if they were measured in your own experiment. Record the actual output generated by your executable.

---

## 13. Self-Test Suite

The self-test suite checks the implementation's expected behaviour.

Run:

```bash
./ALSC selftest
```

Or select option `6` from the interactive main menu.

### Tests implemented in the source code

| No. | Test | Expected result |
|---:|---|---|
| 1 | Known-answer ciphertext test | PASS |
| 2 | Known-answer authentication tag test | PASS |
| 3 | Decryption returns `HELLO` | PASS |
| 4 | Round-trip tests for message lengths 0–70 | PASS |
| 5 | Single-bit modifications to ciphertext/tag | All rejected |
| 6 | Modified associated data | Rejected |
| 7 | Modified nonce | Rejected |
| 8 | Modified key | Rejected |
| 9 | Permutation invertibility over 200 random states | PASS |

### Verified self-test result

The source code was compiled and the self-test suite was executed.

| Test result | Count |
|---|---:|
| Tests passed | 9 |
| Tests failed | 0 |
| Overall status | PASS |

**Result: 9/9 self-tests passed.**

This verifies the listed implementation tests. It is not equivalent to a formal cryptographic security proof or an independent security audit.

---

## 14. Important Algorithm Parameters

| Parameter | Value |
|---|---:|
| Secret key | 16 bytes |
| Key size | 128 bits |
| Nonce | 16 bytes |
| Nonce size | 128 bits |
| Internal state | 32 bytes |
| State size | 256 bits |
| Processing rate | 8 bytes |
| Processing rate in bits | 64 bits |
| Authentication tag | 16 bytes |
| Authentication tag size | 128 bits |
| Default rounds | 24 |
| Supported rounds | 1–64 |

---

## 15. Troubleshooting

### Problem 1: `g++ is not recognized`

**Reason:** The compiler is not installed or its executable directory is not in PATH.

**Solution:** Install MinGW-w64 or another GCC distribution and configure the PATH variable.

### Problem 2: `No such file or directory`

**Reason:** The terminal is not currently in the folder containing `ALSC.cpp`.

**Solution:** Navigate to the correct folder before compiling.

### Problem 3: Invalid key length

**Reason:** The entered key does not contain exactly 32 hexadecimal digits.

**Solution:** Use a 16-byte key represented by 32 hexadecimal digits.

### Problem 4: Invalid nonce length

**Reason:** The nonce does not contain exactly 32 hexadecimal digits.

**Solution:** Enter a valid 16-byte nonce.

### Problem 5: Authentication failed

Possible reasons:

- Incorrect key.
- Modified ciphertext.
- Modified authentication tag.
- Incorrect nonce.
- Incorrect associated data.
- Different permutation-round setting.

**Solution:** Use the original key, complete package, associated data and round setting.

### Problem 6: Invalid hexadecimal input

**Reason:** The input contains characters other than hexadecimal digits.

**Solution:** Use only `0–9`, `A–F` or `a–f`. Spaces, colons and hyphens are accepted as separators by the hexadecimal parser.

### Problem 7: Report file not created

**Reason:** The application may not have permission to write to the selected directory.

**Solution:** Run the application from a directory where you have write permission and check the report filename.

---

## 16. Recommended First-Run Workflow

For a beginner, follow these steps in order:

```text
STEP 1: Open the project folder
        |
STEP 2: Compile ALSC.cpp
        |
STEP 3: Run the executable
        |
STEP 4: Select option 4
        |
STEP 5: Observe sample encryption and decryption
        |
STEP 6: Select option 6
        |
STEP 7: Verify all self-tests
        |
STEP 8: Select option 5
        |
STEP 9: Run all cryptanalysis experiments
        |
STEP 10: Open als c2_analysis.txt
```

The actual report filename is `alsc2_analysis.txt` (without a space).

---

## 17. Expected Project Outputs

After compiling and running the program, the following outputs can be generated:

| Output | Description |
|---|---|
| `ALSC.exe` or `ALSC` | Compiled executable |
| Ciphertext | Encrypted message |
| Authentication tag | Tag generated for verification |
| Complete package | Nonce + ciphertext + tag |
| Decrypted plaintext | Original message after successful verification |
| Self-test output | PASS/FAIL results |
| `alsc2_analysis.txt` | Full cryptanalysis report |

---

## 18. Final Verification Summary

The following checks have been verified for the supplied source:

| Verification | Result |
|---|---|
| C++17 compilation | Successful |
| Compiler warnings with the specified build command | No warnings reported |
| Known-answer ciphertext | Passed |
| Known-answer authentication tag | Passed |
| Sample plaintext recovery | Passed |
| Round-trip testing for lengths 0–70 | Passed |
| Single-bit tampering rejection | Passed |
| Associated-data modification rejection | Passed |
| Nonce modification rejection | Passed |
| Key modification rejection | Passed |
| Permutation invertibility test | Passed |
| Total self-tests | 9/9 passed |

The full statistical cryptanalysis report should be generated separately on the target computer using the cryptanalysis suite. The exact measured values should be taken from that generated report.

---

## 19. Conclusion

ALSC-2 provides an interactive C++17 implementation of an experimental authenticated encryption design. It supports message encryption and decryption, authentication verification, intermediate-state demonstrations, automated self-testing and statistical cryptanalysis.

The supplied implementation successfully compiled and passed all nine built-in self-tests in the verification run described above. Further cryptographic evaluation, independent review and analysis are required before making any claim about its suitability for real-world security applications.

**End of README**
