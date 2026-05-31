# HybridTSS: Secure Academic Integrity Verification System

## Hybrid Post-Quantum Threshold Secret Sharing + NLP-Based Duplicate Detection

HybridTSS is a distributed cryptographic and academic-integrity verification system. It was originally designed to protect sensitive student degree certificates using **AES-256-GCM**, **Shamir Secret Sharing**, and **ML-KEM-768 post-quantum secure TCP channels**.

The project has now been extended into a **Secure Academic Integrity Verification System** that can:

- Accept conference papers in `.pdf` or `.txt` format.
- Encrypt and securely store the original submitted academic papers.
- Extract text from papers.
- Detect duplicate papers, reused content, title-changed submissions, and possible conference reuse.
- Generate a detailed academic integrity similarity report.
- Encrypt and protect the generated report using threshold cryptography.
- Reconstruct certificates, papers, and reports only when the threshold number of shares is available.

---

## 1. Project Motivation

The original project focused on securing student degree certificates. However, blockchain-based systems can already provide certificate immutability and verification.

Academic institutions face another important issue: the same or highly similar conference papers may be submitted under different titles, reused across conferences, or partially copied. Blockchain does not directly detect content-level duplication or protect confidential similarity reports.

This project addresses that gap by combining:

- NLP-based academic paper similarity detection
- Duplicate and title-changed paper detection
- Secure custody of original submitted papers
- Privacy-preserving similarity report storage
- Threshold-based access control
- Post-quantum secure share transmission using ML-KEM-768

---

## 2. Core Security Architecture

HybridTSS protects sensitive academic payloads using the following layers:

```text
Sensitive payload
(certificate / paper / similarity report)
        ↓
AES-256-GCM encryption
        ↓
AES key split using Shamir Secret Sharing
        ↓
Shares distributed to 5 TCP nodes
        ↓
Share transfer protected using ML-KEM-768
        ↓
Any 3 out of 5 shares reconstruct the AES key
        ↓
Payload is decrypted only after threshold reconstruction
```

### Threshold Configuration

```text
K = 3
N = 5
```

This means any **3 out of 5 shares** can reconstruct the secret, but **2 shares are insufficient**.

---

## 3. Implemented Features

### 3.1 Certificate Security

- AES-256-GCM encryption of certificate JSON payload.
- Shamir Secret Sharing over a 127-bit Mersenne prime field.
- 5 independent TCP share nodes.
- 3-of-5 threshold reconstruction.
- ML-KEM-768 secure share transmission.
- Full-quorum reconstruction demo.
- Fault tolerance demo.
- Below-threshold failure demo.
- Network health/status display.
- Benchmarking suite.

### 3.2 Academic Integrity Verification

| Feature | Description |
|---|---|
| PDF/TXT input | Accepts conference papers in `.pdf` and `.txt` format |
| Paper encryption | Encrypts original submitted papers using AES-256-GCM |
| Paper key protection | Splits paper AES keys using Shamir Secret Sharing |
| ML-KEM share transport | Distributes shares to TCP nodes using ML-KEM-768 where available |
| Text extraction | Extracts paper content using PyMuPDF for PDFs |
| Preprocessing | Cleans and normalizes extracted text |
| Section parsing | Extracts title, abstract, introduction, methodology, results, conclusion, references |
| TF-IDF similarity | Computes section-wise cosine similarity |
| Metadata checking | Compares title, authors, keywords, and year |
| Duplicate detection | Detects exact duplicate, title-changed duplicate, partial plagiarism, conference reuse, and low similarity |
| Report generation | Generates JSON and TXT academic integrity reports |
| Report encryption | Encrypts similarity reports using AES-256-GCM |
| Report reconstruction | Decrypts reports only after threshold-share reconstruction |
| Paper recovery | Recovers encrypted original papers after threshold reconstruction |

---

## 4. Final System Workflow

### 4.1 Conference Paper Verification Workflow

```text
Select Paper A and Paper B
        ↓
Encrypt original Paper A and Paper B
        ↓
Split paper AES keys using Shamir Secret Sharing
        ↓
Distribute paper shares to ML-KEM-secured TCP nodes
        ↓
Extract text from PDF/TXT papers
        ↓
Clean and preprocess text
        ↓
Parse academic sections
        ↓
Compute section-wise TF-IDF similarity
        ↓
Compare metadata
        ↓
Classify academic integrity risk
        ↓
Generate similarity report
        ↓
Save report as JSON and TXT
```

### 4.2 Secure Report Workflow

```text
Generated similarity report
        ↓
AES-256-GCM encryption
        ↓
AES key split using Shamir Secret Sharing
        ↓
Shares distributed to TCP nodes using ML-KEM-768
        ↓
Any 3 shares reconstruct the AES key
        ↓
Similarity report is decrypted and displayed
```

### 4.3 Secure Paper Recovery Workflow

```text
Encrypted paper file
        ↓
Retrieve at least 3 paper-key shares
        ↓
Reconstruct AES key
        ↓
Decrypt encrypted paper
        ↓
Recover original PDF/TXT file
```

---

## 5. Directory Structure

```text
HybridTSS-Hybrid-Post-Quantum-Threshold-Secret-Sharing-Scheme/
│
├── academic_integrity/
│   ├── __init__.py
│   ├── text_extractor.py
│   ├── preprocessor.py
│   ├── section_parser.py
│   ├── similarity_engine.py
│   ├── metadata_checker.py
│   ├── duplicate_detector.py
│   ├── report_generator.py
│   ├── secure_report_service.py
│   └── secure_paper_service.py
│
├── data/
│   ├── keys/
│   ├── results/
│   │   ├── latency_comparison.png
│   │   └── size_comparison.png
│   ├── shares/
│   ├── papers/
│   │   ├── paper_1_original_predictive_maintenance.pdf
│   │   ├── paper_2_title_changed_duplicate.pdf
│   │   ├── paper_3_different_solar_forecasting.pdf
│   │   ├── sample_paper_1.txt
│   │   ├── sample_paper_2_title_changed.txt
│   │   └── sample_paper_3_different.txt
│   ├── reports/
│   │   ├── similarity_report.json
│   │   └── similarity_report.txt
│   ├── encrypted/
│   │   ├── secured_similarity_report.enc
│   │   └── papers/
│   │       ├── paper_a.enc
│   │       ├── paper_b.enc
│   │       ├── query_paper.enc
│   │       ├── recovered_paper_a.pdf
│   │       ├── recovered_paper_b.pdf
│   │       └── recovered_query_paper.pdf
│   └── certificate.enc
│
├── liboqs/
├── .gitignore
├── README.md
├── benchmark.py
├── certificate_plaintext.json
├── client.py
├── config.py
├── crypto_wrap.py
├── dealer.py
├── main.py
├── pq_channel.py
├── requirements.txt
├── shamir.py
├── share_node.py
├── ui.py
└── utils.py
```

---

## 6. Important Files

### `main.py`
Main application entry point. It starts the share nodes, initializes certificate share distribution, and provides the interactive menu.

### `config.py`
Central configuration file. Contains threshold values, node definitions, paths, benchmark settings, ML-KEM settings, and academic-integrity paths.

### `crypto_wrap.py`
AES-256-GCM encryption/decryption layer. Supports certificate encryption and generic payload encryption.

### `shamir.py`
Implements Shamir Secret Sharing over:

```python
P = 2**127 - 1
```

### `pq_channel.py`
Implements ML-KEM-768 secure channel functions using `liboqs-python`.

### `dealer.py`
Generates AES keys, encrypts payloads, splits keys into Shamir shares, and distributes certificate shares.

### `client.py`
Retrieves shares from nodes and reconstructs encrypted payloads.

### `share_node.py`
TCP node server. Stores and returns Shamir shares for certificates, similarity reports, and encrypted paper files.

### `academic_integrity/text_extractor.py`
Extracts text from `.txt` and `.pdf` files.

### `academic_integrity/similarity_engine.py`
Calculates section-wise TF-IDF cosine similarity.

### `academic_integrity/duplicate_detector.py`
Classifies paper similarity risk.

### `academic_integrity/report_generator.py`
Generates readable TXT and structured JSON similarity reports.

### `academic_integrity/secure_report_service.py`
Encrypts and reconstructs academic integrity similarity reports.

### `academic_integrity/secure_paper_service.py`
Encrypts and reconstructs original submitted conference papers.

---

## 7. Similarity Classification Logic

| Classification | Criteria |
|---|---|
| Exact Duplicate | Overall similarity ≥ 90% |
| Title-Changed Duplicate | Title similarity < 60%, abstract ≥ 80%, methodology ≥ 80%, overall ≥ 75% |
| Possible Conference Reuse | Overall ≥ 70% and author overlap ≥ 60% |
| Partial Plagiarism / Reused Content | Overall between 60% and 75%, or any major section ≥ 85% |
| Moderate Similarity | Overall between 40% and 60% |
| Low Similarity | Overall < 40% |

### Section Weights

| Section | Weight |
|---|---:|
| Title | 10% |
| Abstract | 20% |
| Introduction | 15% |
| Methodology | 20% |
| Results | 15% |
| Conclusion | 10% |
| References | 10% |

---

## 8. Requirements

```text
pycryptodome>=3.20.0
cryptography>=41.0.0
liboqs-python>=0.12.0
colorama>=0.4.6
matplotlib>=3.8.0
numpy>=1.24.0
scikit-learn>=1.3.0
pymupdf>=1.23.0
```

---

# 9. Running on a Remote Linux / WSL System

Use this when setting up the project on a new machine.

## 9.1 Install System Dependencies

```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-venv git cmake build-essential dos2unix
```

## 9.2 Clone the Repository

```bash
git clone <your-github-repo-url>
cd HybridTSS-Hybrid-Post-Quantum-Threshold-Secret-Sharing-Scheme
```

Replace:

```text
<your-github-repo-url>
```

with your actual GitHub repository link.

## 9.3 Create and Activate Virtual Environment

```bash
python3 -m venv venv_wsl
source venv_wsl/bin/activate
```

## 9.4 Install Python Dependencies

```bash
python -m pip install --upgrade pip setuptools wheel
pip install -r requirements.txt
```

If `liboqs-python` fails, install the normal dependencies first:

```bash
pip install pycryptodome cryptography colorama matplotlib numpy scikit-learn pymupdf
```

Then install and configure liboqs separately as shown below.

---

# 10. liboqs / ML-KEM-768 Setup on Remote Linux / WSL

## 10.1 Clone liboqs

```bash
rm -rf ~/liboqs_src
git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git ~/liboqs_src
```

## 10.2 Build and Install liboqs

```bash
cmake -S ~/liboqs_src -B ~/liboqs_src/build \
  -DBUILD_SHARED_LIBS=ON \
  -DOQS_BUILD_ONLY_LIB=ON \
  -DOQS_ENABLE_SIG_STFL_LMS=ON \
  -DOQS_ENABLE_SIG_STFL_XMSS=ON \
  -DOQS_HAZARDOUS_EXPERIMENTAL_ENABLE_SIG_STFL_KEY_SIG_GEN=ON \
  -DCMAKE_INSTALL_PREFIX=~/_oqs
```

```bash
cmake --build ~/liboqs_src/build --parallel $(nproc)
cmake --build ~/liboqs_src/build --target install
```

## 10.3 Set Library Path

For current terminal session:

```bash
export LD_LIBRARY_PATH=~/_oqs/lib:$LD_LIBRARY_PATH
```

To make it permanent:

```bash
echo 'export LD_LIBRARY_PATH=~/_oqs/lib:$LD_LIBRARY_PATH' >> ~/.bashrc
source ~/.bashrc
```

## 10.4 Install Python Wrapper

```bash
pip install liboqs-python
```

## 10.5 Verify Installation

```bash
python -c "import oqs; print('liboqs-python OK')"
python -c "from Crypto.Cipher import AES; print('pycryptodome OK')"
python -c "import fitz; print('PyMuPDF OK')"
python -c "import sklearn; print('scikit-learn OK')"
```

---

# 11. Running on Local WSL for Demo

Use this when your WSL environment is already configured.

## 11.1 Go to Project Directory

```bash
cd "/mnt/e/nps el/HybridTSS-Hybrid-Post-Quantum-Threshold-Secret-Sharing-Scheme"
```

## 11.2 Activate Environment

If your virtual environment is named `venv_wsl`:

```bash
source venv_wsl/bin/activate
```

If your virtual environment is named `venv`:

```bash
source venv/bin/activate
```

## 11.3 Set ML-KEM Library Path

```bash
export LD_LIBRARY_PATH=~/_oqs/lib:$LD_LIBRARY_PATH
```

## 11.4 Start the Project

Use:

```bash
python main.py
```

Do **not** run:

```bash
main.py
```

because Linux will show:

```text
main.py: command not found
```

The correct command is:

```bash
python main.py
```

---

## 12. Main Menu

```text
1  Run Full End-to-End Demo
2  Display Network Status
3  Reconstruct Original Secret (ML-KEM-768 mode)
4  Node Failures (fault tolerance)
5  Compare Two Conference Papers
6  Compare New Paper Against Paper Database
7  Generate and Secure Similarity Report
8  Reconstruct and View Secured Report
9  Secure/Decrypt Encrypted Paper Files
10 Benchmark (latency + size plots)
11 Self-Tests (Shamir + KEM verify)
0  Exit
```

---

# 13. Recommended Live Demo Sequence

This is the safest and most impressive demo flow.

## Step 1: Start the System

```bash
python main.py
```

The system should:

- Start 5 TCP share nodes.
- Show all nodes online.
- Encrypt the certificate.
- Split and distribute certificate shares using ML-KEM-768.

---

## Step 2: Display Network Status

Choose:

```text
2
```

Expected:

```text
Node 1 ONLINE
Node 2 ONLINE
Node 3 ONLINE
Node 4 ONLINE
Node 5 ONLINE
```

---

## Step 3: Compare Two Conference Papers

Choose:

```text
5
```

Enter:

```text
data/papers/paper_1_original_predictive_maintenance.pdf
data/papers/paper_2_title_changed_duplicate.pdf
```

The system will:

1. Encrypt both original paper files.
2. Split their AES keys using Shamir Secret Sharing.
3. Distribute paper shares to ML-KEM-secured TCP nodes.
4. Extract text from the PDFs.
5. Parse academic sections.
6. Compute similarity.
7. Generate a report.

Expected example:

```text
Overall Similarity   97.9%
Classification       Exact Duplicate
Risk Level           Critical
```

If using the `.txt` title-changed pair:

```text
data/papers/sample_paper_1.txt
data/papers/sample_paper_2_title_changed.txt
```

Expected:

```text
Classification       Title-Changed Duplicate
Risk Level           High
```

---

## Step 4: Save the Report

When asked:

```text
Save report to data/reports/? [Y/n]:
```

Enter:

```text
y
```

---

## Step 5: Compare Paper Against Database

Choose:

```text
6
```

Enter query paper:

```text
data/papers/paper_1_original_predictive_maintenance.pdf
```

Expected ranked output:

```text
Rank  Paper                                    Overall  Risk        Classification
1     paper_2_title_changed_duplicate.pdf        97.9%  Critical    Exact Duplicate
2     sample_paper_1.txt                         87.1%  High        Title-Changed Duplicate
3     sample_paper_2_title_changed.txt           85.0%  High        Title-Changed Duplicate
4     paper_3_different_solar_forecasting.pdf     17.4%  Low         Low Similarity
5     sample_paper_3_different.txt                2.4%  Low         Low Similarity
```

---

## Step 6: Secure Similarity Report

Choose:

```text
7
```

Expected:

```text
AES-256-GCM encryption complete
Distributed report shares to 5/5 nodes
AES key split into 3 chunks
Each chunk split into 5 shares with K=3 threshold
Report security pipeline complete
```

---

## Step 7: Reconstruct and View Secured Report

Choose:

```text
8
```

Expected:

```text
Loaded 3 report share files
Report decrypted successfully
Decryption successful
```

The original academic integrity report should be displayed.

---

## Step 8: Recover Encrypted Paper File

Choose:

```text
9
```

Select:

```text
1
```

for Paper A.

Expected:

```text
Paper decrypted successfully
Recovered paper saved at:
data/encrypted/papers/recovered_paper_a.pdf
```

This proves the original submitted paper was encrypted and can be recovered through threshold reconstruction.

---

## Step 9: Full Certificate Threshold Demo

Choose:

```text
1
```

This demonstrates:

1. Full quorum reconstruction.
2. Fault tolerance with 2 failed nodes.
3. Below-threshold failure when only 2 shares remain.
4. Restarting nodes and redistributing shares.

Expected important output:

```text
RECONSTRUCTION FAILED — BELOW THRESHOLD
Shares collected: 2 / 3
Correct: secret is information-theoretically irrecoverable
```

---

## Step 10: Benchmark

Choose:

```text
10
```

Expected:

- Reconstruction latency results.
- Classic vs PQ timing comparison.
- Plots saved to:

```text
data/results/latency_comparison.png
data/results/size_comparison.png
```

---

## Step 11: Self-Tests

Choose:

```text
11
```

Expected:

```text
shamir.py tests PASSED
pq_channel.py tests PASSED
KEM self-test: PASS
KEM-DEM self-test: PASS
```

---

# 14. Standalone Test Commands

## 14.1 Test PDF Extraction

```bash
python -c "
from academic_integrity.text_extractor import extract_text
p1 = extract_text('data/papers/paper_1_original_predictive_maintenance.pdf')
print('chars:', len(p1))
print(p1[:200])
"
```

## 14.2 Test Paper Encryption and Recovery

```bash
python -c "
from academic_integrity.secure_paper_service import secure_paper_file, decrypt_secured_paper

ok = secure_paper_file(
    'data/papers/paper_1_original_predictive_maintenance.pdf',
    label='paper_a'
)
print('secure paper:', ok)

out = decrypt_secured_paper(label='paper_a')
print('recovered:', out)
"
```

Expected:

```text
secure paper: True
recovered: data/encrypted/papers/recovered_paper_a.pdf
```

## 14.3 Test Report Encryption and Decryption

```bash
python -c "
from academic_integrity.secure_report_service import secure_report, decrypt_secured_report

ok = secure_report(
    report_path='data/reports/similarity_report.txt',
    encrypted_path='data/encrypted/secured_similarity_report.enc'
)
print('secure_report:', ok)

txt = decrypt_secured_report(
    encrypted_path='data/encrypted/secured_similarity_report.enc'
)
print('decrypt ok:', txt is not None)
print(txt[:300] if txt else 'NO TEXT')
"
```

## 14.4 Kill Old Ports Manually if Needed

If ports are stuck:

```bash
sudo fuser -k 9001/tcp
sudo fuser -k 9002/tcp
sudo fuser -k 9003/tcp
sudo fuser -k 9004/tcp
sudo fuser -k 9005/tcp
```

Then restart:

```bash
python main.py
```

---

# 15. Expected Results

## 15.1 Exact Duplicate PDF Test

```text
Paper A: paper_1_original_predictive_maintenance.pdf
Paper B: paper_2_title_changed_duplicate.pdf

Overall Similarity: 97.9%
Classification: Exact Duplicate
Risk Level: Critical
```

## 15.2 Title-Changed TXT Test

```text
Paper A: sample_paper_1.txt
Paper B: sample_paper_2_title_changed.txt

Classification: Title-Changed Duplicate
Risk Level: High
```

## 15.3 Different Paper Test

```text
Paper A: paper_1_original_predictive_maintenance.pdf
Paper B: paper_3_different_solar_forecasting.pdf

Classification: Low Similarity
Risk Level: Low
```

---

# 16. Troubleshooting

## `main.py: command not found`

Wrong:

```bash
main.py
```

Correct:

```bash
python main.py
```

## `ModuleNotFoundError`

Activate your virtual environment:

```bash
source venv_wsl/bin/activate
```

Then reinstall requirements:

```bash
pip install -r requirements.txt
```

## `liboqs` import error

Set the library path:

```bash
export LD_LIBRARY_PATH=~/_oqs/lib:$LD_LIBRARY_PATH
```

Then verify:

```bash
python -c "import oqs; print('liboqs-python OK')"
```

## Ports already in use

```bash
sudo fuser -k 9001/tcp 9002/tcp 9003/tcp 9004/tcp 9005/tcp
```

## PDF extraction fails

Check PyMuPDF:

```bash
python -c "import fitz; print('PyMuPDF OK')"
```

---

# 17. Final Project Explanation for Report / Viva

Earlier, the project focused on securing student certificates. However, certificate verification and immutability can also be provided using blockchain-based systems. Therefore, the project was extended to solve another important academic problem: duplicate or reused conference paper submissions.

The enhanced system detects duplicate or title-modified conference papers using section-wise text similarity, metadata comparison, and duplicate classification logic. It then protects both the original submitted academic papers and the generated similarity report using AES-256-GCM encryption. The AES keys are split using Shamir Secret Sharing with a 3-of-5 threshold and distributed over ML-KEM-768-secured TCP channels.

Thus, the final system combines academic integrity verification with privacy-preserving, post-quantum threshold cryptographic security.

---

# 18. Final Project Title

**Secure Academic Integrity Verification System using Hybrid Post-Quantum Threshold Cryptography and NLP-Based Duplicate Detection**

---

# 19. Known Notes

- PDF comparison requires PyMuPDF.
- ML-KEM features require `liboqs-python` and liboqs shared libraries.
- The PDF duplicate pair may classify as **Exact Duplicate** if the extracted titles are similar.
- The TXT duplicate pair is useful for demonstrating **Title-Changed Duplicate**.
- The system can recover encrypted submitted papers using option 9.
- Benchmark graphs are saved under `data/results/`.
