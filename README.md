# HybridTSS: Hybrid Post-Quantum Threshold Secret Sharing Scheme

HybridTSS is a robust, distributed cryptographic system designed to protect highly sensitive data (like Degree Certificates) against both classical node compromises and future quantum computer attacks (Harvest-Now-Decrypt-Later).

It achieves this by wrapping **Shamir's Secret Sharing (SSS)** with **AES-256-GCM** encryption and securing the transmission of all shares across the network using the NIST standard Post-Quantum Key Encapsulation Mechanism, **ML-KEM-768 (FIPS 203)**.

---

##  1. Installation & Setup Guide (Windows)

Because we use actual, state-of-the-art Post-Quantum cryptography, the system requires compiling C-libraries. Follow these steps exactly:

### Step 1: Install Visual Studio Build Tools
1. Download **Visual Studio Build Tools 2026**.
2. During installation, select the **"Desktop development with C++"** workload.
3. This installs the essential C++ compilers (MSVC) needed to build the quantum-resistant math libraries natively on Windows.

### Step 2: Install Python Dependencies
Open your VS Code terminal (ensure your `venv` is activated) and install the python wrapper and the build system:
```powershell
pip install liboqs-python
pip install cmake
```
- **`pip install liboqs-python`**: Installs the Python wrapper interface for the Open Quantum Safe library.
- **`pip install cmake`**: Installs CMake, a tool that automates the building of C/C++ libraries.

### Step 3: Build the Post-Quantum C-Library (`liboqs`)
Run the following commands one by one in your terminal. 

**1. Download the source code:**
```powershell
git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git "$HOME\liboqs_src"
```
> *What this does: Downloads the raw C code for the `liboqs` cryptographic library from GitHub into a temporary folder.*

**2. Configure the build:**
```powershell
cmake -S "$HOME\liboqs_src" -B "$HOME\liboqs_src\build" -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON -DOQS_ENABLE_SIG_STFL_LMS=ON -DOQS_ENABLE_SIG_STFL_XMSS=ON -DOQS_HAZARDOUS_EXPERIMENTAL_ENABLE_SIG_STFL_KEY_SIG_GEN=ON -DCMAKE_INSTALL_PREFIX="$HOME\_oqs" -DCMAKE_WINDOWS_EXPORT_ALL_SYMBOLS=TRUE
```
> *What this does: Uses CMake to prepare the build environment specifically for Windows. It configures it to compile as a shared library (`.dll`) and sets the install destination to `C:\Users\YourName\_oqs`.*

**3. Compile the library:**
```powershell
cmake --build "$HOME\liboqs_src\build" --parallel 4
```
> *What this does: Uses 4 of your CPU cores simultaneously to translate the C code into executable machine code. This takes about a minute.*

**4. Install the library:**
```powershell
cmake --build "$HOME\liboqs_src\build" --target install
```
> *What this does: Copies the finished, compiled `oqs.dll` binary file and its headers into the `_oqs` folder where the Python wrapper expects to find it.*

### Step 4: Run the Application
```powershell
python main.py
```

---

## 2. Architecture & File Structure Explained

The project is heavily modularised into logical components. Here is exactly what every file does and why it exists.

### The Application & UI
* **`main.py`**
  * **What it is:** The main entry point. 
  * **Functions:** Spawns the 5 TCP server nodes in the background, runs the interactive menu loop, and handles the orchestrations for the demo cases (Full Quorum, Fault Tolerance, Below Threshold).
* **`ui.py`**
  * **What it is:** The terminal user interface manager.
  * **Functions:** Contains helpers like `print_tcp_connect()`, `print_box()`, and `print_certificate()`. 
  * **Why:** Keeps `main.py` clean by moving all the complex string formatting, colour codes (`colorama`), and box-drawing logic into one place.

### The Core Cryptography
* **`shamir.py`**
  * **What it is:** Pure mathematics. Implements Shamir's Secret Sharing over a 127-bit Mersenne Prime field.
  * **Functions:** `split_secret()` generates a random polynomial and evaluates it to create shares. `reconstruct_secret()` uses Lagrange interpolation to rebuild the secret.
  * **Why:** This provides the Information-Theoretic Security. If you have fewer than $K$ shares, it is mathematically impossible to guess the secret polynomial.
* **`crypto_wrap.py`**
  * **What it is:** The Layer 2 encryption module.
  * **Functions:** `encrypt_certificate()` and `decrypt_certificate()`. Uses AES-256-GCM.
  * **Why:** We don't split the massive Certificate JSON directly (too slow and inefficient). Instead, we generate a random 256-bit AES key, split the *key* with Shamir, and encrypt the *data* with AES.
* **`pq_channel.py`**
  * **What it is:** The Post-Quantum networking layer wrapper.
  * **Functions:** `generate_keypair()`, `encapsulate()`, `decapsulate()`, and AES payload encryption.
  * **Why:** Interfaces directly with the compiled `liboqs` C-library. It ensures that when nodes send Shamir shares over the TCP network, eavesdroppers with quantum computers cannot steal or decrypt the transit traffic.

### The Network Entities
* **`dealer.py`**
  * **What it is:** The entity that creates the secret.
  * **Functions:** `run_dealer()`. Generates the AES key, splits it, encrypts the certificate, and pushes the shares to the 5 nodes over TCP using PQ handshakes.
* **`client.py`**
  * **What it is:** The entity that reconstructs the secret.
  * **Functions:** `run_client()`. Connects to the nodes, pulls the shares, reconstructs the AES key, and decrypts the certificate.
* **`share_node.py`**
  * **What it is:** A standalone TCP server. `main.py` runs 5 of these simultaneously.
  * **Functions:** Listens on specific ports (9001-9005). Responds to JSON messages over TCP like `get_pubkey`, `store_share`, and `get_share`.
  * **Why:** Simulates a real-world distributed database where the HOD, Exam Cell, Registrar, etc., all physically hold their own piece of the puzzle on different servers.

### Utilities & Configuration
* **`config.py`**
  * **What it is:** Centralised settings.
  * **Functions:** Defines threshold parameters (`K=3`, `N=5`), the list of nodes, ports, and file paths. 
  * **Why:** Prevents "magic numbers" in the code. If you want to change the threshold, you only change it here.
* **`utils.py`**
  * **What it is:** Low-level networking helpers.
  * **Functions:** `send_msg()` and `recv_msg()`. 
  * **Why:** TCP sockets stream raw bytes; they don't natively know when a "message" ends. These functions automatically add a 4-byte length prefix to every JSON message so the receiver knows exactly how many bytes to read before parsing the JSON.
* **`benchmark.py`**
  * **What it is:** Performance testing and analytics.
  * **Functions:** Runs the reconstruction process 30 times and plots the latency overhead of ML-KEM-768 compared to classical networking, saving charts to the `data/results` folder using `matplotlib`.
* **`certificate_plaintext.json`**
  * **What it is:** The mock data representing the highly sensitive student degree certificate.
