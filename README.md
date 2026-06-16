# MDB Password Recovery Tool (Python)

A Python-based directory monitoring tool designed to automatically detect and decrypt database passwords for Microsoft Access (`.mdb`) files. It supports JET 3 (Access 97) and JET 4 (Access 2000/XP/2003) engines.

---

## 🚀 Features

* **Folder Monitoring**: Actively watches the designated `mdbfolder/` directory for any new or modified `.mdb` files.
* **Instant Decryption**: Uses standard XOR decryption keys to extract and decode passwords in milliseconds.
* **Version Identification**: Detects database engines including:
  * **JET 3** (Microsoft Access 97)
  * **JET 4** (Microsoft Access 2000/XP/2003)
  * **AccessDB 2007** (with AES protection warning)
  * **AccessDB 2010** (with AES protection warning)
* **Automatic Exclusions**: Fully pre-configured `.gitignore` to prevent database files in the monitoring directory from being pushed to version control.
* **Pure Python**: Standard library imports only (`os`, `sys`, `time`, `struct`). No additional dependencies (`pip install`) required.

---

## 🔍 How it Works

Under the hood, older Microsoft Access databases (`.mdb`) store password information in plain sight within the database's header page (Page 0). 

1. **Header Verification**: The script reads the first `4096` bytes (one database page size) of the file and validates the Page ID (offset `0x00` must be `0`).
2. **Version Extraction**: Reads a 4-byte little-endian integer from offset `0x14` to determine the database engine format.
3. **Decryption Logic**:
   * **JET 3**: The password buffer is located at offset `0x42` (20 bytes). The script XORs each byte with a static 18-byte key array to reveal the password.
   * **JET 4**: The password buffer is located at offset `0x42` (40 bytes), unpacked as 20 unsigned shorts. It XORs the buffer with a 20-word key array and dynamically applies a 2-byte magic key from offset `0x66` to correct characters exceeding standard ASCII.
   * **Access 2007/2010+ (`.accdb`)**: Uses strong AES encryption. The tool will identify the file format but alert the user that decryption is not supported due to the secure hashing and AES layers.

---

## 🛠️ Usage

### Prerequisites
* Python 3.6 or higher installed on your system.

### Setup and Running
1. Clone the repository:
   ```bash
   git clone https://github.com/alzithetrivialmind/mdbtools.git
   cd mdbtools
   ```

2. Run the monitoring script:
   ```bash
   python3 mdbrecovery.py
   ```

3. The script will automatically create a directory named `mdbfolder/` if it does not already exist.

4. Copy or move your `.mdb` file(s) into the `mdbfolder/` directory.

5. The terminal will immediately output the database details and password:
   ```text
   ============================================================
         MDB Password Recovery Tool - Folder Monitor (Python)
   ============================================================
   Memantau folder: 'mdbfolder'
   Silakan taruh berkas .mdb Anda ke dalam folder tersebut.
   Tekan Ctrl+C untuk menghentikan program.
   ============================================================

   ==================================================
   [*] Menemukan Berkas: sample_database.mdb
   [+] Versi Database : JET 4 (Access 2000/XP/2003)
   [+] Username Default: Admin
   [+] Password         : MySecurePassword123
   ==================================================
   ```

6. Press `Ctrl + C` in the terminal to stop monitoring.

---

## 📂 Project Structure

```text
├── .gitignore          # Excludes temporary files and *.mdb files inside mdbfolder
├── LICENSE             # Project MIT License
├── README.md           # Documentation (this file)
├── mdbrecovery.py      # Core python script for monitoring and decryption
└── mdbfolder/          # Watch folder for Access database files (contents ignored by Git)
    └── .gitkeep        # Keeps folder tracked in Git repository
```

---

## ⚠️ Disclaimer

This tool is designed for educational, administrative, and authorized recovery purposes only (e.g., retrieving password locks on legacy corporate databases or auditing vulnerabilities). Do not use this tool on files or systems for which you do not have explicit authorization.
