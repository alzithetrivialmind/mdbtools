#!/usr/bin/env python3
# Copyright 2026 Benjamin 'Benno' Falkner / Antigravity. All rights reserved.

import os
import sys
import time
import struct

MDB_PAGE_SIZE = 4096
MDB_FOLDER = "mdbfolder"

# Definisi Versi Database
MDB_VER_JET3 = 0
MDB_VER_JET4 = 1
MDB_VER_ACCDB2007 = 0x02
MDB_VER_ACCDB2010 = 0x0103

# Kunci XOR untuk JET 3
JET3_XOR = bytes([
    0x86, 0xfb, 0xec, 0x37, 0x5d, 0x44, 0x9c, 0xfa, 0xc6,
    0x5e, 0x28, 0xe6, 0x13, 0xb6, 0x8a, 0x60, 0x54, 0x94
])

# Kunci XOR untuk JET 4
JET4_XOR = [
    0x6aba, 0x37ec, 0xd561, 0xfa9c, 0xcffa,
    0xe628, 0x272f, 0x608a, 0x0568, 0x367b,
    0xe3c9, 0xb1df, 0x654b, 0x4313, 0x3ef3,
    0x33b1, 0xf008, 0x5b79, 0x24ae, 0x2a7c
]

def scan_mdb_page(filepath: str, buffer: bytes):
    if len(buffer) < MDB_PAGE_SIZE:
        print(f"[-] ERROR: Ukuran berkas {os.path.basename(filepath)} terlalu kecil untuk dibaca.")
        return False

    # Cek page id (harus 0)
    if buffer[0] != 0:
        print(f"[-] ERROR: {os.path.basename(filepath)} bukan file database Access (.mdb) yang valid.")
        return False

    # Ambil nilai versi (4 byte integer di offset 0x14, little-endian)
    version = struct.unpack_from("<I", buffer, 0x14)[0]
    
    version_str = "Tidak dikenal"
    if version == MDB_VER_JET3:
        version_str = "JET 3 (Access 97)"
    elif version == MDB_VER_JET4:
        version_str = "JET 4 (Access 2000/XP/2003)"
    elif version == MDB_VER_ACCDB2007:
        version_str = "AccessDB 2007 (Pengamanan AES)"
    elif version == MDB_VER_ACCDB2010:
        version_str = "AccessDB 2010 (Pengamanan AES)"
    else:
        print(f"[-] ERROR: Versi database tidak dikenal ({hex(version)}) pada {os.path.basename(filepath)}.")
        return False

    print("\n" + "=" * 50)
    print(f"[*] Menemukan Berkas: {os.path.basename(filepath)}")
    print(f"[+] Versi Database : {version_str}")
    print(f"[+] Username Default: Admin")

    # Ekstraksi kata sandi
    if version == MDB_VER_JET3:
        pwd_bytes = buffer[0x42 : 0x42 + 20]
        pwd_out = bytearray(18)
        for i in range(18):
            pwd_out[i] = pwd_bytes[i] ^ JET3_XOR[i]
        
        # Bersihkan null bytes dan dekode ke string menggunakan latin1
        pwd_str = pwd_out.split(b'\x00')[0].decode('latin1', errors='replace')
        print(f"[+] Password         : {pwd_str}")
        print("=" * 50 + "\n")
        return True

    elif version == MDB_VER_JET4:
        pwd_bytes = buffer[0x42 : 0x42 + 40]
        # Unpack menjadi 20 unsigned short (2 byte per elemen)
        pwd4 = list(struct.unpack("<20H", pwd_bytes))
        
        # Ambil magic key di offset 0x66 (2 byte short)
        magic = struct.unpack_from("<H", buffer, 0x66)[0]
        magic ^= JET4_XOR[18]

        pwd_out = bytearray(18)
        for i in range(18):
            val = pwd4[i] ^ JET4_XOR[i]
            if val > 255:
                val ^= magic
            pwd_out[i] = val & 0xFF

        pwd_str = pwd_out.split(b'\x00')[0].decode('latin1', errors='replace')
        print(f"[+] Password         : {pwd_str}")
        print("=" * 50 + "\n")
        return True
    else:
        print("[-] Password         : Dekripsi hanya didukung untuk format JET 3 dan JET 4 (.mdb).")
        print("                       Versi .accdb menggunakan enkripsi AES yang lebih kuat.")
        print("=" * 50 + "\n")
        return True

def process_file(filepath: str):
    try:
        # Coba buka berkas secara eksklusif/read-only untuk memastikan berkas tidak sedang ditulis/copying
        with open(filepath, "rb") as f:
            page = f.read(MDB_PAGE_SIZE)
            if len(page) < MDB_PAGE_SIZE:
                return False
            return scan_mdb_page(filepath, page)
    except IOError:
        # Berkas mungkin sedang disalin atau dikunci oleh proses lain, coba lagi nanti
        return False

def main():
    # Buat folder mdbfolder jika belum ada
    os.makedirs(MDB_FOLDER, exist_ok=True)
    
    print("=" * 60)
    print("      MDB Password Recovery Tool - Folder Monitor (Python)")
    print("=" * 60)
    print(f"Memantau folder: '{MDB_FOLDER}'")
    print("Silakan taruh berkas .mdb Anda ke dalam folder tersebut.")
    print("Tekan Ctrl+C untuk menghentikan program.")
    print("=" * 60)

    # Dictionary untuk mencatat berkas yang sudah diproses: { filepath: (mtime, size) }
    processed_files = {}

    try:
        while True:
            # Dapatkan semua berkas di mdbfolder
            try:
                files = os.listdir(MDB_FOLDER)
            except Exception as e:
                print(f"[-] Gagal membaca folder: {e}", file=sys.stderr)
                time.sleep(2)
                continue

            current_files = {}
            for f in files:
                if f.lower().endswith('.mdb'):
                    filepath = os.path.join(MDB_FOLDER, f)
                    try:
                        stat = os.stat(filepath)
                        current_files[filepath] = (stat.st_mtime, stat.st_size)
                    except OSError:
                        # File mungkin dihapus atau tidak dapat diakses sementara
                        pass

            # Cari berkas baru atau berkas yang berubah ukurannya/waktu modifikasi
            for filepath, (mtime, size) in current_files.items():
                if filepath not in processed_files or processed_files[filepath] != (mtime, size):
                    # Proses berkas
                    success = process_file(filepath)
                    if success:
                        processed_files[filepath] = (mtime, size)

            # Hapus berkas yang sudah tidak ada di folder dari dictionary pemantauan
            for filepath in list(processed_files.keys()):
                if filepath not in current_files:
                    del processed_files[filepath]

            time.sleep(1)

    except KeyboardInterrupt:
        print("\n[*] Pemantauan dihentikan. Terima kasih!")

if __name__ == "__main__":
    main()
