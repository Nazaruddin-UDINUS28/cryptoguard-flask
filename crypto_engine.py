import os
import math
import time
import hashlib
from Crypto.Cipher import AES, ChaCha20_Poly1305
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes

# Konfigurasi standar kriptografi
CHUNK_SIZE = 64 * 1024  # 64 KB per potongan (aman untuk video besar)
MAGIC_HEADER = b"KRIP"  # 4 byte penanda file hasil enkripsi aplikasi ini
PBKDF2_ITERATIONS = 100_000

ALGO_MAP = {
    "AES-256-GCM": b"\x01",
    "ChaCha20-Poly1305": b"\x02",
}
ALGO_REVERSE_MAP = {v: k for k, v in ALGO_MAP.items()}


def derive_key(password: str, salt: bytes) -> tuple[bytes, float]:
    """Menurunkan password teks menjadi kunci 256-bit (32 byte) via PBKDF2-HMAC-SHA256."""
    start = time.perf_counter()
    key = PBKDF2(
        password.encode("utf-8"),
        salt,
        dkLen=32,
        count=PBKDF2_ITERATIONS,
        hmac_hash_module=SHA256,
    )
    kdf_time = time.perf_counter() - start
    return key, kdf_time


def calculate_sha256(file_path: str) -> str:
    """Menghitung hash SHA-256 file secara bertahap untuk verifikasi integritas."""
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(CHUNK_SIZE):
            sha256.update(chunk)
    return sha256.hexdigest()


def calculate_shannon_entropy(file_path: str) -> float:
    """
    Menghitung Shannon Entropy (skala 0 - 8 bit/byte).
    File terenkripsi yang kuat idealnya mendekati nilai maksimal 8.0.
    """
    counts = [0] * 256
    total_bytes = 0

    with open(file_path, "rb") as f:
        while chunk := f.read(CHUNK_SIZE):
            total_bytes += len(chunk)
            # Memanfaatkan chunk.count() berbasis C agar tetap cepat untuk file video besar
            for byte_val in range(256):
                counts[byte_val] += chunk.count(byte_val)

    if total_bytes == 0:
        return 0.0

    entropy = 0.0
    for count in counts:
        if count > 0:
            prob = count / total_bytes
            entropy -= prob * math.log2(prob)

    return round(entropy, 6)


def _create_cipher(algorithm: str, key: bytes, nonce: bytes):
    """Membuat objek cipher sesuai algoritma yang dipilih."""
    if algorithm == "AES-256-GCM":
        return AES.new(key, AES.MODE_GCM, nonce=nonce)
    elif algorithm == "ChaCha20-Poly1305":
        return ChaCha20_Poly1305.new(key=key, nonce=nonce)
    else:
        raise ValueError(f"Algoritma tidak dikenali: {algorithm}")


def encrypt_file(input_path: str, output_path: str, password: str, algorithm: str) -> dict:
    """Mengenkripsi file (video/dokumen) dan mengembalikan metrik pengujian."""
    if algorithm not in ALGO_MAP:
        raise ValueError("Pilih algoritma 'AES-256-GCM' atau 'ChaCha20-Poly1305'.")
    if not password:
        raise ValueError("Password tidak boleh kosong.")

    file_size_bytes = os.path.getsize(input_path)
    file_size_mb = file_size_bytes / (1024 * 1024)

    # Hitung metrik file asli sebelum enkripsi
    sha256_original = calculate_sha256(input_path)
    entropy_before = calculate_shannon_entropy(input_path)

    # Buat salt & nonce acak baru setiap enkripsi
    salt = get_random_bytes(16)
    nonce = get_random_bytes(12)  # Standar 96-bit (12 byte) untuk GCM & RFC 8439 ChaCha20
    key, kdf_time = derive_key(password, salt)

    cipher = _create_cipher(algorithm, key, nonce)

    # Mulai timer murni untuk proses enkripsi
    start_time = time.perf_counter()

    with open(input_path, "rb") as fin, open(output_path, "wb") as fout:
        # Tulis header 49 byte (slot tag 16 byte diisi placeholder nol dulu)
        fout.write(MAGIC_HEADER)
        fout.write(ALGO_MAP[algorithm])
        fout.write(salt)
        fout.write(nonce)
        tag_position = fout.tell()
        fout.write(b"\x00" * 16)

        # Proses enkripsi bertahap per 64 KB
        while chunk := fin.read(CHUNK_SIZE):
            fout.write(cipher.encrypt(chunk))

        # Ambil authentication tag akhir, lalu tulis ke posisi header yang sudah disediakan
        tag = cipher.digest()
        fout.seek(tag_position)
        fout.write(tag)

    execution_time = time.perf_counter() - start_time
    throughput_mbps = file_size_mb / max(execution_time, 1e-9)

    # Hitung metrik file setelah enkripsi
    sha256_encrypted = calculate_sha256(output_path)
    entropy_after = calculate_shannon_entropy(output_path)

    return {
        "algorithm": algorithm,
        "file_size_bytes": file_size_bytes,
        "file_size_mb": round(file_size_mb, 4),
        "execution_time_sec": round(execution_time, 6),
        "kdf_time_sec": round(kdf_time, 6),
        "throughput_mbps": round(throughput_mbps, 2),
        "entropy_before": entropy_before,
        "entropy_after": entropy_after,
        "sha256_original": sha256_original,
        "sha256_encrypted": sha256_encrypted,
    }


def decrypt_file(
    input_path: str,
    output_path: str,
    password: str,
    expected_algorithm: str | None = None,
) -> dict:
    """Mendekripsi file terenkripsi dan memverifikasi keutuhan lewat Authentication Tag."""
    if not password:
        raise ValueError("Password tidak boleh kosong.")

    with open(input_path, "rb") as fin:
        header = fin.read(49)
        if len(header) < 49 or header[:4] != MAGIC_HEADER:
            raise ValueError("File tidak valid atau bukan hasil enkripsi dari aplikasi ini.")

        algo_byte = header[4:5]
        detected_algo = ALGO_REVERSE_MAP.get(algo_byte)
        if not detected_algo:
            raise ValueError("Header algoritma pada file rusak atau tidak dikenali.")

        if expected_algorithm and expected_algorithm != detected_algo:
            raise ValueError(
                f"Algoritma tidak cocok! File ini dienkripsi menggunakan {detected_algo}, "
                f"bukan {expected_algorithm}."
            )

        salt = header[5:21]
        nonce = header[21:33]
        tag = header[33:49]

        key, kdf_time = derive_key(password, salt)
        cipher = _create_cipher(detected_algo, key, nonce)

        # Mulai timer murni untuk proses dekripsi + verifikasi tag
        start_time = time.perf_counter()

        try:
            with open(output_path, "wb") as fout:
                while chunk := fin.read(CHUNK_SIZE):
                    fout.write(cipher.decrypt(chunk))

            # Verifikasi segel autentikasi (akan memicu ValueError jika password salah / file korup)
            cipher.verify(tag)
        except ValueError:
            # Hapus file output yang tidak valid agar tidak meninggalkan file rusak
            if os.path.exists(output_path):
                os.remove(output_path)
            raise ValueError("Dekripsi gagal! Password salah atau isi file telah dimodifikasi/rusak.")

        execution_time = time.perf_counter() - start_time

    file_size_bytes = os.path.getsize(output_path)
    file_size_mb = file_size_bytes / (1024 * 1024)
    throughput_mbps = file_size_mb / max(execution_time, 1e-9)
    sha256_decrypted = calculate_sha256(output_path)

    return {
        "algorithm": detected_algo,
        "file_size_bytes": file_size_bytes,
        "file_size_mb": round(file_size_mb, 4),
        "execution_time_sec": round(execution_time, 6),
        "kdf_time_sec": round(kdf_time, 6),
        "throughput_mbps": round(throughput_mbps, 2),
        "sha256_decrypted": sha256_decrypted,
    }


def benchmark_file(input_path: str, work_dir: str, password: str) -> dict:
    """
    Menjalankan uji komparasi otomatis AES-256-GCM vs ChaCha20-Poly1305
    (Enkripsi -> Dekripsi -> Cek Integritas Hash) pada satu file yang sama.
    """
    results = {}
    base_name = os.path.basename(input_path)

    for algo in ["AES-256-GCM", "ChaCha20-Poly1305"]:
        safe_algo = algo.lower().replace("-", "_")
        enc_path = os.path.join(work_dir, f"bench_{safe_algo}_{base_name}.enc")
        dec_path = os.path.join(work_dir, f"bench_dec_{safe_algo}_{base_name}")

        try:
            enc_res = encrypt_file(input_path, enc_path, password, algo)
            dec_res = decrypt_file(enc_path, dec_path, password, expected_algorithm=algo)

            integrity_ok = enc_res["sha256_original"] == dec_res["sha256_decrypted"]

            results[algo] = {
                "file_size_mb": enc_res["file_size_mb"],
                "encrypt_time_sec": enc_res["execution_time_sec"],
                "decrypt_time_sec": dec_res["execution_time_sec"],
                "encrypt_throughput_mbps": enc_res["throughput_mbps"],
                "decrypt_throughput_mbps": dec_res["throughput_mbps"],
                "entropy_before": enc_res["entropy_before"],
                "entropy_after": enc_res["entropy_after"],
                "sha256_original": enc_res["sha256_original"],
                "sha256_decrypted": dec_res["sha256_decrypted"],
                "integrity_verified": integrity_ok,
            }
        finally:
            # Bersihkan file sementara benchmark agar penyimpanan tidak penuh
            for temp_file in (enc_path, dec_path):
                if os.path.exists(temp_file):
                    os.remove(temp_file)

    return results


# --- UJI COBA MANDIRI LEWAT TERMINAL ---
if __name__ == "__main__":
    print("=== Pengujian Mandiri crypto_engine.py ===")
    sample_file = "test_sample.bin"
    password_uji = "Kriptografi2026!"

    # Buat file uji 10 MB berisi pola berulang (agar perubahan entropi terlihat drastis)
    with open(sample_file, "wb") as f:
        f.write(b"INI DATA CONTOH PENGUJIAN VIDEO DAN DOKUMEN KRIPTOGRAFI. " * 185_000)

    try:
        hasil = benchmark_file(sample_file, ".", password_uji)
        for algo, data in hasil.items():
            print(f"\n[{algo}]")
            print(f"  Ukuran File     : {data['file_size_mb']} MB")
            print(f"  Waktu Enkripsi  : {data['encrypt_time_sec']} detik ({data['encrypt_throughput_mbps']} MB/s)")
            print(f"  Waktu Dekripsi  : {data['decrypt_time_sec']} detik ({data['decrypt_throughput_mbps']} MB/s)")
            print(f"  Entropi Sebelum : {data['entropy_before']} -> Sesudah: {data['entropy_after']}")
            print(f"  Integritas Hash : {'COCOK 100%' if data['integrity_verified'] else 'GAGAL'}")
    finally:
        if os.path.exists(sample_file):
            os.remove(sample_file)