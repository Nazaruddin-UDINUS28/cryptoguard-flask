import os
import io
import csv
from datetime import datetime
from flask import (
    Flask,
    render_template,
    request,
    jsonify,
    send_from_directory,
    Response,
)
from werkzeug.utils import secure_filename

from crypto_engine import encrypt_file, decrypt_file, benchmark_file

# Inisialisasi aplikasi Flask
app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
OUTPUT_FOLDER = os.path.join(BASE_DIR, "outputs")

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(OUTPUT_FOLDER, exist_ok=True)

# Deteksi otomatis lingkungan Render.com vs lokal
IS_RENDER = os.environ.get("RENDER") is not None
MAX_UPLOAD_MB = 100 if IS_RENDER else 512

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["OUTPUT_FOLDER"] = OUTPUT_FOLDER
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024  # 100 MB di Render, 512 MB di lokal

# Ekstensi yang diizinkan sesuai ruang lingkup judul (Video & Dokumen)
VIDEO_EXTENSIONS = {"mp4", "mkv", "avi", "mov", "webm"}
DOCUMENT_EXTENSIONS = {"pdf", "docx", "doc", "txt", "xlsx", "pptx"}
ALLOWED_EXTENSIONS = VIDEO_EXTENSIONS | DOCUMENT_EXTENSIONS
PREVIEWABLE_VIDEOS = {"mp4", "webm", "mkv"}

# Penyimpanan sementara riwayat benchmark di memori (bisa diekspor ke CSV untuk laporan)
benchmark_history = []


def get_extension(filename: str) -> str:
    if "." not in filename:
        return ""
    return filename.rsplit(".", 1)[1].lower()


def get_file_category(ext: str) -> str:
    if ext in VIDEO_EXTENSIONS:
        return "Video"
    if ext in DOCUMENT_EXTENSIONS:
        return "Dokumen"
    return "Lainnya"


def make_decrypted_filename(enc_filename: str) -> str:
    """Mengembalikan nama file asli dari file .enc agar ekstensi video/dokumen utuh."""
    name = enc_filename
    if name.lower().endswith(".enc"):
        name = name[:-4]

    # Bersihkan awalan otomatis jika berasal dari proses enkripsi aplikasi ini
    for prefix in ("enc_aes_", "enc_chacha_", "enc_"):
        if name.startswith(prefix):
            name = name[len(prefix):]
            break

    return f"dec_{name}"


@app.errorhandler(413)
def file_too_large(_error):
    return jsonify({"error": f"Ukuran file melebihi batas maksimal {MAX_UPLOAD_MB} MB."}), 413


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/encrypt", methods=["POST"])
def api_encrypt():
    if "file" not in request.files:
        return jsonify({"error": "File belum dipilih."}), 400

    file = request.files["file"]
    password = request.form.get("password", "").strip()
    algorithm = request.form.get("algorithm", "AES-256-GCM")

    if file.filename == "":
        return jsonify({"error": "Nama file kosong."}), 400
    if not password:
        return jsonify({"error": "Password wajib diisi."}), 400

    safe_name = secure_filename(file.filename)
    ext = get_extension(safe_name)
    if ext not in ALLOWED_EXTENSIONS:
        return jsonify({
            "error": (
                f"Ekstensi '.{ext}' tidak didukung. Gunakan file video "
                f"({', '.join(sorted(VIDEO_EXTENSIONS))}) atau dokumen "
                f"({', '.join(sorted(DOCUMENT_EXTENSIONS))})."
            )
        }), 400

    input_path = os.path.join(app.config["UPLOAD_FOLDER"], safe_name)
    algo_tag = "aes" if algorithm == "AES-256-GCM" else "chacha"
    output_filename = f"enc_{algo_tag}_{safe_name}.enc"
    output_path = os.path.join(app.config["OUTPUT_FOLDER"], output_filename)

    file.save(input_path)

    try:
        result = encrypt_file(input_path, output_path, password, algorithm)
        result["original_filename"] = safe_name
        result["output_filename"] = output_filename
        result["category"] = get_file_category(ext)
        result["download_url"] = f"/download/{output_filename}"
        return jsonify({"status": "success", "data": result})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        return jsonify({"error": f"Terjadi kesalahan saat enkripsi: {str(e)}"}), 500
    finally:
        # Hapus file mentah dari uploads setelah selesai diproses
        if os.path.exists(input_path):
            os.remove(input_path)


@app.route("/api/decrypt", methods=["POST"])
def api_decrypt():
    if "file" not in request.files:
        return jsonify({"error": "File terenkripsi (.enc) belum dipilih."}), 400

    file = request.files["file"]
    password = request.form.get("password", "").strip()
    algorithm_choice = request.form.get("algorithm", "AUTO")

    if file.filename == "":
        return jsonify({"error": "Nama file kosong."}), 400
    if not password:
        return jsonify({"error": "Password wajib diisi."}), 400

    safe_name = secure_filename(file.filename)
    input_path = os.path.join(app.config["UPLOAD_FOLDER"], safe_name)
    output_filename = make_decrypted_filename(safe_name)
    output_path = os.path.join(app.config["OUTPUT_FOLDER"], output_filename)

    expected_algo = None if algorithm_choice == "AUTO" else algorithm_choice

    file.save(input_path)

    try:
        result = decrypt_file(
            input_path,
            output_path,
            password,
            expected_algorithm=expected_algo,
        )
        out_ext = get_extension(output_filename)
        result["encrypted_filename"] = safe_name
        result["output_filename"] = output_filename
        result["category"] = get_file_category(out_ext)
        result["download_url"] = f"/download/{output_filename}"
        result["preview_url"] = f"/preview/{output_filename}" if out_ext in PREVIEWABLE_VIDEOS else None
        return jsonify({"status": "success", "data": result})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        return jsonify({"error": f"Terjadi kesalahan saat dekripsi: {str(e)}"}), 500
    finally:
        if os.path.exists(input_path):
            os.remove(input_path)


@app.route("/api/benchmark", methods=["POST"])
def api_benchmark():
    if "file" not in request.files:
        return jsonify({"error": "File uji belum dipilih."}), 400

    file = request.files["file"]
    password = request.form.get("password", "").strip()

    if file.filename == "":
        return jsonify({"error": "Nama file kosong."}), 400
    if not password:
        return jsonify({"error": "Password wajib diisi."}), 400

    safe_name = secure_filename(file.filename)
    ext = get_extension(safe_name)
    if ext not in ALLOWED_EXTENSIONS:
        return jsonify({
            "error": f"Ekstensi '.{ext}' tidak didukung untuk pengujian Video/Dokumen."
        }), 400

    input_path = os.path.join(app.config["UPLOAD_FOLDER"], safe_name)
    file.save(input_path)

    try:
        results = benchmark_file(input_path, app.config["OUTPUT_FOLDER"], password)

        aes = results["AES-256-GCM"]
        chacha = results["ChaCha20-Poly1305"]

        # Tentukan pemenang kecepatan enkripsi & dekripsi
        faster_enc = "AES-256-GCM" if aes["encrypt_time_sec"] < chacha["encrypt_time_sec"] else "ChaCha20-Poly1305"
        faster_dec = "AES-256-GCM" if aes["decrypt_time_sec"] < chacha["decrypt_time_sec"] else "ChaCha20-Poly1305"

        record = {
            "id": len(benchmark_history) + 1,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "filename": safe_name,
            "extension": f".{ext}",
            "category": get_file_category(ext),
            "file_size_mb": aes["file_size_mb"],
            "aes": aes,
            "chacha": chacha,
            "faster_encrypt": faster_enc,
            "faster_decrypt": faster_dec,
        }
        benchmark_history.append(record)

        return jsonify({"status": "success", "data": record})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        return jsonify({"error": f"Terjadi kesalahan saat komparasi: {str(e)}"}), 500
    finally:
        if os.path.exists(input_path):
            os.remove(input_path)


@app.route("/api/history", methods=["GET"])
def api_history():
    return jsonify({"status": "success", "data": benchmark_history})


@app.route("/api/export-csv", methods=["GET"])
def api_export_csv():
    """Mengekspor seluruh riwayat benchmark ke file CSV untuk bahan tabel Bab 4."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "No",
        "Waktu Uji",
        "Nama File",
        "Kategori",
        "Ekstensi",
        "Ukuran (MB)",
        "AES Enkripsi (detik)",
        "AES Dekripsi (detik)",
        "AES Throughput Enkripsi (MB/s)",
        "AES Entropi Sesudah",
        "ChaCha20 Enkripsi (detik)",
        "ChaCha20 Dekripsi (detik)",
        "ChaCha20 Throughput Enkripsi (MB/s)",
        "ChaCha20 Entropi Sesudah",
        "Entropi Sebelum",
        "Integritas Hash",
    ])

    for item in benchmark_history:
        aes = item["aes"]
        chacha = item["chacha"]
        integrity = "VALID 100%" if (aes["integrity_verified"] and chacha["integrity_verified"]) else "GAGAL"
        writer.writerow([
            item["id"],
            item["timestamp"],
            item["filename"],
            item["category"],
            item["extension"],
            item["file_size_mb"],
            aes["encrypt_time_sec"],
            aes["decrypt_time_sec"],
            aes["encrypt_throughput_mbps"],
            aes["entropy_after"],
            chacha["encrypt_time_sec"],
            chacha["decrypt_time_sec"],
            chacha["encrypt_throughput_mbps"],
            chacha["entropy_after"],
            aes["entropy_before"],
            integrity,
        ])

    csv_data = output.getvalue()
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=hasil_benchmark_kriptografi.csv"},
    )


@app.route("/download/<path:filename>")
def download_file(filename):
    return send_from_directory(app.config["OUTPUT_FOLDER"], filename, as_attachment=True)


@app.route("/preview/<path:filename>")
def preview_file(filename):
    """Menayangkan video hasil dekripsi langsung di browser."""
    ext = get_extension(filename)
    if ext == "mkv":
        return send_from_directory(
            app.config["OUTPUT_FOLDER"],
            filename,
            as_attachment=False,
            mimetype="video/webm",
        )
    return send_from_directory(app.config["OUTPUT_FOLDER"], filename, as_attachment=False)


@app.route("/api/clear", methods=["POST"])
def api_clear():
    """Menghapus file sementara di uploads/ dan outputs/ serta mereset riwayat."""
    deleted = 0
    for folder in (app.config["UPLOAD_FOLDER"], app.config["OUTPUT_FOLDER"]):
        for fname in os.listdir(folder):
            fpath = os.path.join(folder, fname)
            if os.path.isfile(fpath):
                os.remove(fpath)
                deleted += 1

    benchmark_history.clear()
    return jsonify({"status": "success", "deleted_files": deleted})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    host = "0.0.0.0" if IS_RENDER else "127.0.0.1"
    app.run(debug=not IS_RENDER, host=host, port=port)