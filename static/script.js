let timeChartInstance = null;
let throughputChartInstance = null;

function showLoading(message = "Memproses file...") {
    document.getElementById("loadingText").textContent = message;
    document.getElementById("loadingOverlay").classList.remove("d-none");
}

function hideLoading() {
    document.getElementById("loadingOverlay").classList.add("d-none");
}

function escapeHtml(text) {
    const div = document.createElement("div");
    div.textContent = text;
    return div.innerHTML;
}

// Format durasi otomatis: ms -> dtk -> mnt (maksimal 2 angka di belakang koma)
function formatDuration(seconds) {
    if (seconds < 1) {
        return `${(seconds * 1000).toFixed(2)} ms`;
    }
    if (seconds < 60) {
        return `${seconds.toFixed(2)} dtk`;
    }
    const mins = Math.floor(seconds / 60);
    const remSec = (seconds % 60).toFixed(2);
    return `${mins} mnt ${remSec} dtk`;
}

// Format ukuran file otomatis: KB -> MB (2 angka di belakang koma)
function formatSize(mb) {
    if (mb < 1) {
        return `${(mb * 1024).toFixed(2)} KB`;
    }
    return `${mb.toFixed(2)} MB`;
}

function showAlert(containerId, message, type = "danger") {
    const container = document.getElementById(containerId);
    container.innerHTML = `
        <div class="alert alert-${type} alert-dismissible fade show py-2 small" role="alert">
            ${escapeHtml(message)}
            <button type="button" class="btn-close py-2" data-bs-dismiss="alert"></button>
        </div>
    `;
}

function clearAlert(containerId) {
    document.getElementById(containerId).innerHTML = "";
}

// Toggle visibilitas password
document.querySelectorAll(".toggle-password").forEach((btn) => {
    btn.addEventListener("click", () => {
        const input = document.getElementById(btn.dataset.target);
        const icon = btn.querySelector("i");
        if (input.type === "password") {
            input.type = "text";
            icon.className = "bi bi-eye-slash";
        } else {
            input.type = "password";
            icon.className = "bi bi-eye";
        }
    });
});

// ==================== 1. HANDLER ENKRIPSI ====================
document.getElementById("encryptForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    clearAlert("encryptAlert");

    const formData = new FormData(e.target);
    showLoading("Mengenkripsi file...");

    try {
        const res = await fetch("/api/encrypt", { method: "POST", body: formData });
        const json = await res.json();

        if (!res.ok) {
            showAlert("encryptAlert", json.error || "Enkripsi gagal dijalankan.");
            return;
        }

        const d = json.data;
        document.getElementById("encryptEmpty").classList.add("d-none");
        document.getElementById("encryptResult").classList.remove("d-none");

        const badge = document.getElementById("encCategoryBadge");
        badge.textContent = d.category;
        badge.className = `badge ${d.category === "Video" ? "bg-primary" : "bg-info text-dark"}`;

        document.getElementById("encResAlgo").textContent = d.algorithm;
        document.getElementById("encResSize").textContent = formatSize(d.file_size_mb);
        document.getElementById("encResTime").textContent = formatDuration(d.execution_time_sec);
        document.getElementById("encResThroughput").textContent = `${Number(d.throughput_mbps).toFixed(2)} MB/s`;
        document.getElementById("encResEntropy").textContent = `${d.entropy_before} → ${d.entropy_after}`;
        document.getElementById("encResKdf").textContent = formatDuration(d.kdf_time_sec);
        document.getElementById("encResHashOrig").textContent = d.sha256_original;
        document.getElementById("encResHashEnc").textContent = d.sha256_encrypted;

        document.getElementById("encDownloadBtn").href = d.download_url;
        document.getElementById("encOutName").textContent = d.output_filename;
    } catch (err) {
        showAlert("encryptAlert", "Gagal terhubung ke server Flask.");
    } finally {
        hideLoading();
    }
});

// ==================== 2. HANDLER DEKRIPSI ====================
document.getElementById("decryptForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    clearAlert("decryptAlert");

    const formData = new FormData(e.target);
    showLoading("Mendekripsi & memverifikasi integritas file...");

    try {
        const res = await fetch("/api/decrypt", { method: "POST", body: formData });
        const json = await res.json();

        if (!res.ok) {
            document.getElementById("decryptResult").classList.add("d-none");
            document.getElementById("decryptEmpty").classList.remove("d-none");
            showAlert("decryptAlert", json.error || "Dekripsi gagal.");
            return;
        }

        const d = json.data;
        document.getElementById("decryptEmpty").classList.add("d-none");
        document.getElementById("decryptResult").classList.remove("d-none");

        const badge = document.getElementById("decCategoryBadge");
        badge.textContent = d.category;
        badge.className = `badge ${d.category === "Video" ? "bg-primary" : "bg-info text-dark"}`;

        document.getElementById("decResAlgo").textContent = d.algorithm;
        document.getElementById("decResSize").textContent = formatSize(d.file_size_mb);
        document.getElementById("decResTime").textContent = formatDuration(d.execution_time_sec);
        document.getElementById("decResThroughput").textContent = `${Number(d.throughput_mbps).toFixed(2)} MB/s`;
        document.getElementById("decResHash").textContent = d.sha256_decrypted;

        document.getElementById("decDownloadBtn").href = d.download_url;
        document.getElementById("decOutName").textContent = d.output_filename;

        // Tampilkan pemutar video HTML5 jika file hasil dekripsi adalah .mp4 / .webm
        const previewWrapper = document.getElementById("videoPreviewWrapper");
        const videoEl = document.getElementById("videoPreview");
        if (d.preview_url) {
            videoEl.src = `${d.preview_url}?t=${Date.now()}`;
            videoEl.load();
            previewWrapper.classList.remove("d-none");
        } else {
            videoEl.pause();
            videoEl.removeAttribute("src");
            previewWrapper.classList.add("d-none");
        }
    } catch (err) {
        showAlert("decryptAlert", "Gagal terhubung ke server Flask.");
    } finally {
        hideLoading();
    }
});

// ==================== 3. HANDLER BENCHMARK ====================
document.getElementById("benchmarkForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    clearAlert("benchmarkAlert");

    const formData = new FormData(e.target);
    showLoading("Menjalankan komparasi AES-256-GCM vs ChaCha20-Poly1305...");

    try {
        const res = await fetch("/api/benchmark", { method: "POST", body: formData });
        const json = await res.json();

        if (!res.ok) {
            showAlert("benchmarkAlert", json.error || "Komparasi gagal.");
            return;
        }

        renderBenchmarkResult(json.data);
        await loadHistory();
    } catch (err) {
        showAlert("benchmarkAlert", "Gagal terhubung ke server Flask.");
    } finally {
        hideLoading();
    }
});

function renderBenchmarkResult(rec) {
    const aes = rec.aes;
    const cha = rec.chacha;

    document.getElementById("benchmarkResult").classList.remove("d-none");
    document.getElementById("benchFileInfo").textContent =
        `${rec.filename} (${rec.category} • ${formatSize(rec.file_size_mb)}) — Diuji pada ${rec.timestamp}`;

    const allValid = aes.integrity_verified && cha.integrity_verified;
    const integrityBadge = document.getElementById("benchIntegrityBadge");
    integrityBadge.textContent = allValid ? "Integritas SHA-256: COCOK 100%" : "Integritas GAGAL";
    integrityBadge.className = `badge fs-6 ${allValid ? "bg-success" : "bg-danger"}`;

    // Isi kartu AES
    document.getElementById("benchAesEncTime").textContent = formatDuration(aes.encrypt_time_sec);
    document.getElementById("benchAesDecTime").textContent = formatDuration(aes.decrypt_time_sec);
    document.getElementById("benchAesEncSpeed").textContent = `${Number(aes.encrypt_throughput_mbps).toFixed(2)} MB/s`;
    document.getElementById("benchAesDecSpeed").textContent = `${Number(aes.decrypt_throughput_mbps).toFixed(2)} MB/s`;
    document.getElementById("benchAesEntropy").textContent = `${aes.entropy_before} → ${aes.entropy_after}`;

    // Isi kartu ChaCha20
    document.getElementById("benchChaEncTime").textContent = formatDuration(cha.encrypt_time_sec);
    document.getElementById("benchChaDecTime").textContent = formatDuration(cha.decrypt_time_sec);
    document.getElementById("benchChaEncSpeed").textContent = `${Number(cha.encrypt_throughput_mbps).toFixed(2)} MB/s`;
    document.getElementById("benchChaDecSpeed").textContent = `${Number(cha.decrypt_throughput_mbps).toFixed(2)} MB/s`;
    document.getElementById("benchChaEntropy").textContent = `${cha.entropy_before} → ${cha.entropy_after}`;

    // Badge algoritma lebih cepat (berdasarkan total waktu enkripsi + dekripsi)
    const aesTotal = aes.encrypt_time_sec + aes.decrypt_time_sec;
    const chaTotal = cha.encrypt_time_sec + cha.decrypt_time_sec;
    document.getElementById("aesBadge").classList.toggle("d-none", aesTotal > chaTotal);
    document.getElementById("chachaBadge").classList.toggle("d-none", chaTotal >= aesTotal);

    renderCharts(aes, cha);
}

function renderCharts(aes, cha) {
    if (timeChartInstance) timeChartInstance.destroy();
    if (throughputChartInstance) throughputChartInstance.destroy();

    // Ubah judul grafik waktu ke milidetik secara otomatis
    const timeCanvas = document.getElementById("timeChart");
    if (timeCanvas.previousElementSibling) {
        timeCanvas.previousElementSibling.textContent =
            "Perbandingan Waktu Proses (Milidetik / ms — Makin Kecil Makin Cepat)";
    }

    const timeCtx = timeCanvas.getContext("2d");
    timeChartInstance = new Chart(timeCtx, {
        type: "bar",
        data: {
            labels: ["Enkripsi", "Dekripsi"],
            datasets: [
                {
                    label: "AES-256-GCM (ms)",
                    data: [
                        Number((aes.encrypt_time_sec * 1000).toFixed(2)),
                        Number((aes.decrypt_time_sec * 1000).toFixed(2)),
                    ],
                    backgroundColor: "rgba(13, 110, 253, 0.75)",
                    borderColor: "#0d6efd",
                    borderWidth: 1,
                },
                {
                    label: "ChaCha20-Poly1305 (ms)",
                    data: [
                        Number((cha.encrypt_time_sec * 1000).toFixed(2)),
                        Number((cha.decrypt_time_sec * 1000).toFixed(2)),
                    ],
                    backgroundColor: "rgba(25, 135, 84, 0.75)",
                    borderColor: "#198754",
                    borderWidth: 1,
                },
            ],
        },
        options: {
            responsive: true,
            scales: { y: { beginAtZero: true } },
        },
    });

    const speedCtx = document.getElementById("throughputChart").getContext("2d");
    throughputChartInstance = new Chart(speedCtx, {
        type: "bar",
        data: {
            labels: ["Enkripsi", "Dekripsi"],
            datasets: [
                {
                    label: "AES-256-GCM (MB/s)",
                    data: [aes.encrypt_throughput_mbps, aes.decrypt_throughput_mbps],
                    backgroundColor: "rgba(13, 110, 253, 0.75)",
                    borderColor: "#0d6efd",
                    borderWidth: 1,
                },
                {
                    label: "ChaCha20-Poly1305 (MB/s)",
                    data: [cha.encrypt_throughput_mbps, cha.decrypt_throughput_mbps],
                    backgroundColor: "rgba(25, 135, 84, 0.75)",
                    borderColor: "#198754",
                    borderWidth: 1,
                },
            ],
        },
        options: {
            responsive: true,
            scales: { y: { beginAtZero: true } },
        },
    });
}

async function loadHistory() {
    try {
        const res = await fetch("/api/history");
        const json = await res.json();
        const tbody = document.getElementById("historyTableBody");

        if (!json.data || json.data.length === 0) {
            tbody.innerHTML = `
                <tr>
                    <td colspan="10" class="text-center text-muted py-4">
                        Belum ada riwayat komparasi. Jalankan pengujian di atas untuk mulai merekam data.
                    </td>
                </tr>
            `;
            return;
        }

        tbody.innerHTML = json.data
            .map((item) => {
                const ok = item.aes.integrity_verified && item.chacha.integrity_verified;
                return `
                    <tr>
                        <td>${item.id}</td>
                        <td class="fw-semibold">${escapeHtml(item.filename)}</td>
                        <td><span class="badge ${item.category === "Video" ? "bg-primary" : "bg-info text-dark"}">${item.category}</span></td>
                        <td>${formatSize(item.file_size_mb)}</td>
                        <td>${formatDuration(item.aes.encrypt_time_sec)}</td>
                        <td>${formatDuration(item.aes.decrypt_time_sec)}</td>
                        <td>${formatDuration(item.chacha.encrypt_time_sec)}</td>
                        <td>${formatDuration(item.chacha.decrypt_time_sec)}</td>
                        <td>AES: ${item.aes.entropy_after}<br>ChaCha: ${item.chacha.entropy_after}</td>
                        <td><span class="badge ${ok ? "bg-success" : "bg-danger"}">${ok ? "VALID 100%" : "GAGAL"}</span></td>
                    </tr>
                `;
            })
            .join("");
    } catch (err) {
        console.error("Gagal memuat riwayat:", err);
    }
}

// ==================== 4. BERSIHKAN FILE & RIWAYAT ====================
document.getElementById("btnClearData").addEventListener("click", async () => {
    if (!confirm("Hapus seluruh file sementara di folder outputs/ dan reset riwayat komparasi?")) {
        return;
    }

    try {
        const res = await fetch("/api/clear", { method: "POST" });
        const json = await res.json();
        if (res.ok) {
            document.getElementById("benchmarkResult").classList.add("d-none");
            await loadHistory();
            showAlert("globalAlert", `Berhasil membersihkan ${json.deleted_files} file sementara dan mereset riwayat.`, "info");
        }
    } catch (err) {
        showAlert("globalAlert", "Gagal membersihkan data.");
    }
});

// Muat riwayat saat halaman pertama dibuka
document.addEventListener("DOMContentLoaded", loadHistory);