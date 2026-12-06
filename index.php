<?php session_start(); ?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VaultCrypt — Pengamanan Arsip & Rekaman Bukti Video</title>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;600;700&display=swap" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css" rel="stylesheet">
    <style>
        body {
            font-family: 'Plus Jakarta Sans', sans-serif;
            background-color: #f4f6fb;
        }
        .card {
            border: none;
            border-radius: 14px;
            box-shadow: 0 6px 20px rgba(15, 23, 42, 0.06);
        }
        .btn-aes {
            background-color: #4665fc;
            border-color: #4665fc;
            color: #fff;
        }
        .btn-aes:hover {
            background-color: #3552e0;
            color: #fff;
        }
    </style>
</head>
<body>
<div class="container py-5">
    <div class="mb-4">
        <h3 class="fw-bold mb-1">
            <i class="fa-solid fa-shield-halved text-primary me-2"></i>VaultCrypt
        </h3>
        <p class="text-muted mb-0">
            Sistem Pengamanan Arsip Digital dan Rekaman Bukti Video (AES-256-GCM &amp; ChaCha20-Poly1305)
        </p>
    </div>

    <?php if (isset($_SESSION["error"])): ?>
        <div class="alert alert-danger alert-dismissible fade show" role="alert">
            <i class="fa-solid fa-triangle-exclamation me-2"></i>
            <?= htmlspecialchars($_SESSION["error"]); unset($_SESSION["error"]); ?>
            <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
        </div>
    <?php endif; ?>

    <?php if (isset($_SESSION["result"])): ?>
        <div class="alert alert-success d-flex justify-content-between align-items-center" role="alert">
            <div>
                <i class="fa-solid fa-circle-check me-2"></i>
                <strong><?= htmlspecialchars($_SESSION["result"]["title"]); ?></strong> — File tersimpan di folder <code>output/</code>.
            </div>
            <a href="<?= htmlspecialchars($_SESSION["result"]["path"]); ?>" download="<?= htmlspecialchars($_SESSION["result"]["name"]); ?>" class="btn btn-success btn-sm">
                <i class="fa-solid fa-download me-1"></i> Unduh File
            </a>
        </div>
        <?php unset($_SESSION["result"]); ?>
    <?php endif; ?>

    <div class="row g-4">
        <!-- Form Enkripsi -->
        <div class="col-lg-6">
            <div class="card h-100 p-4">
                <h5 class="fw-bold mb-3"><i class="fa-solid fa-lock text-primary me-2"></i>Enkripsi Arsip / Video</h5>
                <form action="proses.php" method="POST" enctype="multipart/form-data">
                    <input type="hidden" name="action" value="encrypt">

                    <div class="mb-3">
                        <label class="form-label fw-semibold">Pilih Algoritma Kriptografi</label>
                        <select name="algorithm" class="form-select" required>
                            <option value="aes">AES-256-GCM</option>
                            <option value="chacha20">ChaCha20-Poly1305</option>
                        </select>
                    </div>

                    <div class="mb-3">
                        <label class="form-label fw-semibold">Pilih File Arsip atau Video (.mp4, .mkv, .pdf, .docx, dll.)</label>
                        <input type="file" name="file" class="form-control" required>
                    </div>

                    <div class="mb-4">
                        <label class="form-label fw-semibold">Password / Kunci Rahasia</label>
                        <input type="password" name="password" class="form-control" placeholder="Masukkan kunci enkripsi" required>
                    </div>

                    <button type="submit" class="btn btn-aes w-100 fw-semibold py-2">
                        <i class="fa-solid fa-key me-2"></i>Proses Enkripsi
                    </button>
                </form>
            </div>
        </div>

        <!-- Form Dekripsi -->
        <div class="col-lg-6">
            <div class="card h-100 p-4">
                <h5 class="fw-bold mb-3"><i class="fa-solid fa-lock-open text-success me-2"></i>Dekripsi File (.enc)</h5>
                <form action="proses.php" method="POST" enctype="multipart/form-data">
                    <input type="hidden" name="action" value="decrypt">

                    <div class="mb-3">
                        <label class="form-label fw-semibold">Pilih Algoritma Sesuai Enkripsi</label>
                        <select name="algorithm" class="form-select" required>
                            <option value="aes">AES-256-GCM</option>
                            <option value="chacha20">ChaCha20-Poly1305</option>
                        </select>
                    </div>

                    <div class="mb-3">
                        <label class="form-label fw-semibold">Pilih File Terenkripsi (.enc)</label>
                        <input type="file" name="file" accept=".enc" class="form-control" required>
                    </div>

                    <div class="mb-4">
                        <label class="form-label fw-semibold">Password / Kunci Rahasia</label>
                        <input type="password" name="password" class="form-control" placeholder="Masukkan kunci yang sama" required>
                    </div>

                    <button type="submit" class="btn btn-success w-100 fw-semibold py-2">
                        <i class="fa-solid fa-unlock me-2"></i>Proses Dekripsi
                    </button>
                </form>
            </div>
        </div>
    </div>
</div>
</body>
</html>