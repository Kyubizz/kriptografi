<?php
session_start();

$outputDir = __DIR__ . DIRECTORY_SEPARATOR . "output";
if (!is_dir($outputDir)) {
    mkdir($outputDir, 0777, true);
}

const PBKDF2_ITERATIONS = 600000;
const PBKDF2_SALT_LENGTH = 16;
const AEAD_TAG_LENGTH = 16;

function derive_key(string $password, string $salt): string {
    return hash_pbkdf2("sha256", $password, $salt, PBKDF2_ITERATIONS, 32, true);
}

function encrypt_aead(string $cipher, string $password, string $payload): string {
    $salt = random_bytes(PBKDF2_SALT_LENGTH);
    $key = derive_key($password, $salt);
    $nonce = random_bytes(12);
    $tag = "";

    $ciphertext = openssl_encrypt(
        $payload,
        $cipher,
        $key,
        OPENSSL_RAW_DATA,
        $nonce,
        $tag,
        "",
        AEAD_TAG_LENGTH
    );

    if ($ciphertext === false) {
        return "";
    }

    $header = $cipher === "aes-256-gcm" ? "AGM1" : "CHA1";
    return $header . $salt . $nonce . $tag . $ciphertext;
}

function decrypt_aead(string $cipher, string $password, string $rawData): string|false {
    $headerLength = 4;
    $nonceLength = 12;
    $salt = substr($rawData, $headerLength, PBKDF2_SALT_LENGTH);
    $nonce = substr($rawData, $headerLength + PBKDF2_SALT_LENGTH, $nonceLength);
    $tagOffset = $headerLength + PBKDF2_SALT_LENGTH + $nonceLength;
    $tag = substr($rawData, $tagOffset, AEAD_TAG_LENGTH);
    $ciphertext = substr($rawData, $tagOffset + AEAD_TAG_LENGTH);

    if (strlen($ciphertext) === 0) {
        return false;
    }

    $key = derive_key($password, $salt);
    return openssl_decrypt(
        $ciphertext,
        $cipher,
        $key,
        OPENSSL_RAW_DATA,
        $nonce,
        $tag
    );
}

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    $action = $_POST["action"] ?? "";
    $algo   = $_POST["algorithm"] ?? "";
    $pass   = $_POST["password"] ?? "";

    if ($pass === "" || !isset($_FILES["file"]) || $_FILES["file"]["error"] !== UPLOAD_ERR_OK) {
        $_SESSION["error"] = "Pilih file terlebih dahulu dan isi password dengan benar.";
        header("Location: index.php");
        exit;
    }

    $fileTmp  = $_FILES["file"]["tmp_name"];
    $fileName = $_FILES["file"]["name"];
    $ext      = strtolower(pathinfo($fileName, PATHINFO_EXTENSION));
    $rawData = file_get_contents($fileTmp);
    if ($rawData === false) {
        $_SESSION["error"] = "File tidak dapat dibaca.";
        header("Location: index.php");
        exit;
    }

    if (strlen($rawData) > 100 * 1024 * 1024) {
        $_SESSION["error"] = "Ukuran file maksimal adalah 100 MB.";
        header("Location: index.php");
        exit;
    }

    // --- ENKRIPSI ARSIP & VIDEO ---
    if ($action === "encrypt") {
        // Format payload: [1 byte panjang ekstensi][ekstensi asli][isi file biner]
        $payload = chr(strlen($ext)) . $ext . $rawData;

        if ($algo === "aes") {
            $finalData = encrypt_aead("aes-256-gcm", $pass, $payload);
            if ($finalData === "") {
                $_SESSION["error"] = "Proses enkripsi AES-256-GCM gagal dijalankan.";
                header("Location: index.php");
                exit;
            }
        } elseif ($algo === "chacha20") {
            $finalData = encrypt_aead("chacha20-poly1305", $pass, $payload);
            if ($finalData === "") {
                $_SESSION["error"] = "Proses enkripsi ChaCha20-Poly1305 gagal dijalankan.";
                header("Location: index.php");
                exit;
            }
        } else {
            $_SESSION["error"] = "Algoritma tidak dikenal.";
            header("Location: index.php");
            exit;
        }

        $savedName = $algo . "_encrypted_" . bin2hex(random_bytes(8)) . ".enc";
        $savedPath = "output/" . $savedName;
        if (file_put_contents($outputDir . DIRECTORY_SEPARATOR . $savedName, $finalData) === false) {
            $_SESSION["error"] = "File hasil enkripsi gagal disimpan.";
            header("Location: index.php");
            exit;
        }

        $_SESSION["result"] = [
            "title" => "Enkripsi Berhasil (" . strtoupper($algo) . ")",
            "path"  => $savedPath,
            "name"  => $savedName
        ];
        header("Location: index.php");
        exit;
    }

    // --- DEKRIPSI FILE .ENC ---
    if ($action === "decrypt") {
        if ($ext !== "enc") {
            $_SESSION["error"] = "File yang didekripsi harus berekstensi .enc.";
            header("Location: index.php");
            exit;
        }

        $header = substr($rawData, 0, 4);

        if ($algo === "aes") {
            $minimumLength = 4 + PBKDF2_SALT_LENGTH + 12 + AEAD_TAG_LENGTH + 1;
            if ($header !== "AGM1" || strlen($rawData) < $minimumLength) {
                $_SESSION["error"] = "Format file tidak sesuai untuk dekripsi AES.";
                header("Location: index.php");
                exit;
            }
            $decrypted = decrypt_aead("aes-256-gcm", $pass, $rawData);
        } elseif ($algo === "chacha20") {
            $minimumLength = 4 + PBKDF2_SALT_LENGTH + 12 + AEAD_TAG_LENGTH + 1;
            if ($header !== "CHA1" || strlen($rawData) < $minimumLength) {
                $_SESSION["error"] = "Format file tidak sesuai untuk dekripsi ChaCha20.";
                header("Location: index.php");
                exit;
            }
            $decrypted = decrypt_aead("chacha20-poly1305", $pass, $rawData);
        } else {
            $_SESSION["error"] = "Algoritma tidak dikenal.";
            header("Location: index.php");
            exit;
        }

        if ($decrypted === false || strlen($decrypted) < 2) {
            $_SESSION["error"] = "Dekripsi gagal. Periksa kembali password Anda.";
            header("Location: index.php");
            exit;
        }

        $extLen  = ord($decrypted[0]);
        $origExt = substr($decrypted, 1, $extLen);
        $origBin = substr($decrypted, 1 + $extLen);

        if ($extLen === 0 || $extLen > 10 || !ctype_alnum($origExt)) {
            $_SESSION["error"] = "Password salah atau data hasil dekripsi tidak valid.";
            header("Location: index.php");
            exit;
        }

        $savedName = $algo . "_decrypted_" . bin2hex(random_bytes(8)) . "." . $origExt;
        $savedPath = "output/" . $savedName;
        if (file_put_contents($outputDir . DIRECTORY_SEPARATOR . $savedName, $origBin) === false) {
            $_SESSION["error"] = "File hasil dekripsi gagal disimpan.";
            header("Location: index.php");
            exit;
        }

        $_SESSION["result"] = [
            "title" => "Dekripsi Berhasil (" . strtoupper($algo) . ")",
            "path"  => $savedPath,
            "name"  => $savedName
        ];
        header("Location: index.php");
        exit;
        
    }
}
?>