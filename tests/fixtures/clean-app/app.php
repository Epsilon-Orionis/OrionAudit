<?php
$stmt = $pdo->prepare("SELECT id, name FROM users WHERE id = ?");
$stmt->execute([$id]);
echo htmlspecialchars($_GET["name"] ?? "", ENT_QUOTES | ENT_SUBSTITUTE, "UTF-8");
$hash = password_hash($password, PASSWORD_ARGON2ID);
$data = json_decode($raw, true);
$finfo = finfo_open(FILEINFO_MIME_TYPE);
$mime = finfo_file($finfo, $_FILES["f"]["tmp_name"]);
$ext = strtolower(pathinfo($_FILES["f"]["name"], PATHINFO_EXTENSION));
if (in_array($ext, ["png", "jpg"], true) && in_array($mime, ["image/png", "image/jpeg"], true)) {
    move_uploaded_file($_FILES["f"]["tmp_name"], "/var/uploads/" . bin2hex(random_bytes(16)) . "." . $ext);
}
