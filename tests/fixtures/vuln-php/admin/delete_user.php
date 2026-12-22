<?php
$id = (int) ($_POST["id"] ?? 0);
$stmt = $pdo->prepare("DELETE FROM users WHERE id = ?");
$stmt->execute([$id]);
