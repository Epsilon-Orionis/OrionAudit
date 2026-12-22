<?php
$id = $_GET["id"];
$res = mysqli_query($conn, "SELECT * FROM users WHERE id = $id");
echo "Hello " . $_GET["name"];
$out = shell_exec("ping -c 1 " . $_GET["host"]);
$obj = unserialize($_POST["data"]);
include $_GET["page"];
$ch = curl_init($_POST["url"]);
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
$hash = md5($password);
phpinfo();
extract($_POST);
header("Location: " . $_GET["next"]);
move_uploaded_file($_FILES["f"]["tmp_name"], "uploads/" . $_FILES["f"]["name"]);
function handle_webhook($payload) { return $payload; }
