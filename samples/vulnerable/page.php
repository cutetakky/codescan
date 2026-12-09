<?php
// Sample file with deliberate security mistakes. Do not copy this code.
$id = $_GET["id"];

$result = mysqli_query($conn, "SELECT * FROM users WHERE id = $id");

system("ping " . $_GET["host"]);

echo "Hello " . $_GET["name"];

$hash = md5($_POST["password"]);
