<?php
// Sample file showing the safe way to do what samples/vulnerable/page.php does.
$statement = $pdo->prepare("SELECT * FROM users WHERE id = ?");
$statement->execute([$_GET["id"]]);

$name = htmlspecialchars($_GET["name"], ENT_QUOTES, "UTF-8");
echo "Hello " . $name;

$hash = password_hash($_POST["password"], PASSWORD_DEFAULT);
