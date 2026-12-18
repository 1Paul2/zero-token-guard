<?php
$request = curl_init('https://api.example.com/users/' . rawurlencode($_GET['id']));
echo htmlspecialchars(curl_exec($request));
