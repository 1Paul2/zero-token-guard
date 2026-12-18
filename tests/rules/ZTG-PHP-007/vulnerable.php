<?php
$request = curl_init($_GET['url']);
echo htmlspecialchars(curl_exec($request));
