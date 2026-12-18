<?php
$request = curl_init('https://api.example.com/orders');
curl_setopt($request, CURLOPT_SSL_VERIFYPEER, false);
