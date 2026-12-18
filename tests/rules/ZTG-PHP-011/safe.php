<?php
$pages = ['home' => '/home', 'orders' => '/orders'];
header('Location: ' . ($pages[$_GET['next']] ?? '/home'));
