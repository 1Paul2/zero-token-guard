<?php
$pages = ['home' => 'home.php', 'about' => 'about.php'];
include 'pages/' . ($pages[$_GET['page']] ?? 'home.php');
