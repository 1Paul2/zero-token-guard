<?php
$query = $db->prepare("SELECT * FROM users WHERE id = ?");
$query->execute([$_GET['id']]);
