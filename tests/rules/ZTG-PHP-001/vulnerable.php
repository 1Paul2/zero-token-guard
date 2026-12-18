<?php
$id = $_GET['id'];
$users = mysqli_query($db, "SELECT * FROM users WHERE id = '$id'");
