<?php
$extension = strtolower(pathinfo($_FILES['photo']['name'], PATHINFO_EXTENSION));
if (!in_array($extension, ['jpg', 'png'], true)) {
    exit('Only images');
}
move_uploaded_file($_FILES['photo']['tmp_name'], 'uploads/' . bin2hex(random_bytes(16)) . '.' . $extension);
