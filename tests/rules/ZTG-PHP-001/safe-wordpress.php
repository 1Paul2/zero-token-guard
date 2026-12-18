<?php
function count_orders($email) {
    global $wpdb;
    return $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$wpdb->prefix}orders WHERE email = %s", $email));
}
