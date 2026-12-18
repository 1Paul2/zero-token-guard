<?php
function count_orders($email) {
    global $wpdb;
    return $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}orders WHERE email = '$email'");
}
