<?php
define('WP_DEBUG', false);
global $wpdb;
$rows = $wpdb->get_results($wpdb->prepare("SELECT * FROM wp_posts WHERE ID = %d", $id));
