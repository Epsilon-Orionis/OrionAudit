<?php
global $wpdb;
$id = $_GET["id"];
$rows = $wpdb->get_results("SELECT * FROM wp_posts WHERE ID = $id");
