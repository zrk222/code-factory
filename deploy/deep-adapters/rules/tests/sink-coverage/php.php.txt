<?php

function read_doc($name) {
    // ruleid: php.sink-input-to-path
    return file_get_contents("/srv/docs/" . $name);
}

function read_safe($name) {
    // ok: php.sink-input-to-path
    return file_get_contents("/srv/docs/" . basename($name));
}

function load_page($page) {
    // ruleid: php.sink-include
    include $page;
    // ok: php.sink-include
    include __DIR__ . "/header.php";
}

function run($tool) {
    // ruleid: php.sink-input-to-command
    shell_exec("convert " . $tool);
    // ok: php.sink-input-to-command
    shell_exec("convert " . escapeshellarg($tool));
}

function call($handler, $arg) {
    // ruleid: php.sink-dynamic-code
    return $handler($arg);
}

function call_named($arg) {
    // ok: php.sink-dynamic-code
    return strtolower($arg);
}

function restore($blob) {
    // ruleid: php.sink-unsafe-deserialization
    return unserialize($blob);
}

function find($db, $owner) {
    // ruleid: php.sink-sql-text
    return $db->query("SELECT * FROM items WHERE owner = '" . $owner . "'");
}

function greet() {
    // ruleid: php.sink-html-output
    echo $_GET['name'];
    // ok: php.sink-html-output
    echo htmlspecialchars($_GET['name']);
}

function fetch($ch) {
    // ruleid: php.sink-tls-verification-off
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
}

function row($value) {
    // ruleid: lead.html-text-interpolation
    return "<td class='cell'>{$value}</td>";
}

function search($term) {
    // ruleid: lead.sql-text-interpolation
    $sql = "SELECT * FROM posts WHERE title LIKE '%{$term}%'";
    return $sql;
}
