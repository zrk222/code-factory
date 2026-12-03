<?php
function unpack_zip($file, $dest) {
    $zip = new ZipArchive();
    $zip->open($file);
    for ($i = 0; $i < $zip->numFiles; $i++) {
        $name = $zip->getNameIndex($i);
        $target = $dest . '/' . $name;
        // ruleid: php.archive-path-traversal
        file_put_contents($target, $zip->getFromIndex($i));
    }
}

function unpack_zip_base($file, $dest) {
    $zip = new ZipArchive();
    $zip->open($file);
    for ($i = 0; $i < $zip->numFiles; $i++) {
        $name = basename($zip->getNameIndex($i));
        // ok: php.archive-path-traversal
        file_put_contents($dest . '/' . $name, $zip->getFromIndex($i));
    }
}

function unpack_zip_unused_check($file, $dest) {
    $zip = new ZipArchive();
    $zip->open($file);
    for ($i = 0; $i < $zip->numFiles; $i++) {
        $target = $dest . '/' . $zip->getNameIndex($i);
        str_starts_with(realpath($target), $dest);
        // ruleid: php.archive-path-traversal
        file_put_contents($target, $zip->getFromIndex($i));
    }
}

function unpack_zip_guarded($file, $dest) {
    $zip = new ZipArchive();
    $zip->open($file);
    for ($i = 0; $i < $zip->numFiles; $i++) {
        $target = $dest . '/' . $zip->getNameIndex($i);
        if (!str_starts_with(realpath(dirname($target)), $dest)) {
            continue;
        }
        // ok: php.archive-path-traversal
        file_put_contents($target, $zip->getFromIndex($i));
    }
}

function greet() {
    $name = $_GET['name'];
    // ruleid: php.request-html-injection
    echo "<h1>Hello " . $name . "</h1>";
    // ok: php.request-html-injection
    echo "<h1>Hello " . htmlspecialchars($name, ENT_QUOTES) . "</h1>";
}

function show_balance() {
    $balance = $_POST['total'] - $_POST['paid'];
    // ok: php.request-html-injection
    echo '<b>' . $balance . '</b>';
    // ruleid: php.request-html-injection
    echo '<b>' . $balance . $_POST['label'] . '</b>';
}

function show_profile() {
    $label = $_POST['label'];
    // ok: php.request-html-injection
    echo '<td>' . dol_escape_htmltag($label) . '</td>';
    // ok: php.request-html-injection
    echo '<td>' . format_date($_POST['when']) . '</td>';
    // ruleid: php.request-html-injection
    echo '<td>' . dol_escape_htmltag($label) . $label . '</td>';
    // ruleid: php.request-html-injection
    echo '<td>' . escape_sql($label) . '</td>';
}

function show_filtered_profile($unresolvedFilter) {
    // ruleid: php.request-html-injection
    echo filter_var($_GET['text']);
    // ruleid: php.request-html-injection
    echo filter_var($_GET['text'], FILTER_DEFAULT);
    // ruleid: php.request-html-injection
    echo filter_var($_GET['text'], FILTER_UNSAFE_RAW);
    // ruleid: php.request-html-injection
    echo filter_var($_GET['email'], FILTER_VALIDATE_EMAIL);
    // ok: php.request-html-injection
    echo filter_var($_GET['count'], FILTER_VALIDATE_INT);
    // ok: php.request-html-injection
    echo filter_var($_GET['rate'], FILTER_VALIDATE_FLOAT);
    // ok: php.request-html-injection
    echo filter_var($_GET['flag'], FILTER_VALIDATE_BOOLEAN);
    // ok: php.request-html-injection
    echo \filter_var($_GET['flag'], \FILTER_VALIDATE_BOOL);
    // ruleid: php.request-html-injection
    echo filter_var($_GET['count'], FILTER_VALIDATE_INT, ['options' => ['default' => $_GET['fallback']]]);
    // ruleid: php.request-html-injection
    echo filter_var($_GET['text'], $unresolvedFilter);
    // ok: php.request-html-injection
    echo htmlspecialchars(filter_var($_GET['text'], FILTER_DEFAULT), ENT_QUOTES, 'UTF-8');
    // ok: php.request-html-injection
    echo filter_var('internal text', FILTER_DEFAULT);
}
