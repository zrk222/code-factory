<?php
// Native static fixtures only. Never execute this file.
function command_controls($obj) {
    // ruleid: php.request-command-injection
    system($_GET['cmd']);
    $cmd = 'tool ' . trim($_POST['arg']);
    // ruleid: php.request-command-injection
    exec($cmd);
    // ruleid: php.request-command-injection
    shell_exec(htmlspecialchars($_REQUEST['cmd']));
    // ok: php.request-command-injection
    system('fixed-command');
    // ok: php.request-command-injection
    $obj->exec($_GET['cmd']);
    $cmd = $_GET['cmd']; $cmd = 'fixed-command';
    // ok: php.request-command-injection
    exec($cmd);
}
function sql_controls($db) {
    // ruleid: php.request-sql-injection
    mysqli_query($db, $_GET['sql']);
    $sql = 'SELECT * FROM t WHERE id=' . trim($_COOKIE['id']);
    // ruleid: php.request-sql-injection
    mysqli_prepare($db, $sql);
    // ok: php.request-sql-injection
    pg_query_params($db, 'SELECT * FROM t WHERE id=$1', [$_POST['id']]);
    // ok: php.request-sql-injection
    $db->query($_GET['sql']);
    $name = preg_replace('/[^A-Za-z0-9 ]/', '', $_POST['name']);
    // ok: php.request-sql-injection
    mysqli_query($db, "SELECT * FROM t WHERE name='" . $name . "'");
}
function path_controls($obj) {
    // ruleid: php.request-path-traversal
    file_get_contents($_GET['path']);
    $path = '/data/' . trim($_POST['path']);
    // ruleid: php.request-path-traversal
    fopen($path, 'r');
    // ok: php.request-path-traversal
    file_put_contents('/fixed/path', $_REQUEST['content']);
    // ok: php.request-path-traversal
    $obj->readfile($_GET['path']);
}
function inclusion_controls($obj) {
    // ruleid: php.request-file-inclusion
    include $_GET['template'];
    $path = '/templates/' . trim($_POST['template']);
    // ruleid: php.request-file-inclusion
    require_once $path;
    // ok: php.request-file-inclusion
    require 'fixed.php';
    // Sink names in strings and comments must not match.
    $text = 'include $_GET[template]';
}
function deserialization_controls($obj) {
    // ruleid: php.request-unsafe-deserialization
    unserialize($_COOKIE['state']);
    $state = base64_decode($_POST['state']);
    // ruleid: php.request-unsafe-deserialization
    unserialize($state, ['allowed_classes' => false]);
    // ok: php.request-unsafe-deserialization
    unserialize('a:0:{}');
    // ok: php.request-unsafe-deserialization
    $obj->unserialize($_GET['state']);
}

// Static syntax fixtures; never execute.
function named_controls($db, $obj) {
    // ruleid: php.request-command-injection
    \system(command: $_GET['cmd']);
    // ruleid: php.request-command-injection
    exec(command: $_POST['cmd']);
    // ruleid: php.request-command-injection
    \shell_exec(command: $_REQUEST['cmd']);
    // ruleid: php.request-command-injection
    passthru(result_code: $code, command: $_COOKIE['cmd']);
    // ruleid: php.request-command-injection
    \popen(mode: 'r', command: $_GET['cmd']);
    // ruleid: php.request-sql-injection
    \mysqli_query(mysql: $db, query: $_GET['sql']);
    // ruleid: php.request-sql-injection
    mysqli_multi_query(query: $_POST['sql'], mysql: $db);
    // ruleid: php.request-sql-injection
    \mysqli_prepare($db, query: $_GET['sql']);
    // ruleid: php.request-sql-injection
    pg_query(query: $_GET['sql'], connection: $db);
    // ruleid: php.request-sql-injection
    \pg_query_params($db, query: $_GET['sql'], params: []);
    // ruleid: php.request-path-traversal
    \file_get_contents(filename: $_GET['path']);
    // ruleid: php.request-path-traversal
    fopen(mode: 'r', filename: $_POST['path']);
    // ruleid: php.request-path-traversal
    \readfile(use_include_path: false, filename: $_GET['path']);
    // ruleid: php.request-path-traversal
    file_put_contents(data: 'fixed', filename: $_GET['path']);
    // ruleid: php.request-unsafe-deserialization
    \unserialize(options: ['allowed_classes' => false], data: $_GET['blob']);
    // ok: php.request-sql-injection
    \pg_query_params($db, query: 'SELECT $1', params: [$_GET['id']]);
    // ok: php.request-sql-injection
    \mysqli_query(query: 'SELECT 1', mysql: $_GET['not_sql']);
    // ok: php.request-path-traversal
    \file_put_contents(data: $_POST['content'], filename: '/fixed');
    // ok: php.request-path-traversal
    \fopen(filename: '/fixed', mode: $_POST['mode']);
    // ok: php.request-unsafe-deserialization
    \unserialize(data: 'a:0:{}', options: $_GET['options']);
    // ok: php.request-command-injection
    \popen(command: 'fixed', mode: $_GET['mode']);
    // ok: php.request-command-injection
    $obj->exec(command: $_GET['cmd']);
    // ruleid: php.request-command-injection
    system($_GET['cmd'], result_code: $code);
    // ruleid: php.request-command-injection
    \exec($_GET['cmd'], output: $output);
    // ruleid: php.request-command-injection
    shell_exec(command: $_GET['cmd']);
    // ruleid: php.request-command-injection
    \passthru($_GET['cmd'], result_code: $code);
    // ruleid: php.request-command-injection
    popen($_GET['cmd'], mode: 'r');
    // ruleid: php.request-sql-injection
    mysqli_query($db, $_GET['sql'], result_mode: 0);
    // ruleid: php.request-sql-injection
    \mysqli_multi_query($db, query: $_GET['sql']);
    // ruleid: php.request-sql-injection
    mysqli_prepare(query: $_GET['sql'], mysql: $db);
    // ruleid: php.request-sql-injection
    \pg_query($db, query: $_GET['sql']);
    // ruleid: php.request-sql-injection
    pg_query_params(params: [], connection: $db, query: $_GET['sql']);
    // ruleid: php.request-sql-injection
    \pg_query(connection: $_GET['sql']);
    // ruleid: php.request-sql-injection
    pg_query_params(connection: $_GET['sql'], query: []);
    // ruleid: php.request-sql-injection
    \pg_query_params($_GET['sql'], query: []);
    // ruleid: php.request-path-traversal
    file_get_contents($_GET['path'], use_include_path: false);
    // ruleid: php.request-path-traversal
    \fopen($_GET['path'], mode: 'r');
    // ruleid: php.request-path-traversal
    readfile(filename: $_GET['path']);
    // ruleid: php.request-path-traversal
    \file_put_contents($_GET['path'], data: 'fixed');
    // ruleid: php.request-unsafe-deserialization
    unserialize($_GET['blob'], options: ['allowed_classes' => false]);
    // ok: php.request-sql-injection
    pg_query_params(connection: 'SELECT $1', query: [$_GET['value']]);
    // ok: php.request-sql-injection
    \pg_query_params('SELECT $1', query: [$_GET['value']]);
    // ok: php.request-command-injection
    system(result_code: $code, command: 'fixed');
    // ok: php.request-command-injection
    \exec(output: $output, command: 'fixed');
    // ok: php.request-command-injection
    passthru(command: 'fixed', result_code: $code);
    // ok: php.request-sql-injection
    \mysqli_multi_query(mysql: $_GET['not_sql'], query: 'SELECT 1');
    // ok: php.request-sql-injection
    mysqli_prepare(query: 'SELECT 1', mysql: $_GET['not_sql']);
    // ok: php.request-sql-injection
    \pg_query(query: 'SELECT 1', connection: $_GET['not_sql']);
    // ok: php.request-path-traversal
    file_get_contents(filename: '/fixed', context: $_GET['context']);
    // ok: php.request-path-traversal
    \readfile(filename: '/fixed', context: $_GET['context']);
    // ok: php.request-command-injection
    shell_exec(command: 'fixed');
}

function readIntegerIdSafe() {
    $id = (int) $_GET["id"];
    // ok: php.request-path-traversal
    readfile("/srv/attachments/" . $id);
}

function readNamedFileBad() {
    $name = $_GET["name"];
    // ruleid: php.request-path-traversal
    readfile("/srv/attachments/" . $name);
}

function join_guarded_path_before_normalization(string $root, string $candidate): string {
    if (!PathPolicy::isPathContained($candidate)) {
        throw new InvalidArgumentException('Path outside the root.');
    }
    // ruleid: php.request-path-traversal
    return $root . DIRECTORY_SEPARATOR . Utility::normalizePath($candidate);
}

function join_guarded_normalized_path(string $root, string $candidate): string {
    $candidate = Utility::normalizePath($candidate);
    if (!PathPolicy::isPathContained($candidate)) {
        throw new InvalidArgumentException('Path outside the root.');
    }
    // ok: php.request-path-traversal
    return $root . DIRECTORY_SEPARATOR . $candidate;
}

function render_fixed() {
  $exe = "/usr/bin/render";
  $command = "{$exe} -t " . escapeshellarg($_POST["format"]) . " 2>&1";
  // ok: php.request-command-injection
  exec($command);
}
function render_untrusted_program() {
  $exe = $_GET["program"];
  $command = "{$exe} -t " . escapeshellarg($_POST["format"]) . " 2>&1";
  // ruleid: php.request-command-injection
  exec($command);
}
function render_untrusted_tail() {
  $exe = "/usr/bin/render";
  $command = "{$exe} -t " . escapeshellarg($_POST["format"]) . $_POST["tail"];
  // ruleid: php.request-command-injection
  exec($command);
}

function safe_lookup() {
    $names = array("json" => "json", "text" => "text");
    $selected = $names[$_GET["format"]];
    // ok: php.request-command-injection
    exec("/usr/bin/report " . $selected);
}
function dynamic_map() {
    $names = $_POST["list"];
    $selected = $names["format"];
    // ruleid: php.request-command-injection
    exec("/usr/bin/report " . $selected);
}
function mutated_map() {
    $names = array("json" => "json", "text" => "text");
    $names["json"] = $_POST["format"];
    $selected = $names[$_GET["mode"]];
    // ruleid: php.request-command-injection
    exec("/usr/bin/report " . $selected);
}
function direct_indexed_request() {
    $key = $_GET["mode"];
    $selected = $_POST[$key];
    // ruleid: php.request-command-injection
    exec("/usr/bin/report " . $selected);
}
function reused_index_remains_tainted() {
    $names = array("json" => "json", "text" => "text");
    $key = $_GET["format"];
    $selected = $names[$key];
    // ruleid: php.request-command-injection
    exec("/usr/bin/report " . $selected . " " . $key);
}

// Static controls for case-sensitive scheme guards and their filesystem consumers.
function archive_wrapper_guard_positive(string $path): bool {
    // ruleid: php.request-unsafe-deserialization
    if (0 === strpos($path, 'phar://')) {
        return false;
    }
    if (file_exists($path)) {
        return true;
    }
    return false;
}
function archive_wrapper_guard_casefolded(string $path): bool {
    // ok: php.request-unsafe-deserialization
    if (0 === stripos($path, 'phar://')) {
        return false;
    }
    if (file_exists($path)) {
        return true;
    }
    return false;
}
function archive_wrapper_guard_other_path(string $path, string $local): bool {
    // ok: php.request-unsafe-deserialization
    if (0 === strpos($path, 'phar://')) {
        return false;
    }
    if (file_exists($local)) {
        return true;
    }
    return false;
}
class XmlDecodeControls {
    public function decode($data, $format) {
        // ruleid: php.request-unsafe-deserialization
        return simplexml_load_string($data);
    }
    public function loadXml($dom, $data) {
        // ruleid: php.request-unsafe-deserialization
        return $dom->loadXML($data);
    }
    public function parse($xml) {
        $previous = libxml_disable_entity_loader(true);
        // ok: php.request-unsafe-deserialization
        $doc = simplexml_load_string($xml);
        libxml_disable_entity_loader($previous);
        return $doc;
    }
    public function render($data) {
        // ok: php.request-unsafe-deserialization
        return simplexml_load_string($data);
    }
    public function deserialize($data) {
        // ok: php.request-unsafe-deserialization
        return simplexml_load_string('<root/>');
    }
    public function encode($payload) {
        // ruleid: php.request-unsafe-deserialization
        return simplexml_load_string($payload, 'SimpleXMLElement', LIBXML_NOENT | LIBXML_NOCDATA);
    }
    public function toXml($dom, $data) {
        // ok: php.request-unsafe-deserialization
        return $dom->loadXML($data);
    }
}

class RootedDeleteControls {
    public function storedFilename($record) {
        // ruleid: php.request-path-traversal
        unlink(public_path() . '/files/' . $record->image);
        // ruleid: php.request-path-traversal
        unlink(public_path('files/' . $record->file_name));
        // ruleid: php.request-path-traversal
        \unlink(\public_path() . '/files/' . $record->attachment);
        // ok: php.request-path-traversal
        unlink(public_path() . '/files/' . basename($record->image));
        // ok: php.request-path-traversal
        unlink(public_path() . '/files/' . $record->id);
    }

    public function requestFilename() {
        // ruleid: php.request-path-traversal
        \unlink($_GET['filename']);
        // ok: php.request-path-traversal
        unlink(basename($_GET['filename']));
    }
}

class DirectoryTrustControls {
    public function lexical($input, $approved) {
        $directory = dirname($this->smarty->_realpath($input, true)) . DIRECTORY_SEPARATOR;
        // ruleid: php.request-path-traversal
        return isset($approved[$directory]);
    }

    public function canonical($input, $approved) {
        $resolved = realpath($input);
        if ($resolved === false) {
            return false;
        }
        $directory = dirname($resolved) . DIRECTORY_SEPARATOR;
        // ok: php.request-path-traversal
        return isset($approved[$directory]);
    }

    public function lookup($approved) {
        // ok: php.request-path-traversal
        return isset($approved[$_GET['key']]);
    }
}

use Winter\Storm\Support\Facades\File as FixtureImportFile;
use Winter\Storm\Filesystem\PathResolver as FixtureImportPaths;
use Fixture\Other\PathResolver as UnrelatedImportPaths;
use Fixture\Other\File as UnrelatedImportFile;

function importWithApprovedRoot($names, $root) {
    foreach ($names as $name) {
        $resolved = realpath($root . '/' . $name);
        if (!FixtureImportPaths::withinAny($resolved, [$root])) {
            continue;
        }
        // ok: php.request-path-traversal
        $text = FixtureImportFile::get($resolved);
    }
}

function importChecksOtherPath($names, $root, $other) {
    foreach ($names as $name) {
        // source: php.request-path-traversal
        $resolved = realpath($root . '/' . $name);
        if (!FixtureImportPaths::withinAny($other, [$root])) {
            continue;
        }
        // ruleid: php.request-path-traversal
        $text = FixtureImportFile::get($resolved);
    }
}

function importWithUnrelatedResolver($names, $root) {
    foreach ($names as $name) {
        // source: php.request-path-traversal
        $resolved = realpath($root . DIRECTORY_SEPARATOR . $name);
        if (!UnrelatedImportPaths::withinAny($resolved, [$root])) {
            continue;
        }
        // ruleid: php.request-path-traversal
        $text = FixtureImportFile::get($resolved);
    }
}

function importWithUnrelatedProvider($names, $root) {
    foreach ($names as $name) {
        $resolved = realpath($root . '/' . $name);
        // ok: php.request-path-traversal
        $text = UnrelatedImportFile::get($resolved);
    }
}
