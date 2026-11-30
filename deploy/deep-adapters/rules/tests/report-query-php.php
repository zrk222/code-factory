<?php
use Symfony\Component\HttpFoundation\Request;

function direct_source() {
    $value = $_GET['item'];
    // ruleid: php.request-sql-injection
    return ' AND item = ' . $value;
}

function framework_source(Request $request, $db) {
    $value = $request->get('item');
    // ruleid: php.request-sql-injection
    $comparison = '(item = ' . $value . ')';
    // ok: php.request-sql-injection
    $bound = '(item = ' . $db->quote($value) . ')';
    // ok: php.request-sql-injection
    $url = '/items?id=' . $value;
    return [$comparison, $bound, $url];
}

function other_accessor($reader) {
    $value = $reader->get('item');
    // ok: php.request-sql-injection
    return ' AND item = ' . $value;
}

function decodedRecordWithMisspelledOption(string $filename) {
    // ruleid: php.request-unsafe-deserialization
    return unserialize((string) file_get_contents($filename), [
        'allowedClasses' => [RecordFixture::class],
    ]);
}

function decodedRecordWithRecognizedOption(string $filename) {
    // ok: php.request-unsafe-deserialization
    return unserialize((string) file_get_contents($filename), [
        'allowed_classes' => [RecordFixture::class],
    ]);
}

function paginationFromOptions(array $parameters) {
    // ruleid: php.parameter-sql-text
    return 'LIMIT ' . $parameters['limit'];
}

function paginationWithIntegerConversion(array $parameters) {
    // ok: php.parameter-sql-text
    return 'LIMIT ' . (int) $parameters['limit'];
}

function sortClauseFromDenylist($items, $renderer) {
    $parts = [];
    foreach ($items as $item) {
        if (false === strpos($item, '(') && false === strpos($item, ';')) {
            // ruleid: php.parameter-sql-text
            $parts[] = $renderer->renderName($item);
        }
    }
    $clause = implode(',', $parts);
    return $clause ? ' ORDER BY ' . $clause : '';
}

function sortClauseWithAllowedNames($items, $renderer) {
    $parts = [];
    foreach ($items as $item) {
        if (false === strpos($item, '(') && false === strpos($item, ';')) {
            if (in_array($item, ['name', 'title'], true)) {
                // ok: php.parameter-sql-text
                $parts[] = $renderer->renderName($item);
            }
        }
    }
    $clause = implode(',', $parts);
    return $clause ? ' ORDER BY ' . $clause : '';
}

function sortClauseWithQuotedName($items, $renderer) {
    $parts = [];
    foreach ($items as $item) {
        if (false === strpos($item, '(') && false === strpos($item, ';')) {
            // ok: php.parameter-sql-text
            $parts[] = $renderer->quoteIdentifier($item);
        }
    }
    $clause = implode(',', $parts);
    return $clause ? ' ORDER BY ' . $clause : '';
}

function sortClauseWithIdentifierRegex($items, $renderer) {
    $parts = [];
    foreach ($items as $item) {
        if (false === strpos($item, '(') && false === strpos($item, ';')) {
            if (preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/D', $item)) {
                // ok: php.parameter-sql-text
                $parts[] = $renderer->renderName($item);
            }
        }
    }
    $clause = implode(',', $parts);
    return $clause ? ' ORDER BY ' . $clause : '';
}

function sortClauseWithSeparateValue($items, $renderer) {
    $parts = [];
    foreach ($items as $item) {
        if (false === strpos($item, '(') && false === strpos($item, ';')) {
            // ok: php.parameter-sql-text
            $parts[] = $renderer->renderName('name');
        }
    }
    $clause = implode(',', $parts);
    return $clause ? ' ORDER BY ' . $clause : '';
}

function nonSqlSortLabel($items, $renderer) {
    $parts = [];
    foreach ($items as $item) {
        if (false === strpos($item, '(') && false === strpos($item, ';')) {
            // ok: php.parameter-sql-text
            $parts[] = $renderer->renderName($item);
        }
    }
    $clause = implode(',', $parts);
    return $clause ? ' sort: ' . $clause : '';
}
