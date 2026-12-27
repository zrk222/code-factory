<?php

declare(strict_types=1);

use Composer\InstalledVersions;
use Illuminate\Container\Container;
use Illuminate\Events\Dispatcher;
use Illuminate\Filesystem\Filesystem;
use Illuminate\View\Compilers\BladeCompiler;
use Illuminate\View\Engines\CompilerEngine;
use Illuminate\Contracts\View\Engine;
use Illuminate\View\Engines\EngineResolver;
use Illuminate\View\Factory;
use Illuminate\View\FileViewFinder;

if ($argc !== 2) {
    throw new InvalidArgumentException('Usage: php verify-blade-runtime.php PATH_TO_COMPOSER_LOCK_DIRECTORY');
}

$lab = realpath($argv[1]);
if ($lab === false) {
    throw new InvalidArgumentException('Expected the pinned fixture dependency directory.');
}

require "$lab/vendor/autoload.php";

function checkSame(mixed $expected, mixed $actual, string $label): void
{
    if ($actual !== $expected) {
        throw new RuntimeException("Blade runtime assertion failed: $label");
    }
}

function fixture(string $work, array $templates): array
{
    $views = "$work/views";
    $cache = "$work/cache";
    foreach ([$views, $cache] as $directory) {
        if (!is_dir($directory) && !mkdir($directory, 0700, true)) {
            throw new RuntimeException("Cannot create fixture directory: $directory");
        }
    }
    foreach ($templates as $name => $source) {
        if (file_put_contents("$views/$name.blade.php", $source) !== strlen($source)) {
            throw new RuntimeException("Cannot write fixture: $name");
        }
    }

    $files = new Filesystem();
    $compiler = new class($files, $cache) extends BladeCompiler {
        public int $compileCount = 0;

        public function compile($path = null)
        {
            ++$this->compileCount;
            parent::compile($path);
        }
    };
    $engine = new class($compiler, $files) implements Engine {
        public array $trace = [];
        private CompilerEngine $delegate;
        private BladeCompiler $compiler;

        public function __construct(
            BladeCompiler $compiler,
            Filesystem $files,
        ) {
            $this->compiler = $compiler;
            $this->delegate = new CompilerEngine($compiler, $files);
        }

        public function get($path, array $data = [])
        {
            $values = [];
            foreach (['source', 'fallback', 'label', 'shown'] as $key) {
                if (isset($data[$key]) && is_string($data[$key])) {
                    $values[$key] = hash('sha256', $data[$key]);
                }
            }
            $index = count($this->trace);
            $this->trace[] = [
                'view' => basename($path),
                'source_sha256' => hash_file('sha256', $path),
                'values' => $values,
            ];
            $out = $this->delegate->get($path, $data);
            $this->trace[$index]['compiled_sha256'] = hash_file(
                'sha256', $this->compiler->getCompiledPath($path),
            );
            $this->trace[$index]['output_sha256'] = hash('sha256', $out);

            return $out;
        }
    };
    $engines = new EngineResolver();
    $engines->register('blade', static fn () => $engine);
    $container = new Container();
    Container::setInstance($container);
    $factory = new Factory($engines, new FileViewFinder($files, [$views]), new Dispatcher($container));
    $factory->setContainer($container);
    $container->instance('view', $factory);

    return [$factory, $engine, $compiler];
}

function renderFixture(array $fixture, array $templates, array $inputs, string $expected): array
{
    [$factory, $engine, $compiler] = $fixture;
    $engine->trace = [];
    $before = $compiler->compileCount;
    $rendered = $factory->make('entry', $inputs)->render();
    checkSame($expected, $rendered, 'rendered output');
    foreach ($engine->trace as $event) {
        checkSame(
            hash('sha256', $templates[str_replace('.blade.php', '', $event['view'])]),
            $event['source_sha256'],
            'source bytes',
        );
    }

    return [
        'compilations' => $compiler->compileCount - $before,
        'rendered_sha256' => hash('sha256', $rendered),
        'trace' => $engine->trace,
    ];
}

$templates = [
    'entry' => "@extends('layout')@section('body')@include(\$selected, ['label' => \$source])@endsection",
    'layout' => '<main>@yield(\'body\')</main>',
    'branch' => "@include('leaf', ['shown' => \$label])",
    'leaf' => '<b>{{ $shown }}</b>',
];
$inputs = ['source' => 'Lime & Stone', 'fallback' => 'Coal & Ice', 'selected' => 'branch'];
$runRoot = "$lab/synthetic-" . bin2hex(random_bytes(6));
$expectedPath = ['entry.blade.php', 'branch.blade.php', 'leaf.blade.php', 'layout.blade.php'];
$baselineFixture = fixture("$runRoot/baseline", $templates);
$baseline = renderFixture($baselineFixture, $templates, $inputs, '<main><b>Lime &amp; Stone</b></main>');
$warm = renderFixture($baselineFixture, $templates, $inputs, '<main><b>Lime &amp; Stone</b></main>');
checkSame(4, $baseline['compilations'], 'cold compilation count');
checkSame(0, $warm['compilations'], 'warm compilation count');
checkSame($baseline['trace'], $warm['trace'], 'cold and warm runtime traces');
checkSame($baseline['rendered_sha256'], $warm['rendered_sha256'], 'cold and warm output');
$templates['branch'] = "@include('leaf', ['shown' => \$fallback])";
$override = renderFixture(
    fixture("$runRoot/override", $templates), $templates, $inputs, '<main><b>Coal &amp; Ice</b></main>',
);
foreach (['baseline' => $baseline, 'override' => $override] as $name => $observation) {
    checkSame($expectedPath, array_column($observation['trace'], 'view'), "$name dynamic path");
    checkSame(hash('sha256', $inputs['source']), $observation['trace'][1]['values']['label'], "$name entry-to-branch argument");
    $source = $name === 'baseline' ? 'source' : 'fallback';
    checkSame(hash('sha256', $inputs[$source]), $observation['trace'][2]['values']['shown'], "$name branch-to-leaf argument");
}
checkSame(false, $baseline['trace'][1]['source_sha256'] === $override['trace'][1]['source_sha256'], 'override source must differ');
checkSame($baseline['trace'][2]['source_sha256'], $override['trace'][2]['source_sha256'], 'leaf source must match');

echo json_encode([
    'schema' => 'factory.blade-runtime-control.v1',
    'state' => 'PASS',
    'scope' => 'Defensive synthetic rendering through the Illuminate Blade view engine',
    'php_version' => PHP_VERSION,
    'illuminate_view' => InstalledVersions::getPrettyVersion('illuminate/view'),
    'illuminate_view_commit' => InstalledVersions::getReference('illuminate/view'),
    'composer_lock_sha256' => hash_file('sha256', "$lab/composer.lock"),
    'runner_sha256' => hash_file('sha256', __FILE__),
    'warm_trace_equal' => true,
    'warm_compilations' => $warm['compilations'],
    'baseline' => $baseline,
    'override' => $override,
], JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), PHP_EOL;
