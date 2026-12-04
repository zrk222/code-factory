<?php

function installPlugin(\ZipArchive $zip): void
{
    $manifest = json_decode($zip->getFromName('plugin.json'), true);
    // ruleid: php.archive-path-traversal
    $zip->extractTo(PLUGIN_ROOT . '/' . $manifest['name']);
}

function installPluginChecked(\ZipArchive $zip): void
{
    $manifest = json_decode($zip->getFromName('plugin.json'), true);
    // ok: php.archive-path-traversal
    $zip->extractTo(PLUGIN_ROOT . '/' . basename($manifest['name']));
}

function storeUpload($file, string $dir): void
{
    $name = $file->getClientOriginalName();
    // ruleid: php.request-path-traversal
    move_uploaded_file($file->getPathname(), $dir . '/' . $name);
}

function storeUploadSafe($file, string $dir): void
{
    $name = basename($file->getClientOriginalName());
    // ok: php.request-path-traversal
    move_uploaded_file($file->getPathname(), $dir . '/' . $name);
}


class AssetPathSelectorControls {
    public function __construct() {
        $this->setSection(SpoonFilter::getGetValue('section', null, ''));
        $view = new FrontendTemplate();
        if ($this->section == 'core') {
            $path = ASSET_ROOT . '/js/' . $this->getName();
        } else {
            $path = MODULES_PATH . '/' . $this->getSection() . '/js/' . $this->getName();
        }
        $view->display(FrontendTheme::getPath($path), true);
    }
    public function getSection() {
        return $this->section;
    }
    private function setSection($value) {

        // ruleid: php.request-path-traversal
        $this->section = (string) $value;
    }
}

class AssetPathCheckedSelectorControls {
    public function __construct() {
        $this->setSection(SpoonFilter::getGetValue('section', null, ''));
        $view = new FrontendTemplate();
        if ($this->section == 'core') {
            $path = ASSET_ROOT . '/js/' . $this->getName();
        } else {
            $path = MODULES_PATH . '/' . $this->getSection() . '/js/' . $this->getName();
        }
        $view->display(FrontendTheme::getPath($path), true);
    }
    public function getSection() {
        return $this->section;
    }
    private function setSection($value) {
        $members = (array) FrontendModel::getModules();
        if (!in_array((string) $value, $members)) {
            throw new Exception('Invalid section');
        }
        // ok: php.request-path-traversal
        $this->section = (string) $value;
    }
}

class AssetPathWrongGuardSelectorControls {
    public function __construct() {
        $this->setSection(SpoonFilter::getGetValue('section', null, ''));
        $view = new FrontendTemplate();
        if ($this->section == 'core') {
            $path = ASSET_ROOT . '/js/' . $this->getName();
        } else {
            $path = MODULES_PATH . '/' . $this->getSection() . '/js/' . $this->getName();
        }
        $view->display(FrontendTheme::getPath($path), true);
    }
    public function getSection() {
        return $this->section;
    }
    private function setSection($value) {
        $members = (array) FrontendModel::getModules();
        if (!in_array((string) $other, $members)) {
            throw new Exception('Invalid section');
        }
        // ruleid: php.request-path-traversal
        $this->section = (string) $value;
    }
}

class AssetPathLogOnlySelectorControls {
    public function __construct() {
        $this->setSection(SpoonFilter::getGetValue('section', null, ''));
        $view = new FrontendTemplate();
        if ($this->section == 'core') {
            $path = ASSET_ROOT . '/js/' . $this->getName();
        } else {
            $path = MODULES_PATH . '/' . $this->getSection() . '/js/' . $this->getName();
        }
        $view->display(FrontendTheme::getPath($path), true);
    }
    public function getSection() {
        return $this->section;
    }
    private function setSection($value) {
        $members = (array) FrontendModel::getModules();
        if (!in_array((string) $value, $members)) {
            logRejectedSection();
        }
        // ruleid: php.request-path-traversal
        $this->section = (string) $value;
    }
}

class AssetPathReassignedSelectorControls {
    public function __construct() {
        $this->setSection(SpoonFilter::getGetValue('section', null, ''));
        $view = new FrontendTemplate();
        if ($this->section == 'core') {
            $path = ASSET_ROOT . '/js/' . $this->getName();
        } else {
            $path = MODULES_PATH . '/' . $this->getSection() . '/js/' . $this->getName();
        }
        $view->display(FrontendTheme::getPath($path), true);
    }
    public function getSection() {
        return $this->section;
    }
    private function setSection($value) {

        $value = 'summary';
        // ok: php.request-path-traversal
        $this->section = (string) $value;
    }
}

class AssetPathReassignedPathControls {
    public function __construct() {
        $this->setSection(SpoonFilter::getGetValue('section', null, ''));
        $view = new FrontendTemplate();
        if ($this->section == 'core') {
            $path = ASSET_ROOT . '/js/' . $this->getName();
        } else {
            $path = MODULES_PATH . '/' . $this->getSection() . '/js/' . $this->getName();
        }
        $path = DEFAULT_ASSET;
        $view->display(FrontendTheme::getPath($path), true);
    }
    public function getSection() {
        return $this->section;
    }
    private function setSection($value) {

        // ok: php.request-path-traversal
        $this->section = (string) $value;
    }
}

class AssetPathAlreadyCheckedSelectorControls {
    public function __construct() {
        $this->setSection(SpoonFilter::getGetValue('section', allowedSections(), ''));
        $view = new FrontendTemplate();
        if ($this->section == 'core') {
            $path = ASSET_ROOT . '/js/' . $this->getName();
        } else {
            $path = MODULES_PATH . '/' . $this->getSection() . '/js/' . $this->getName();
        }
        $view->display(FrontendTheme::getPath($path), true);
    }
    public function getSection() {
        return $this->section;
    }
    private function setSection($value) {

        // ok: php.request-path-traversal
        $this->section = (string) $value;
    }
}

final class DeferredDocuments {
    private array $paths = [];
    private array $other = [];

    public function queue(string $name, ?string $path): void {
        if ($path !== null) {
            // ruleid: php.request-path-traversal
            $this->paths[$name] = $path;
        }
    }

    public function queueLocal(string $name, ?string $path): void {
        if ($path === null) {
            return;
        }
        if (!stream_is_local($path)) {
            throw new InvalidArgumentException('Expected a local file');
        }
        // ok: php.request-path-traversal
        $this->paths[$name] = $path;
    }

    public function record(string $name, ?string $label): void {
        // ok: php.request-path-traversal
        $this->other[$name] = $label;
    }

    private function load(): void {
        foreach ($this->paths as $name => $path) {
            $handle = fopen((string) $path, 'rb');
            if ($handle !== false) {
                fclose($handle);
            }
        }
    }
}

class LiveResources extends ResourceManager {
    public function __destruct() {
        $this->closeChildren();
    }

    public function closeChildren() {
        foreach (array_reverse($this->children) as $child) {
            if (!$child->isRunning()) {
                continue;
            }
            // ruleid: php.request-unsafe-deserialization
            $child->stop();
        }
        $this->children = [];
    }
}

class NonSerializableResources extends ResourceManager {
    public function __destruct() {
        $this->closeChildren();
    }

    public function closeChildren() {
        foreach (array_reverse($this->children) as $child) {
            if (!$child->isRunning()) {
                continue;
            }
            // ok: php.request-unsafe-deserialization
            $child->stop();
        }
        $this->children = [];
    }

    public function __unserialize(array $data): void {
        throw new LogicException("Live resources cannot be restored");
    }
}

function unresolvedAlias(array $item, string $kind, $validation) {
    $alias = \array_key_exists('name', $item) ? (string) $item['name'] : null;
    if (empty($alias) || is_numeric($alias)) {
        // ruleid: php.parameter-sql-text
        $validation->add(new InvalidArgumentException("Expected a name"), "name");
        return null;
    }
    switch ($kind) {
        case 'avg':
            return new AvgAggregation($alias, 'metric');
        default:
            return null;
    }
}

function validatedAlias(array $item, string $kind, $validation) {
    $alias = \array_key_exists('name', $item) ? (string) $item['name'] : null;
    if (empty($alias) || is_numeric($alias)) {
        // ok: php.parameter-sql-text
        $validation->add(new InvalidArgumentException("Expected a name"), "name");
        return null;
    }
    if (str_contains($alias, '?') || str_contains($alias, ':')) {
        return null;
    }
    switch ($kind) {
        case 'avg':
            return new AvgAggregation($alias, 'metric');
        default:
            return null;
    }
}
