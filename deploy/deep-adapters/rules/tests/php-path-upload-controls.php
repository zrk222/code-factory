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
