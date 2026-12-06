const fs = require('fs');
const path = require('path');
const { exec, execFile } = require('child_process');
const yaml = require('js-yaml');

function readDoc(name) {
  // ruleid: js.sink-param-to-path
  return fs.readFileSync(path.join('/srv/docs', name));
}

function readSafe(name) {
  // ok: js.sink-param-to-path
  return fs.readFileSync(path.join('/srv/docs', path.basename(name)));
}

function run(tool) {
  // ruleid: js.sink-param-to-command
  exec('convert ' + tool);
}

function calc(expression) {
  // ruleid: js.sink-dynamic-code
  return eval(expression);
}

function later() {
  // ok: js.sink-dynamic-code
  setTimeout(() => tick(), 10);
}

function load(text) {
  // ruleid: js.sink-unsafe-deserialization
  return yaml.load(text);
}

function show(el, html) {
  // ruleid: js.sink-html-output
  el.innerHTML = html;
  // ok: js.sink-html-output
  el.innerHTML = '';
  // ruleid: lead.raw-html-output
  el.outerHTML = html;
}

function list(db, owner) {
  // ruleid: js.sink-sql-text
  return db.query(`SELECT * FROM items WHERE owner = ${owner}`);
}

function bound(db, owner) {
  // ok: js.sink-sql-text
  return db.query('SELECT * FROM items WHERE owner = ?', [owner]);
}

function agent(https) {
  // ruleid: js.sink-tls-verification-off
  return new https.Agent({ rejectUnauthorized: false });
}

function store(base, file) {
  // ruleid: lead.path-text-join
  return base + '/' + file;
}

function convert(input) {
  // ruleid: lead.command-text
  return execSync(`ffmpeg -i ${input} out.mp4`);
}

function assign(target, key, value) {
  // ruleid: lead.code-eval-text
  target[key] = value;
}

function unpack(entry, dest) {
  // ruleid: lead.archive-entry-name
  return path.join(dest, entry.fileName);
}

function revive(text) {
  // ruleid: lead.deserialize-call
  return serializer.deserialize(text);
}
