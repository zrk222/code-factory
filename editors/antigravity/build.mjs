// Bundle the pane into one HTML file, because the host blocks external scripts.
import { createHash } from "node:crypto";
import { readdir, readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const here = (path) => new URL(path, import.meta.url);
const target = here("../../factoryline/antigravity_live.html");
const receipt = here("panel.sha256.json");
const sources = ["src/panel.html", "src/panel.js", "package-lock.json", "build.mjs"];

const digest = (text) =>
  createHash("sha256").update(text.replaceAll("\r\n", "\n")).digest("hex");

const { metafile, outputFiles } = await build({
  supported: { "template-literal": false },
  entryPoints: [fileURLToPath(here("src/panel.js"))],
  bundle: true,
  charset: "ascii",
  format: "esm",
  legalComments: "inline",
  metafile: true,
  minify: true,
  target: "es2022",
  write: false,
});

// The bundle carries other projects' code, so it must carry their licences.
const packages = new Set(
  Object.values(metafile.outputs)
    .flatMap((output) => Object.entries(output.inputs))
    .filter(([, use]) => use.bytesInOutput > 0)
    .map(([path]) => path.match(/node_modules\/((?:@[^/]+\/)?[^/]+)/)?.[1])
    .filter(Boolean),
);
const notices = [];
for (const name of [...packages].sort()) {
  const folder = here(`node_modules/${name}/`);
  const file = (await readdir(folder)).find((entry) => /^licen[cs]e/i.test(entry));
  const { version, license } = JSON.parse(await readFile(new URL("package.json", folder), "utf8"));
  const text = file ? await readFile(new URL(file, folder), "utf8") : `License: ${license}`;
  notices.push(`${name} ${version}\n${text.replaceAll("\r\n", "\n").trim()}`);
}
const legal = notices.join("\n\n").replaceAll("-->", "-- >").replace(/[ \t]+$/gm, "");
const script = outputFiles[0].text.replaceAll("</script", "<\\/script").trim();
const page = (await readFile(here("src/panel.html"), "utf8")).replaceAll("\r\n", "\n");
const html = page
  .replace("<script>/*__BUNDLE__*/", () => `<script type="module">${script}`)
  .replace("</body>", () => `<!-- Third-party notices\n\n${legal}\n-->\n</body>`);

const inputs = {};
for (const name of sources) inputs[name] = digest(await readFile(here(name), "utf8"));
const expected = `${JSON.stringify({ inputs, output: digest(html) }, null, 2)}\n`;

if (process.argv.includes("--check")) {
  const current = digest(await readFile(target, "utf8"));
  if (current !== digest(html) || digest(await readFile(receipt, "utf8")) !== digest(expected)) {
    console.error("The committed pane is out of date. Run npm run build.");
    process.exit(1);
  }
  console.log("The committed pane matches its source.");
} else {
  await writeFile(target, html);
  await writeFile(receipt, expected);
  console.log(`Wrote ${html.length} bytes.`);
}
