// Exercise the installed factory executable outside the source checkout.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { pathToFileURL } from "node:url";

function compiledProject(extension) {
  return {
    source: [`shipping.${extension}`, "int shipping_free(int total) { return total >= 50; }\n"],
    test: [`shipping_test.${extension}`, "int shipping_free(int);\nint test_free(void) { return shipping_free(50) ? 0 : 1; }\n"],
    name: "test_free",
  };
}

function nodeProject(extension) {
  const common = extension.startsWith("c");
  const source = `shipping.${extension}`;
  const typed = extension.endsWith("ts") ? ": number" : "";
  const load = common ? `const { free } = require('./${source}');` : `import { free } from './${source}';`;
  return {
    source: [source, `${common ? "" : "export "}function free(total${typed}) { return total >= 50; }\n${common ? "module.exports = { free };\n" : ""}`],
    test: [`shipping.test.${extension}`, `${load}\nif (!free(50)) throw new Error("expected free shipping");\n`],
    extra: { "package.json": JSON.stringify({ type: common ? "commonjs" : "module" }) },
    name: "free", node: true,
  };
}

const projects = {
  c: compiledProject("c"),
  cpp: compiledProject("cpp"),
  ...Object.fromEntries(["js", "mjs", "cjs", "ts", "mts", "cts"].map(ext => [ext, nodeProject(ext)])),
  rust: {
    source: ["src/lib.rs", "pub fn free(total: i32) -> bool { total >= 50 }\n"],
    test: ["tests/shipping.rs", "#[test]\nfn test_free() {\n    assert!(shipping::free(50));\n}\n"],
    name: "test_free",
    extra: {
      "Cargo.toml": '[package]\nname = "shipping"\nversion = "0.1.0"\nedition = "2021"\n',
      "Cargo.lock": 'version = 3\n\n[[package]]\nname = "shipping"\nversion = "0.1.0"\n',
    },
  },
  swift: {
    source: ["Sources/Shipping/Shipping.swift", "public func free(_ total: Int) -> Bool { total >= 50 }\n"],
    test: ["Tests/ShippingTests/ShippingTests.swift", "import XCTest\nimport Shipping\nfinal class ShippingTests: XCTestCase {\n    func testFree() { XCTAssertTrue(free(50)) }\n}\n"],
    name: "testFree",
    extra: {"Package.swift": '// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: "Shipping", targets: [.target(name: "Shipping"), .testTarget(name: "ShippingTests", dependencies: ["Shipping"])])\n'},
  },
  ruby: {
    source: ["shipping.rb", "def free(total)\n  total >= 50\nend\n"],
    test: ["shipping_test.rb", 'require_relative "shipping"\nrequire "minitest/autorun"\nclass ShippingTest < Minitest::Test\n  def test_free\n    assert free(50)\n  end\nend\n'],
    name: "test_free",
  },
  go: {
    source: ["shipping.go", "package shipping\nfunc Free(total int) bool { return total >= 50 }\n"],
    test: ["shipping_test.go", 'package shipping\nimport "testing"\nfunc TestFree(t *testing.T) {\n if !Free(50) { t.Error("excluded threshold") }\n}\n'],
    name: "TestFree",
    extra: {"go.mod": "module example.test/shipping\n\ngo 1.20\n"},
  },
  php: {
    source: ["shipping.php", "<?php\nfunction shippingFree(int $total): bool { return $total >= 50; }\n"],
    test: ["ShippingTest.php", "<?php\nrequire_once __DIR__.'/shipping.php';\nfinal class ShippingTest extends PHPUnit\\Framework\\TestCase {\n public function testFree(): void { self::assertTrue(shippingFree(50)); }\n}\n"],
    name: "testFree",
  },
  java: {
    source: ["src/main/java/Shipping.java", "public class Shipping { public static boolean free(int total) { return total >= 50; } }\n"],
    test: ["src/test/java/ShippingTest.java", "import org.junit.Test;\nimport static org.junit.Assert.assertTrue;\npublic class ShippingTest { @Test public void testFree() { assertTrue(Shipping.free(50)); } }\n"],
    name: "testFree",
    extra: {"pom.xml": '<project><modelVersion>4.0.0</modelVersion><groupId>example.test</groupId><artifactId>shipping</artifactId><version>1</version><properties><maven.compiler.source>8</maven.compiler.source><maven.compiler.target>8</maven.compiler.target></properties><dependencies><dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.13.2</version><scope>test</scope></dependency></dependencies><build><plugins><plugin><groupId>org.apache.maven.plugins</groupId><artifactId>maven-surefire-plugin</artifactId><version>3.5.2</version></plugin></plugins></build></project>'},
  },
  kotlin: {
    source: ["src/main/kotlin/Shipping.kt", "fun free(total: Int): Boolean = total >= 50\n"],
    test: ["src/test/kotlin/ShippingTest.kt", 'import org.junit.Assert.assertTrue\nimport org.junit.Test\nclass ShippingTest { @Test fun testFree() { assertTrue(free(50)) } }\n'],
    name: "testFree",
    extra: {
      "pom.xml": '<project><modelVersion>4.0.0</modelVersion><groupId>example.test</groupId><artifactId>shipping</artifactId><version>1</version>' +
        '<properties><kotlin.version>2.2.21</kotlin.version></properties><dependencies>' +
        '<dependency><groupId>org.jetbrains.kotlin</groupId><artifactId>kotlin-stdlib</artifactId><version>${kotlin.version}</version></dependency>' +
        '<dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.13.2</version><scope>test</scope></dependency></dependencies>' +
        '<build><sourceDirectory>src/main/kotlin</sourceDirectory><testSourceDirectory>src/test/kotlin</testSourceDirectory><plugins>' +
        '<plugin><groupId>org.jetbrains.kotlin</groupId><artifactId>kotlin-maven-plugin</artifactId><version>${kotlin.version}</version>' +
        '<executions><execution><id>compile</id><phase>compile</phase><goals><goal>compile</goal></goals></execution>' +
        '<execution><id>test-compile</id><phase>test-compile</phase><goals><goal>test-compile</goal></goals></execution></executions></plugin>' +
        '<plugin><groupId>org.apache.maven.plugins</groupId><artifactId>maven-surefire-plugin</artifactId><version>3.5.2</version></plugin>' +
        '</plugins></build></project>',
    },
  },
};

function run(cwd, executable, args, expected = 0, timeout = 300000) {
  const result = spawnSync(executable, args, { cwd, encoding: "utf8", timeout });
  if (result.error) throw result.error;
  assert.equal(result.status, expected, result.stderr + result.stdout);
  return result.stdout;
}

function write(root, name, contents) {
  mkdirSync(dirname(join(root, name)), { recursive: true });
  writeFileSync(join(root, name), contents);
}

const mavenTransferFailure = /Could not transfer artifact[\s\S]*?status code:\s*(429|502|503|504)\b/i;
const mavenWarmupDelays = [0, 5_000, 15_000];

export async function warmMaven(root, execute = run, pause = delay) {
  const build = ["--batch-mode", "--no-transfer-progress", "-Dkotlin.compiler.daemon=false", "test"];
  const [executable, args] = process.platform === "win32"
    ? ["cmd.exe", ["/d", "/c", "mvn " + build.join(" ")]]
    : ["mvn", build];
  for (const [attempt, wait] of mavenWarmupDelays.entries()) {
    if (wait) await pause(wait);
    try {
      execute(root, executable, args);
      return;
    } catch (error) {
      if (attempt === mavenWarmupDelays.length - 1 || !mavenTransferFailure.test(error.message)) throw error;
      console.error("Maven dependency transfer failed temporarily; retrying the fixture warmup.");
    }
  }
}

async function qualify(language) {
  const project = projects[language];
  assert.ok(Object.hasOwn(projects, language), `unknown fixture: ${language}`);
  const root = mkdtempSync(join(tmpdir(), "cf-native-project-"));
  try {
    const [source, original] = project.source;
    const [test, assertion] = project.test;
    for (const [name, data] of Object.entries(project.extra ?? {})) write(root, name, data);
    write(root, source, original);
    write(root, test, assertion);
    write(root, "review.json", JSON.stringify(project.node ? {
      schema: "forgeline.typescript_mutants.v1",
      mutants: [{name: project.name, path: source, replace_regex: "total >= 50",
        replacement: "total > 50", command: `node --test ${test}`}],
    } : {
      schema: "factory.native-mutant.v1", language, source_path: source, test_path: test,
      test_name: project.name, original: "total >= 50", replacement: "total > 50", timeout_s: 120,
    }));
    run(root, "git", ["init", "-q"]);
    run(root, "git", ["add", "."]);
    // Resolve dependencies on this owned fixture before CF's offline Maven trials.
    if (language === "java" || language === "kotlin") {
      await warmMaven(root);
    }
    const receipts = new Set();
    for (const [expected, exitCode, testBody] of [
      ["CAUGHT", 0, assertion],
      ["MISSED", 1, assertion.replace("(50)", "(51)")],
    ]) {
      write(root, test, testBody);
      const result = JSON.parse(run(root, "factory", [
        "first-proof", project.node ? "--typescript-manifest" : "--native-manifest", "review.json", "--json",
      ], exitCode, language === "kotlin" ? 600000 : 300000));
      assert.equal(result.status, expected);
      assert.equal(result.source_path, source);
      if (project.node) {
        assert.equal(result.schema, "factory.first-proof.typescript.v1");
      } else {
        assert.equal(result.language, language);
        assert.equal(result.test_path, test);
        assert.deepEqual(result.phases.map(row => [row.phase, row.observation]), [
          ["baseline", "passed"], ["mutant", expected === "CAUGHT" ? "assertion" : "passed"], ["recheck", "passed"],
        ]);
      }
      assert.match(result.receipt_sha256, /^[a-f0-9]{64}$/);
      assert.ok(!receipts.has(result.receipt_sha256), "both controls used the same receipt");
      receipts.add(result.receipt_sha256);
      assert.equal(readFileSync(join(root, source), "utf8"), original);
      assert.equal(readFileSync(join(root, test), "utf8"), testBody);
      const reportDirectory = process.env.CF_NATIVE_TEST_REPORTS;
      const receipt = readFileSync(result.receipt_path, "utf8");
      const { receipt_path: receiptPath, ...sealed } = result;
      assert.ok(receiptPath);
      assert.deepEqual(JSON.parse(receipt), sealed);
      if (reportDirectory) {
        write(reportDirectory, `${language}-${expected.toLowerCase()}.json`, receipt);
      }
      console.log(JSON.stringify({ language, expected, receipt: result.receipt_sha256 }));
    }
  } finally {
    rmSync(root, {recursive: true, force: true});
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const args = process.argv.slice(2);
  if (args.length === 1 && args[0] === "--list") {
    console.log(JSON.stringify(Object.keys(projects)));
    process.exit(0);
  }
  const languages = args.length === 1 && args[0] === "--all" ? Object.keys(projects) : args;
  assert.ok(languages.length, "select at least one native language");
  assert.equal(new Set(languages).size, languages.length, "duplicate proof fixture");
  for (const language of languages) {
    try {
      await qualify(language);
    } catch (error) {
      console.error(language, error.message);
      process.exitCode = 1;
    }
  }
}
