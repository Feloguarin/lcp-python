import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";
import { CliSubject } from "../../.tmp_conformance/package/dist/adapters/cli.js";
import { CORPUS_ROOT } from "../../.tmp_conformance/package/dist/corpus-root.js";
import { runCorpus } from "../../.tmp_conformance/package/dist/runner.js";
import { verifyCorpusSeal } from "../../.tmp_conformance/package/dist/seal.js";

const phaseArgIdx = process.argv.indexOf("--phase");
const phase = phaseArgIdx !== -1 ? process.argv[phaseArgIdx + 1] : undefined;
const requireZeroUnimpl = process.argv.includes("--require-zero-unimpl");

const pythonBin = process.env.PYTHON || resolve("../.venv/bin/python3");
const vectorsUrl = pathToFileURL(resolve("../.tmp_conformance/package/vectors") + "/");

const manifest = JSON.parse(
  readFileSync(new URL("conformance/corpus-manifest.json", vectorsUrl), "utf8"),
);
const seal = verifyCorpusSeal(
  {
    bytes: (rel) => readFileSync(new URL(rel, vectorsUrl)),
    text: (rel) => readFileSync(new URL(rel, vectorsUrl), "utf8"),
  },
  manifest.areas,
);

const authentic = seal.root === CORPUS_ROOT;
console.log(
  `corpus seal: sealed=${seal.sealed} authentic=${authentic} root=${seal.root}`,
);

const subject = new CliSubject(pythonBin, ["-m", "lcp_python.cli_subject"]);
const report = await runCorpus(subject, { vectors: vectorsUrl, ...(phase ? { phase } : {}) });

const unimplemented = report.failed.filter(
  (f) => typeof f.got === "string" && f.got.startsWith("unimplemented-class:"),
);
const realFailures = report.failed.filter(
  (f) => !(typeof f.got === "string" && f.got.startsWith("unimplemented-class:")),
);

console.log(
  `official CliSubject (${phase ?? "FULL"}): ${report.passed} passed, ${realFailures.length} failed, ${unimplemented.length} unimplemented, ${report.skipped.length} areas skipped`,
);
if (realFailures.length > 0) {
  console.log("First 10 real failures:");
  for (const f of realFailures.slice(0, 10)) {
    console.log(`  [${f.area}] ${f.case}: expected=${JSON.stringify(f.expected)} got=${JSON.stringify(f.got)}`);
  }
}

if (!seal.sealed || !authentic || realFailures.length > 0 || (requireZeroUnimpl && unimplemented.length > 0)) {
  process.exit(1);
}
