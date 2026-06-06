import { execFileSync } from "node:child_process";
import process from "node:process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.dirname(here);
const sample = path.join(here, "sample.txt");
const env = { ...process.env, PYTHONPATH: path.join(repoRoot, "src") };
const artifact = execFileSync(
  "python",
  ["-m", "nsigii_ltf.cli", "wrap", sample],
  { encoding: "utf8", env }
).trim();
const inspectJson = execFileSync(
  "python",
  ["-m", "nsigii_ltf.cli", "inspect", artifact],
  { encoding: "utf8", env }
);
console.log(inspectJson);
