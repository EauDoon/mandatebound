/**
 * npm runs `prepare` for a Git install, which needs the compiled files, and for
 * a plain install in a checkout. An install without development dependencies has
 * no compiler, so it leaves the build to the caller. `npm pack` runs `prepare`
 * even with --ignore-scripts, so the flag is honoured here.
 */
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const compiler = fileURLToPath(new URL("../node_modules/typescript/bin/tsc", import.meta.url));
if (process.env.npm_config_ignore_scripts === "true") {
  // The caller asked for no scripts, and packs the dist/ it has already built.
} else if (existsSync(compiler)) {
  const result = spawnSync(process.execPath, [compiler, "-p", "tsconfig.json"], { cwd: root, stdio: "inherit" });
  process.exitCode = result.status ?? 1;
} else {
  process.stderr.write("prepare: TypeScript is not installed, so dist/ was not built. Install development dependencies and run npm run build.\n");
}
