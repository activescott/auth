import { describe, it, expect } from "vitest"
import { spawnSync } from "node:child_process"
import { createRequire } from "node:module"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"

// Vitest strips types without checking them, and the package's tsconfig
// excludes tests, so type-level rules are checked by compiling a fixture.
const COMPILE_TIMEOUT_MS = 60_000

describe("ProviderRoute", () => {
  it(
    "accepts rateLimitByIp only on action routes",
    () => {
      const fixture = fileURLToPath(
        new URL("./fixtures/provider-route-types.ts", import.meta.url),
      )
      const tsc = createRequire(import.meta.url).resolve(
        "typescript/package.json",
      )
      const result = spawnSync(
        process.execPath,
        [
          join(dirname(tsc), "bin", "tsc"),
          fixture,
          ...["--ignoreConfig", "--strict", "--noEmit", "--skipLibCheck"],
          ...["--target", "ES2022"],
          ...["--module", "NodeNext"],
          ...["--moduleResolution", "NodeNext"],
          ...["--types", "node"],
        ],
        { encoding: "utf8" },
      )
      const diagnostics = result.stdout.trim()

      expect(diagnostics).toEqual("")
    },
    COMPILE_TIMEOUT_MS,
  )
})
