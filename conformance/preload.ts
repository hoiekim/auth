// Loaded before every test file (bunfig.toml). Fails the test that was
// running for each answer that broke the header policy (header-policy.ts),
// even where the test caught the error the check threw.
import { afterEach } from "bun:test";
import { takeHeaderViolations } from "./header-policy";

afterEach(() => {
  const left = takeHeaderViolations();
  if (left.length > 0) throw new Error(left.join("\n\n"));
});
