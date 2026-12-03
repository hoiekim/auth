// Loaded before every test file (bunfig.toml). Fails the test that was
// running for each answer that broke the header policy (header-policy.ts),
// even where the test caught the error the check threw, and for each request
// a fake would refuse that the test did not expect (contract.ts), even where
// the server coped with the refusal.
import { afterEach } from "bun:test";
import { settleContracts } from "./contract";
import { takeHeaderViolations } from "./header-policy";

afterEach(() => {
  const left = [...takeHeaderViolations(), ...settleContracts()];
  if (left.length > 0) throw new Error(left.join("\n\n"));
});
