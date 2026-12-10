// Contract violations: requests the server made to a fake of an outside
// service (the breached-password range API, an app's events_url, the alert
// webhook, a monitor's events endpoint, the SMTP server) that the real
// service would refuse. Each fake in harness.ts checks every request the way
// its real counterpart does, answers a violating one with that counterpart's
// error, and records it here; preload.ts fails the test that was running
// when any is left over, even if the server coped with the error.
//
// A test that makes the server send such a request on purpose says so first,
// with `expectViolation`.

export interface ContractViolation {
  /** The service the fake stands in for. */
  service: string;
  /** The request: `METHOD /path`, or an SMTP command. */
  request: string;
  /** What the real service would refuse it for. */
  problems: string[];
}

interface Expectation {
  service: string;
  problem: RegExp;
  met: boolean;
}

const violations: ContractViolation[] = [];
const expectations: Expectation[] = [];

/** Records a refused request. A fake calls this when its checks find problems. */
export function reportViolation(violation: ContractViolation): void {
  const expected = expectations.find((e) => e.service === violation.service && violation.problems.some((p) => e.problem.test(p)));
  if (expected) {
    expected.met = true;
    return;
  }
  violations.push(violation);
}

/**
 * Lets the current test's requests to `service` violate its contract in a
 * way matching `problem`, and fails the test if none does.
 */
export function expectViolation(service: string, problem: RegExp): void {
  expectations.push({ service, problem, met: false });
}

/** What is left at the end of a test: unexpected violations and unmet expectations. Clears both. */
export function settleContracts(): string[] {
  const left = [
    ...violations.map((v) => `${v.service} would refuse ${v.request}: ${v.problems.join("; ")}`),
    ...expectations.filter((e) => !e.met).map((e) => `no request to ${e.service} broke its contract as expected (${e.problem})`),
  ];
  violations.length = 0;
  expectations.length = 0;
  return left;
}
