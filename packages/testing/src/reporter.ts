// ---------------------------------------------------------------------------
// Test result reporter (spec §20: automated tests)
// ---------------------------------------------------------------------------

export type TestStatus = "pass" | "fail" | "skip";

export interface TestResult {
  name: string;
  status: TestStatus;
  error?: string;
  durationMs: number;
}

export interface TestSuiteResult {
  suite: string;
  results: TestResult[];
  passed: number;
  failed: number;
  skipped: number;
  durationMs: number;
}

export interface TestReport {
  suites: TestSuiteResult[];
  total: number;
  passed: number;
  failed: number;
  skipped: number;
  durationMs: number;
}

export class TestReporter {
  private suites: TestSuiteResult[] = [];

  addSuite(suite: TestSuiteResult): void {
    this.suites.push(suite);
  }

  report(): TestReport {
    let total = 0, passed = 0, failed = 0, skipped = 0, durationMs = 0;
    for (const s of this.suites) {
      total += s.results.length;
      passed += s.passed;
      failed += s.failed;
      skipped += s.skipped;
      durationMs += s.durationMs;
    }
    return { suites: this.suites, total, passed, failed, skipped, durationMs };
  }

  print(report: TestReport): void {
    console.log(`\n=== MARK Test Report ===`);
    console.log(`Suites: ${report.suites.length}`);
    console.log(`Total:  ${report.total}  Passed: ${report.passed}  Failed: ${report.failed}  Skipped: ${report.skipped}`);
    console.log(`Duration: ${report.durationMs}ms\n`);
    for (const s of report.suites) {
      const ok = s.failed === 0 ? "PASS" : "FAIL";
      console.log(`  [${ok}] ${s.suite}  (${s.passed}/${s.results.length} passed, ${s.durationMs}ms)`);
      for (const r of s.results) {
        if (r.status === "fail") {
          console.log(`    ✗ ${r.name}: ${r.error}`);
        }
      }
    }
    console.log(`\n${report.failed === 0 ? "ALL TESTS PASSED" : report.failed + " TEST(S) FAILED"}\n`);
  }
}

export function assert(condition: boolean, message?: string): void {
  if (!condition) throw new Error(message ?? "assertion failed");
}

export function assertEqual(actual: unknown, expected: unknown, message: string): void {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(`${message}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
  }
}

export function assertThrows(fn: () => unknown, message: string): void {
  try {
    fn();
    throw new Error(`Expected throw: ${message}`);
  } catch (e) {
    // expected
  }
}

export async function assertThrowsAsync(fn: () => Promise<unknown>, message: string): Promise<void> {
  try {
    await fn();
    throw new Error(`Expected async throw: ${message}`);
  } catch (e) {
    // expected
  }
}

export const defaultReporter = new TestReporter();
