// ---------------------------------------------------------------------------
// Test harness: define a suite and run tests
// ---------------------------------------------------------------------------

import type { TestResult, TestStatus } from "./reporter.ts";

export interface TestCase {
  name: string;
  fn: () => unknown | Promise<unknown>;
}

export interface SuiteOptions {
  name: string;
  tests: TestCase[];
  beforeEach?: () => unknown | Promise<unknown>;
  afterEach?: () => unknown | Promise<unknown>;
}

export async function runSuite(options: SuiteOptions): Promise<{
  suite: string;
  results: TestResult[];
  passed: number;
  failed: number;
  skipped: number;
  durationMs: number;
}> {
  const results: TestResult[] = [];
  let passed = 0, failed = 0, skipped = 0;
  const start = Date.now();

  for (const tc of options.tests) {
    const tStart = Date.now();
    let status: TestStatus = "pass";
    let error: string | undefined;
    try {
      if (options.beforeEach) await options.beforeEach();
      const maybePromise = tc.fn();
      if (maybePromise && typeof (maybePromise as any).then === "function") {
        await maybePromise;
      }
      if (options.afterEach) await options.afterEach();
      passed++;
    } catch (e: any) {
      status = "fail";
      error = e instanceof Error ? e.message : String(e);
      failed++;
      try {
        if (options.afterEach) await options.afterEach();
      } catch { /* ignore */ }
    }
    results.push({ name: tc.name, status, error, durationMs: Date.now() - tStart });
  }

  return {
    suite: options.name,
    results,
    passed,
    failed,
    skipped,
    durationMs: Date.now() - start,
  };
}

export function test(name: string, fn: () => unknown | Promise<unknown>): TestCase {
  return { name, fn };
}

export function skip(name: string): TestCase {
  return { name, fn: async () => { /* skipped */ } };
}
