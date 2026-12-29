import assert from "node:assert/strict";
import test from "node:test";
import { analyze } from "./analyze.ts";
import { scenarios } from "./scenarios.ts";

function ids(raw: string): string[] {
  return analyze(raw, [], []).alerts.map((alert) => alert.ruleId).sort();
}

test("bastion night is one chained case", () => {
  const scenario = scenarios.find((item) => item.id === "bastion");
  assert.ok(scenario);
  const result = analyze(scenario.raw, [], []);
  assert.deepEqual(result.parseErrors, []);
  assert.deepEqual(ids(scenario.raw), [
    "AUTH-001",
    "AUTH-002",
    "AUTH-003",
    "AUTH-005",
    "END-001",
    "END-002",
    "END-003",
    "NET-002",
  ]);
  assert.equal(result.cases.length, 1);
  assert.ok(result.cases[0].eventIds.length > result.alerts.length);
});

test("storefront groups scan and web into one case", () => {
  const scenario = scenarios.find((item) => item.id === "storefront");
  assert.ok(scenario);
  const result = analyze(scenario.raw, [], []);
  assert.deepEqual(result.parseErrors, []);
  assert.deepEqual(ids(scenario.raw), ["NET-001", "WEB-001", "WEB-002", "WEB-003"]);
  assert.equal(result.cases.length, 1);
});

test("slow channel catches beacon and dns", () => {
  const scenario = scenarios.find((item) => item.id === "channel");
  assert.ok(scenario);
  const result = analyze(scenario.raw, [], []);
  assert.deepEqual(result.parseErrors, []);
  assert.deepEqual(ids(scenario.raw), ["DNS-001", "NET-002"]);
  assert.equal(result.cases.length, 1);
});

test("quiet monday stays quiet", () => {
  const scenario = scenarios.find((item) => item.id === "quiet");
  assert.ok(scenario);
  const result = analyze(scenario.raw, [], []);
  assert.deepEqual(result.parseErrors, []);
  assert.deepEqual(result.alerts, []);
  assert.deepEqual(result.cases, []);
});

test("off-hours privileged login is its own rule", () => {
  const raw = "Jan 12 02:10:00 ssh-gw sshd[9]: Accepted password for svc-backup from 10.4.0.8 port 22 ssh2";
  const result = analyze(raw, [], []);
  assert.deepEqual(result.parseErrors, []);
  assert.deepEqual(
    result.alerts.map((alert) => alert.ruleId),
    ["AUTH-004"],
  );
});
