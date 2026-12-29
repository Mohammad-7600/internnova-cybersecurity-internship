import assert from "node:assert/strict";
import test from "node:test";
import { analyze } from "./analyze.ts";
import { attacks } from "./attacks.ts";

test("each controlled attack trips only its expected rules", () => {
  for (const attack of attacks) {
    const result = analyze(attack.raw, [], []);
    assert.deepEqual(result.parseErrors, [], attack.id);
    const fired = result.alerts.map((alert) => alert.ruleId).sort();
    assert.deepEqual(fired, [...attack.expect].sort(), attack.id);
  }
});
