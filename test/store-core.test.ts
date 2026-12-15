import { test } from "node:test";
import assert from "node:assert/strict";
import { StoreCore, type RawStorage } from "../src/store-core";

function raw(): RawStorage {
  const m = new Map<string, unknown>();
  return {
    get: async <T>(k: string) => m.get(k) as T | undefined,
    put: async (k, v) => { m.set(k, v); },
    delete: async (k) => m.delete(k),
    list: async <T>() => new Map([...m] as [string, T][]),
  };
}

test("waitChange returns as soon as the key is written", async () => {
  const s = new StoreCore(raw());
  await s.put("k", "a", 60);
  const started = Date.now();
  setTimeout(() => void s.put("k", "b", 60), 50);
  assert.equal(await s.waitChange("k", "a", 5000), "b");
  assert.ok(Date.now() - started < 1000);
});

test("waitChange returns the unchanged value after the timeout", async () => {
  const s = new StoreCore(raw());
  await s.put("k", "a", 60);
  assert.equal(await s.waitChange("k", "a", 100), "a");
});

test("waitChange wakes on delete and returns at once if already different", async () => {
  const s = new StoreCore(raw());
  await s.put("k", "a", 60);
  assert.equal(await s.waitChange("k", "x", 5000), "a");
  setTimeout(() => void s.delete("k"), 20);
  assert.equal(await s.waitChange("k", "a", 5000), null);
});

test("swap writes only when the value is unchanged", async () => {
  const s = new StoreCore(raw());
  await s.put("k", "a", 60);
  assert.equal(await s.swap("k", "b", "c", 60), false);
  assert.equal(await s.get("k"), "a");
  assert.equal(await s.swap("k", "a", "c", 60), true);
  assert.equal(await s.get("k"), "c");
});
