// Creating or deleting a GitHub repository always asks a human, whatever the secret's own policy says.
import { test } from "node:test";
import assert from "node:assert/strict";
import { destructiveReason, repoCreationReason } from "../src/destructive";
import { approvalNeed } from "../src/policy";

const gh = "https://api.github.com";

test("every way to create a GitHub repository needs approval, as a write and not as destructive", async () => {
  const calls: [string, unknown][] = [
    ["/user/repos", { name: "x" }], ["/user/repos/", { name: "x" }], ["//user//repos", { name: "x" }], ["/user/%72epos", { name: "x" }],
    ["/orgs/acme/repos", { name: "x" }], ["/repos/a/b/generate", { name: "x" }], ["/repos/a/b/forks", undefined],
    ["/graphql", { query: "mutation { r: createRepository(input: {name: \"x\"}) { clientMutationId } }" }],
    ["/graphql", { query: "mutation { cloneTemplateRepository(input: {}) { clientMutationId } }" }],
  ];
  for (const [path, body] of calls) {
    const need = await approvalNeed({} as any, { method: "POST", url: gh + path, body, secret: "GITHUB_TOKEN" } as any);
    assert.match(need?.why ?? "", /creates a GitHub repository/, path);
    assert.equal(need?.destructive, false, path);
  }
});

test("deleting a repository needs approval", async () => {
  const need = await approvalNeed({} as any, { method: "DELETE", url: `${gh}/repos/a/b`, secret: "GITHUB_TOKEN" } as any);
  assert.equal(need?.destructive, true);
  assert.ok(destructiveReason("POST", { query: "mutation { deleteRepository(input: {}) { clientMutationId } }" }, `${gh}/graphql`));
});

test("other GitHub calls and other hosts are left alone", () => {
  assert.equal(repoCreationReason("GET", undefined, `${gh}/user/repos`), null);
  assert.equal(repoCreationReason("POST", { title: "x" }, `${gh}/repos/a/b/issues`), null);
  assert.equal(repoCreationReason("POST", { event_type: "x" }, `${gh}/repos/a/b/dispatches`), null);
  assert.equal(repoCreationReason("POST", { query: "mutation { createIssue(input: {title: \"createRepository\"}) { clientMutationId } }" }, `${gh}/graphql`), null);
  assert.equal(repoCreationReason("POST", {}, "https://api.example.com/user/repos"), null);
});
