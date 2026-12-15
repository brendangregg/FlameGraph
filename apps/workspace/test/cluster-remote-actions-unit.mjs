// Unit tests for Remote management phases 2-3 cluster action requests and review sheet:
// 1. Request shapes for /api/remote/action/{plan,run} across cluster verbs and bootstrap options.
// 2. RemoteActionSheet polish: warnings before typed guard, single guard instruction,
//    and partial / unknown rolling restart node summaries (including HTTP 500 progress lookup).
// (Topology-level gating for Galera, PXC, InnoDB Cluster, Group Replication and ClusterSet
// lives in test/connections-remote-actions-unit.mjs and test/topology-membership-unit.mjs.)
// Run from apps/workspace:
//   node test/cluster-remote-actions-unit.mjs
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import vm from "node:vm";
import ts from "typescript";
import { transformWithEsbuild } from "vite";

const remoteApiSrc = await fs.readFile(new URL("../src/remoteApi.ts", import.meta.url), "utf8");
const clusterApiSrc = await fs.readFile(new URL("../src/clusterApi.ts", import.meta.url), "utf8");
const sheetSrc = await fs.readFile(new URL("../src/RemoteActionSheet.tsx", import.meta.url), "utf8");

class ApiError extends Error {
  constructor(message, status, data = {}) {
    super(message);
    this.status = status;
    this.code = typeof data.code === "string" ? data.code : "";
    this.data = data;
  }
}

function compileModule(source, filename, mocks) {
  const { outputText } = ts.transpileModule(source, {
    compilerOptions: {
      target: ts.ScriptTarget.ES2020,
      module: ts.ModuleKind.CommonJS,
      jsx: ts.JsxEmit.React,
    },
    fileName: filename,
  });
  const mod = { exports: {} };
  const fn = new Function(
    "exports",
    "require",
    "module",
    "window",
    "document",
    outputText,
  );
  const customRequire = (id) => {
    if (id in mocks) return mocks[id];
    throw new Error(`Unexpected require(${id}) in ${filename}`);
  };
  fn(mod.exports, customRequire, mod, mocks.__window || {}, mocks.__document || {});
  return mod.exports;
}

const apiCalls = [];
const mockApi = {
  ApiError,
  api: async (path, body) => {
    apiCalls.push({ path, body });
    return { ok: true };
  },
  revokeReview: () => {},
  sameConnection: (a, b) => Boolean(a && b && a.host === b.host && a.port === b.port),
  connectionText: () => "",
  hostPort: (h, p) => `${h}:${p || 3306}`,
  isPrimaryConnection: () => false,
  profileHostPort: () => "",
};

const remoteApiMod = compileModule(remoteApiSrc, "remoteApi.ts", {
  "./api": mockApi,
});

const sheetHelpers = compileModule(sheetSrc, "RemoteActionSheet.tsx", {
  react: {
    useEffect: () => {},
    useId: () => "id-1",
    useRef: (v) => ({ current: v }),
    useState: (v) => [typeof v === "function" ? v() : v, () => {}],
  },
  "react-dom": { createPortal: (n) => n },
  "./api": mockApi,
  "./remoteApi": remoteApiMod,
  "./Commands": { Commands: "Commands" },
  "./Connections": {
    ConnectionTypeBand: "ConnectionTypeBand",
    TYPE_LABEL: { production: "Production", development: "Development" },
  },
  "./kit": {
    Checkbox: "Checkbox",
    Disclosure: "Disclosure",
    Fields: "Fields",
    StatusPill: "StatusPill",
    useFocusScope: () => {},
  },
  "./service.css": {},
});

const groupConn = {
  profile_id: "g-1",
  name: "galera-1",
  group_name: "galera-prod",
  read_only: false,
};

// ---- 1. Request shapes and RemoteActionSheet polish -----------------------

const rollingPlan = {
  schema: "remote-action-plan-1.0",
  action: "galera_rolling_restart",
  label: "Rolling restart Galera cluster",
  profile_id: "g-1",
  profile_name: "galera-1",
  ssh_connection_id: "ssh-1",
  ssh_target: "ops@10.0.0.1:22",
  host_key_fingerprint: "SHA256:g1",
  unit: "mariadb.service",
  sudo: { ok: true, matched_command: "sudo -n -- systemctl restart mariadb.service", line: "ops ALL=(root) NOPASSWD: /usr/bin/systemctl restart mariadb.service" },
  proof: { mode: "live", status: "proved", detail: "Matched live node identity." },
  commands: [
    { profile_id: "g-1", profile_name: "galera-1", unit: "mariadb.service", argv: ["sudo", "-n", "--", "systemctl", "restart", "mariadb.service"], command: "sudo -n -- systemctl restart mariadb.service" },
    { profile_id: "g-2", profile_name: "galera-2", unit: "mariadb.service", argv: ["sudo", "-n", "--", "systemctl", "restart", "mariadb.service"], command: "sudo -n -- systemctl restart mariadb.service" },
    { profile_id: "g-3", profile_name: "galera-3", unit: "mariadb.service", argv: ["sudo", "-n", "--", "systemctl", "restart", "mariadb.service"], command: "sudo -n -- systemctl restart mariadb.service" },
  ],
  cluster_impact: {
    kind: "galera",
    action: "galera_rolling_restart",
    quorum_before: true,
    quorum_after: true,
    nodes: [
      { profile_id: "g-1", profile_name: "galera-1", unit: "mariadb.service", ssh_target: "ops@10.0.0.1:22", host_key_fingerprint: "SHA256:g1" },
      { profile_id: "g-2", profile_name: "galera-2", unit: "mariadb.service", ssh_target: "ops@10.0.0.2:22", host_key_fingerprint: "SHA256:g2" },
      { profile_id: "g-3", profile_name: "galera-3", unit: "mariadb.service", ssh_target: "ops@10.0.0.3:22", host_key_fingerprint: "SHA256:g3" },
    ],
  },
  typed_guard: "galera-prod",
  review_token: "tok-rolling-1",
  progress_id: "c".repeat(32),
  warnings: ["Wait for each node to return to Synced before moving on."],
  policy: { kind: "production", requires_typed_confirmation: true, text: "Type the connection name to confirm." },
};

// 3a. Helper checks: duplicate guard detection and rolling summary.
assert.equal(sheetHelpers.isDuplicateTypedGuardPolicyText("Type the connection name to confirm.", "galera-prod"), true);
assert.equal(sheetHelpers.isDuplicateTypedGuardPolicyText("Type galera-prod to confirm.", "galera-prod"), true);
assert.equal(sheetHelpers.isDuplicateTypedGuardPolicyText("Production change. Confirm every step.", "galera-prod"), false);
assert.equal(sheetHelpers.isDuplicateTypedGuardPolicyText("Type the connection name to confirm.", null), false);

assert.equal(sheetHelpers.canConfirmRemoteAction({ plan: rollingPlan, typed: "galera-1", ackChecked: false, running: false }), false);
assert.equal(sheetHelpers.canConfirmRemoteAction({ plan: rollingPlan, typed: "galera-prod", ackChecked: false, running: false }), true);
assert.equal(sheetHelpers.canConfirmRemoteAction({ plan: { ...rollingPlan, typed_guard: null }, typed: "", ackChecked: false, running: false }), true);

{
  const partialResult = {
    schema: "remote-action-result-1.0",
    action: "galera_rolling_restart",
    status: "partial",
    outcome: "partial",
    message: "galera-2 failed to rejoin Primary; stopped before galera-3.",
    audit_id: 77,
    progress_id: "c".repeat(32),
    steps: [
      { profile_id: "g-1", unit: "mariadb.service", command: "sudo -n -- systemctl restart mariadb.service", exit_code: 0, outcome: "ok", output: "", truncated: false, reason: null, verification: { state: "verified", detail: "Primary Synced", cluster_status: "Primary", local_state: 4 } },
      { profile_id: "g-2", unit: "mariadb.service", command: "sudo -n -- systemctl restart mariadb.service", exit_code: 1, outcome: "error", output: "", truncated: false, reason: "systemctl exited 1", verification: null },
      { profile_id: "g-3", unit: "mariadb.service", command: "sudo -n -- systemctl restart mariadb.service", exit_code: null, outcome: "not_sent", output: "", truncated: false, reason: "Stopped after galera-2 failed.", verification: null },
    ],
    after_report: null,
  };
  const summary = sheetHelpers.summarizeRollingResult(rollingPlan, partialResult);
  assert.deepEqual(summary.ranNodes.map((n) => n.profile_name), ["galera-1", "galera-2"]);
  assert.deepEqual(summary.unknownNodes.map((n) => n.profile_name), []);
  assert.deepEqual(summary.notSentNodes.map((n) => n.profile_name), ["galera-3"]);
  assert.match(summary.ranNodes[1].statusLabel, /failed \(exit 1\)/);
  assert.match(summary.notSentNodes[0].reason, /Stopped after galera-2 failed/);
}

// 3b. Request shapes across all cluster host action verbs + bootstrap options.
{
  apiCalls.length = 0;
  for (const [profileId, action] of [
    ["g-2", "galera_rejoin"],
    ["g-1", "galera_rolling_restart"],
    ["g-1", "galera_bootstrap"],
    ["ic-2", "ic_restart_member"],
    ["g-1", "service_restart"],
    ["g-1", "service_stop"],
  ]) {
    await remoteApiMod.remoteActionPlan({ connection: groupConn, profile_id: profileId, action, options: {} });
    assert.equal(apiCalls.at(-1).path, "remote/action/plan");
    assert.equal(apiCalls.at(-1).body.profile_id, profileId);
    assert.equal(apiCalls.at(-1).body.action, action);
    assert.deepEqual(apiCalls.at(-1).body.options, {});
  }
  await remoteApiMod.remoteActionRun({
    connection: groupConn,
    plan: { ...rollingPlan, action: "galera_bootstrap" },
    review_token: "tok-boot-1",
    typed: "galera-prod",
    progress_id: "d".repeat(32),
    options: { ack: "no_separate_bootstrap" },
  });
  assert.equal(apiCalls.at(-1).path, "remote/action/run");
  assert.deepEqual(apiCalls.at(-1).body.options, { ack: "no_separate_bootstrap" });
}

// 3c. Mount RemoteActionSheet to verify:
//     - warnings appear before typed guard and duplicate policy.text is suppressed,
//     - non-duplicate policy.text still renders before typed guard,
//     - HTTP 500 RunOutcomeUnknown on rolling restart fetches live/action/progress and summarizes nodes.
async function mountSheet({ plan, conn = { profile_id: "g-1", name: "galera-1", host: "10.0.0.1", port: 3306, user: "ops", type: "production", group_name: "galera-prod", read_only: false }, runImpl, progressImpl }) {
  const posted = [];
  const doneResults = [];
  const jsxSource = (
    await transformWithEsbuild(sheetSrc, "RemoteActionSheet.tsx", {
      loader: "tsx",
      format: "cjs",
      target: "es2020",
      jsx: "transform",
      jsxFactory: "jsx",
      jsxFragment: "Fragment",
      tsconfigRaw: { compilerOptions: { jsx: "react" } },
    })
  ).code;

  const slots = [];
  const effects = [];
  let cursor = 0;
  const ctx = {
    module: { exports: {} },
    exports: {},
    window: {
      setInterval: () => 1,
      clearInterval: () => {},
      setTimeout: () => 1,
      dispatchEvent: () => {},
      CustomEvent: function CustomEvent(type, init) {
        this.type = type;
        this.detail = init?.detail;
      },
    },
    document: { body: "body" },
    Date,
    jsx: (type, props, ...children) => ({ type, props: { ...props, children } }),
    Fragment: "fragment",
    require(id) {
      if (id === "react") {
        return {
          useState(initial) {
            const i = cursor++;
            if (!(i in slots)) slots[i] = typeof initial === "function" ? initial() : initial;
            return [slots[i], (val) => { slots[i] = typeof val === "function" ? val(slots[i]) : val; }];
          },
          useRef(initial) {
            const i = cursor++;
            if (!(i in slots)) slots[i] = { current: initial };
            return slots[i];
          },
          useId() {
            const i = cursor++;
            if (!(i in slots)) slots[i] = `uid-${i}`;
            return slots[i];
          },
          useEffect(effect, deps) {
            const i = cursor++;
            const prev = slots[i];
            const changed = !prev || !deps || deps.some((v, idx) => v !== prev.deps[idx]);
            if (changed) {
              slots[i] = { deps: deps || [], cleanup: prev?.cleanup };
              effects.push(() => {
                prev?.cleanup?.();
                slots[i].cleanup = effect();
              });
            }
          },
        };
      }
      if (id === "react-dom") return { createPortal: (n) => n };
      if (id === "./api") {
        return {
          ApiError,
          api: async (path, body) => {
            posted.push({ path, body });
            if (path === "remote/action/run") return runImpl(body);
            if (path === "live/action/progress") return progressImpl ? progressImpl(body) : { found: false };
            return {};
          },
          revokeReview: () => {},
        };
      }
      if (id === "./remoteApi") {
        return compileModule(remoteApiSrc, "remoteApi.ts", {
          "./api": {
            ApiError,
            api: async (path, body) => {
              posted.push({ path, body });
              if (path === "remote/action/run") return runImpl(body);
              if (path === "live/action/progress") return progressImpl ? progressImpl(body) : { found: false };
              return {};
            },
          },
        });
      }
      if (id === "./Commands") return { Commands: "Commands" };
      if (id === "./Connections") {
        return {
          ConnectionTypeBand: "ConnectionTypeBand",
          TYPE_LABEL: { production: "Production", development: "Development" },
        };
      }
      if (id === "./kit") {
        return { Checkbox: "Checkbox", Disclosure: "Disclosure", Fields: "Fields", StatusPill: "StatusPill", useFocusScope: () => {} };
      }
      if (id === "./service.css") return {};
      throw new Error(`Unexpected require(${id})`);
    },
  };
  vm.runInNewContext(jsxSource, ctx);
  const Component = ctx.module.exports.RemoteActionSheet;
  function render(overridePlan = plan, blocked = "") {
    cursor = 0;
    const tree = Component({
      plan: overridePlan,
      connection: conn,
      blocked,
      onDone: (r) => doneResults.push(r),
      onClose: () => {},
    });
    while (effects.length) effects.shift()();
    return tree;
  }
  function unmount() {
    for (const slot of slots) {
      if (slot && typeof slot.cleanup === "function") slot.cleanup();
    }
  }
  function findAll(node, pred, out = []) {
    if (!node || typeof node !== "object") return out;
    if (Array.isArray(node)) {
      for (const item of node) findAll(item, pred, out);
      return out;
    }
    if (pred(node)) out.push(node);
    if (node.props?.children) findAll(node.props.children, pred, out);
    return out;
  }
  function textOf(node) {
    if (node === null || node === undefined || typeof node === "boolean") return "";
    if (typeof node === "string" || typeof node === "number") return String(node);
    if (Array.isArray(node)) return node.map(textOf).join(" ");
    if (typeof node === "object" && node.props) {
      const parts = [];
      if (node.props.label) parts.push(String(node.props.label));
      if (Array.isArray(node.props.rows)) {
        for (const r of node.props.rows) {
          if (Array.isArray(r)) parts.push(r.map(textOf).join(" "));
        }
      }
      if (node.props.children) parts.push(textOf(node.props.children));
      return parts.join(" ");
    }
    return "";
  }
  return { render, unmount, findAll, textOf, posted, doneResults };
}

{
  const h = await mountSheet({
    plan: rollingPlan,
    runImpl: async () => {
      throw new ApiError("Connection closed while restarting galera-2", 500, {
        status: "unknown",
        outcome: "unknown",
        audit_id: 88,
        progress_id: "c".repeat(32),
      });
    },
    progressImpl: async () => ({
      found: true,
      phase: "finished",
      states: ["done", "unknown", "not_sent"],
      outcome: "unknown",
    }),
  });
  let tree = h.render(rollingPlan, "Blocked check stays above typed guard.");
  const norm = (s) => s.replace(/\s+/g, " ").trim();
  const txt = norm(h.textOf(tree));
  assert.equal(txt.includes("Type the connection name to confirm."), false, "duplicate policy.text is suppressed");
  assert.match(txt, /Type galera-prod to confirm/);
  const warnPos = txt.indexOf("Wait for each node to return to Synced");
  const blockedPos = txt.indexOf("Blocked check stays above typed guard.");
  const guardPos = txt.indexOf("Type galera-prod to confirm");
  assert.ok(blockedPos >= 0 && warnPos > blockedPos && guardPos > warnPos, "blocked -> warnings -> typed guard ordering");

  // Non-duplicate policy.text is kept before typed guard.
  const customPolicyPlan = {
    ...rollingPlan,
    policy: { kind: "production", requires_typed_confirmation: true, text: "Cluster maintenance window required." },
  };
  const txtCustom = norm(h.textOf(h.render(customPolicyPlan)));
  assert.ok(
    txtCustom.indexOf("Wait for each node to return to Synced") < txtCustom.indexOf("Cluster maintenance window required.") &&
      txtCustom.indexOf("Cluster maintenance window required.") < txtCustom.indexOf("Type galera-prod to confirm"),
    "warnings -> non-duplicate policy -> typed guard",
  );

  // Confirm with topology name "galera-prod" and handle HTTP 500 RunOutcomeUnknown + progress states.
  tree = h.render(rollingPlan);
  h.findAll(tree, (n) => n.type === "input")[0].props.onChange({ target: { value: "galera-prod" } });
  tree = h.render(rollingPlan);
  const confirmBtn = h.findAll(tree, (n) => n.type === "button" && h.textOf(n).includes("Rolling restart"))[0];
  assert.equal(confirmBtn.props.disabled, false);
  confirmBtn.props.onClick();
  await new Promise(setImmediate);
  await new Promise(setImmediate);
  tree = h.render(rollingPlan);

  assert.equal(h.posted.some((p) => p.path === "live/action/progress"), true, "HTTP 500 queries progress for partial rolling steps");
  assert.equal(h.doneResults.length, 1);
  assert.deepEqual(
    h.doneResults[0].steps.map((s) => s.outcome),
    ["ok", "unknown", "not_sent"],
  );
  const resultText = h.textOf(tree);
  assert.match(resultText, /Rolling restart summary/);
  assert.match(resultText, /Ran galera-1 \(Ran:/);
  assert.match(resultText, /Outcome unknown galera-2/);
  assert.match(resultText, /Did not run galera-3 \(Stopped before this node/);
  h.unmount();
}

// Assert no em dashes were introduced in remote/cluster action modules or this test.
const thisSrc = await fs.readFile(new URL(import.meta.url), "utf8");
for (const [name, text] of [
  ["remoteApi.ts", remoteApiSrc],
  ["clusterApi.ts", clusterApiSrc],
  ["RemoteActionSheet.tsx", sheetSrc],
  ["cluster-remote-actions-unit.mjs", thisSrc],
]) {
  assert.equal(text.includes("\u2014"), false, `${name} contains an em dash`);
}

console.log("cluster-remote-actions-unit: ok");
