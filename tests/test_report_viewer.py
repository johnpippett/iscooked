"""Behavioral tests for site/assets/score.js and site/assets/report.js."""
from pathlib import Path
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")


def run_node(script):
    if not NODE:
        pytest.skip("node is required for viewer JS tests")
    result = subprocess.run([NODE, "-e", script], capture_output=True, text=True, cwd=ROOT)
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


def test_score_js_clamps_negative_scores():
    out = run_node(r"""
const fs = require("fs");
const vm = require("vm");
const ctx = { window: {} };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync("site/assets/score.js", "utf8"), ctx);
const v = ctx.window.IsCooked.verdict({ critical: 0, warning: 0, unknown: 0, passed: 1, skipped: 0 }, -10);
if (v.score !== 0) throw new Error("expected score 0, got " + v.score);
if (v.bar.length !== 40) throw new Error("expected bar width 40, got " + v.bar.length);
console.log("ok");
""")
    assert out.strip() == "ok"


def test_report_js_preserves_summary_counts_types_guides_and_error_handling():
    out = run_node(r"""
const fs = require("fs");
const vm = require("vm");

class FakeEl {
  constructor(tag, attrs = {}) {
    this.tagName = tag;
    this.attrs = { ...attrs };
    this.children = [];
    this.textContent = "";
    this.hidden = false;
    this.disabled = false;
    this.className = "";
    this.style = {};
    this.dataset = {};
    this.parentElement = { className: "" };
  }
  setAttribute(k, v) { this.attrs[k] = v; }
  append(...items) { this.children.push(...items); }
  replaceChildren(...items) { this.children = [...items]; }
  addEventListener() {}
  scrollIntoView() {}
}

const byId = new Map();
const getEl = (sel) => {
  if (!byId.has(sel)) byId.set(sel, new FakeEl("div"));
  return byId.get(sel);
};

const ctx = {
  window: {},
  document: {
    querySelector: getEl,
    createElement: (tag) => new FakeEl(tag),
    dispatchEvent: () => {},
    addEventListener: () => {},
  },
  CustomEvent: class CustomEvent { constructor(t, o) { this.type = t; this.detail = o && o.detail; } },
  FileReader: class FileReader {},
  console,
};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync("site/assets/score.js", "utf8"), ctx);

const pasteInput = getEl("#paste-input");
const loadBtn = getEl("#paste-submit");
let loadHandler = null;
const realAdd = loadBtn.addEventListener.bind(loadBtn);
loadBtn.addEventListener = (ev, fn) => { if (ev === "click") loadHandler = fn; realAdd(ev, fn); };
vm.runInContext(fs.readFileSync("site/assets/report.js", "utf8"), ctx);

// 1. --problems-only report with 8 passed and empty findings
pasteInput.value = JSON.stringify({
  schema_version: 1,
  scanner: { name: "iscooked", version: "1.4.1" },
  platform: "linux",
  completed: true,
  summary: {
    status: "no_findings",
    counts: { total: 8, critical: 0, warning: 0, passed: 8, unknown: 0, skipped: 0 },
    score: { value: 0, raw_value: 0 },
  },
  findings: [],
});
loadHandler();
if (getEl("#r-verdict").textContent !== "LOOKING FRESH") {
  throw new Error("expected LOOKING FRESH, got " + getEl("#r-verdict").textContent);
}
const metaText = getEl("#r-meta").children.map((c) => c.children.join("")).join(" | ");
if (!metaText.includes("8 total") || !metaText.includes("8 passed")) {
  throw new Error("summary counts lost: " + metaText);
}
const filterTexts = getEl("#r-filters").children.map((b) =>
  b.children.map((c) => (typeof c === "string" ? c : (c.children || []).join(""))).join("")
);
const passedBtn = getEl("#r-filters").children.find((b) =>
  b.children.some((c) => c === "Passed")
);
if (!passedBtn || !passedBtn.disabled) {
  throw new Error("Passed filter should stay disabled when 0 passed items are in findings: " + JSON.stringify(filterTexts));
}

// 2. null/""/boolean raw_value must fall back to summed points
for (const badRaw of [null, "", false, true]) {
  pasteInput.value = JSON.stringify({
    schema_version: 1,
    scanner: { name: "iscooked", version: "1.4.1" },
    summary: { score: { raw_value: badRaw } },
    findings: [
      { check: { id: "01", title: "Net" }, status: "critical", points: 10, message: "a" },
      { check: { id: "02", title: "Auth" }, status: "critical", points: 10, message: "b" },
    ],
  });
  loadHandler();
  if (String(getEl("#r-score").textContent) !== "20") {
    throw new Error("expected raw score 20 for raw_value=" + JSON.stringify(badRaw) + ", got " + getEl("#r-score").textContent);
  }
}

// 3. GUIDE links for 05 (#files), 09 (#network), and no prototype lookup on toString
pasteInput.value = JSON.stringify({
  schema_version: 1,
  scanner: { name: "iscooked", version: "1.4.1" },
  findings: [
    { check: { id: "05", title: "GPU" }, status: "unknown", points: 0, message: "gpu?" },
    { check: { id: "09", title: "Proc" }, status: "unknown", points: 0, message: "proc?" },
    { check: { id: "toString", title: "Proto" }, status: "unknown", points: 0, message: "proto?" },
  ],
});
loadHandler();
const allHrefs = [];
const walk = (node) => {
  if (!node || typeof node === "string") return;
  if (node.attrs && node.attrs.href) allHrefs.push(node.attrs.href);
  (node.children || []).forEach(walk);
};
walk(getEl("#r-checks"));
if (!allHrefs.includes("./unknowns.html#files")) throw new Error("check 05 missing #files: " + JSON.stringify(allHrefs));
if (!allHrefs.includes("./unknowns.html#network")) throw new Error("check 09 missing #network: " + JSON.stringify(allHrefs));
if (allHrefs.some((h) => h.includes("native code") || h.includes("function"))) {
  throw new Error("prototype pollution in GUIDE lookup: " + JSON.stringify(allHrefs));
}

console.log("ok");
""")
    assert out.strip() == "ok"
