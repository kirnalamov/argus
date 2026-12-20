---
name: argus-walkthrough
description: Walk through Argus as its users would, scenario by scenario, find what is unclear or missing, check every finding against the code, and compare with the last run. Use before a release, after a large change of the interface, or when the user asks how understandable Argus is for people. Starts several subagents, so run it only when asked.
---

# Walkthrough of Argus through the eyes of its users

The personas are in `docs/ux/personas.md`, the scenarios in `docs/ux/scenarios.md`,
earlier reports in `docs/ux/walkthroughs/`. Talk to the user in Russian.

## 1. Prepare

- Read both files and the newest report in `docs/ux/walkthroughs/`, if there is one.
- If the user names scenarios or personas, run only those.
- What a persona sees is in the code of the interface: `src/gui/views/`, `src/gui/*.rs`
  (tray, menu, notifications in `desktop.rs`, splash, setup), the journal texts in
  `src/supervisor.rs` and `src/gui/controller.rs`, and installation in `README.md`.
  The user reads Russian: the words on screen are the translations in `src/lang/ru.rs`.
  Use the code graph first (`graphify query`, `graphify def`), as `CLAUDE.md` says.

## 2. One agent per persona, in parallel

Start one `general-purpose` agent per persona in the same message, with `model: "sonnet"`:
reading screens and citing lines does not need a stronger one. Each brief contains:
the persona as written, its scenarios with ids, where to look (above), and these rules:

- Walk each scenario step by step as this persona: only what is shown on screen counts.
  Do not use knowledge of the code that the screen does not give.
- For every step: what the persona does, what it sees (quote the Russian text), what it
  thinks, whether it knows what to do next (yes / unsure / no), and what would help.
- Every claim about the interface cites `file:line`. A step that cannot be found in the
  code is marked "not found", never invented.
- Mark steps where the persona could believe it is protected while it is not.
- Reply with a table per scenario and up to 8 findings: problem, step, evidence
  (`file:line`), severity, proposed change.

Severity: **blocker** (cannot reach the goal), **false safety** (believes it is protected
while it is not, or the reverse), **confusing** (reaches the goal with doubt or a detour),
**polish** (wording, order, looks).

## 3. Check the findings

Start one fresh `general-purpose` agent, also with `model: "sonnet"`, with all findings
and none of the reasoning. For each finding it opens the cited lines and answers:
confirmed, refuted or unclear, with the evidence. It also merges duplicates and lists findings that one persona raised and
another contradicts. Drop refuted findings. If the `devil-advocate` plugin is installed,
run it on the five most severe findings before ranking them.

Ranking the findings and writing the report stay with the main session.

## 4. Report

- Compare with the last report: fixed, still open, new.
- Write `docs/ux/walkthroughs/YYYY-MM-DD.md` in English: the tables per scenario, then
  the ranked findings with evidence and the proposed change, then the comparison.
- Publish the same report in Russian as a document artifact (read the artifacts guide
  first) and give the user its link, with the five most important changes in the reply.
- Do not change code in this command. Offer the fixes as the next step.
