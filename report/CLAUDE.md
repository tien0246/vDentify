# CLAUDE.md

Capstone thesis for vDentify. Writing project; the deliverable is `report/main.pdf`. The costliest
failure here is describing a system that no longer exists.

- `report/`: the thesis, the only directory you write to.
- `thesis/`: Hoang Anh Hung's phase-2 thesis (PatchPOC). Read-only; never commit into it.
- Repo root: the source the thesis describes.

Title: *AI Agent for Binary Patch Diff: Localizing Security-Relevant Changes in Closed-Source
Binaries* (changed from the phase-1 wording at the author's request). Author Doan Nhat Tien (2213449).
Supervisor and instructors stay verbatim in `front.tex`. The system is not multi-agent: two stages,
one agent per crew, `allow_delegation=False`, orchestration in plain Python.

## Build

```bash
export PATH="/Library/TeX/texbin:$PATH"   # BasicTeX; install packages with tlmgr --usermode (pgfplots needed)
cd report && make all                     # pdflatex, biber, pdflatex x2
```

Target state: no undefined references, no overfull boxes.

## Source of truth

Read the code, not `docs/`, `README.md`, or this file. Defaults live in `AppConfig`
(`src/vdentify/config/llm_config.py`), not `.env.example` or `.env`. Grep before naming anything:

```bash
grep -rilI --include='*.py' --include='*.qll' '<name>' src/ mcp_servers/ preprocessor/ ql/
grep -c '@mcp.tool' mcp_servers/binql/server.py                # 15 BinQL tools
grep -c '@mcp.tool' mcp_servers/diff/server.py                 # 3 Diff tools
ls -d src/vdentify/analysis_skills/*/ | wc -l                  # 15 procedures
grep -c 'Crew(' src/vdentify/agents/crew.py                    # 2 crews
```

If the code disagrees with this file, fix the chapter and this file in the same pass.

## System facts easy to get wrong

- Preprocessing: four sequential steps in one container (extract before, extract after, BinDiff,
  one shared CodeQL database with `binary_inputs(comparison_key, role, ordinal)`). Inside an
  extraction: FLIRT (fail-closed) and BinExport run before any TRAP tuple.
- **The report does not mention the pseudocode syntax tree (ctree) at all, nor a relation count.**
  This is the author's decision. The code still extracts it (24 of the 96 relations) and reads
  `CallExpression`/`ObjectExpression`; describe pseudocode only as decompiled text with types.
- Seed: ordering contract, one `difflib` pseudocode diff (no tree diff), SHA-256 instruction
  fingerprint, six change signals; a semantic no-op has none.
- The report describes the analyst's 12 BinQL tools by group only (code text, microcode, calls,
  memory), not by tool name. No review-decision JSON listing and no per-file repository tree;
  the structure listing stays at top level. Chapter 6 reports detection P/R/F1 and FPR, exact and
  family CWE P/R/F1 (Table `tab:eval_cwe`), and per-case means of time, calls, and tokens.
- Analyst: 12 BinQL tools + `load_analysis_procedure` + `invoke_function`; excluded:
  `compare_function_evidence_batch`, `find_call_path`, `verify_call_chain`. Classifier:
  `tools=[]`. Guardrail retries 1 and 2.
- Gates: identity, evidence binding, scope, citations, artifacts, duplicates, finding gate (Pillar,
  Discouraged, no hypothesis, `weakness_side != "before"`), state. Failures are agent error or
  pipeline limitation. The report is rendered by code (`_reconcile_report_findings`).
- Human review is optional: `review-queue.json`, `review-decisions.json`, digest-bound, `--finalize-review`;
  NEEDS_EVIDENCE with a note reopens the candidate; the note reaches both investigation and
  classification. The re-investigated assessment is withheld until reviewed again. No RL.
- Do not mention the endpoint-failure policy, the confidence threshold (0.2), the default
  candidate limit (10), or the parallelism level (5) in the report.
- One run uses one model for both stages. Do not describe per-stage models or the internal
  Anthropic/OpenAI-compatible adapter split; the section is "Model Configuration".
- Benchmark: official AIxCC vulnerability cases only, DWARF + symtab oracle, detection counted per
  case. The pinned manifest (`pinned_cases.py`) holds 29 vulnerability cases (no negative controls)
  plus 9 Windows variants built with MinGW `-O1`: 38 cases. `VDENTIFY_BENCHMARK_ALL_CASES=1` uses the
  synced set, which can contain controls. No repeated trials; write "in the single run reported for
  each model" and never call a model the best. The report does not discuss a Phase 2 versus Phase 3
  performance comparison. Chapter 6 reports five models (Gemini deliberately omitted): detection
  rate and exact/family CWE P/R/F1 (`tab:eval_models`), per-platform results, per-case outcomes
  (`contents/eval_cases.tex`, generated from `scores.jsonl`, never hand-edited), per-case means of
  time, calls, and tokens, and cost over the 38 cases. The six control pairs from the same runs are
  mentioned only in the Discussion, abstract, and conclusion (FPR 0.833 to 1.000) to support the
  framing below. A 7-case HITL comparison and a synthetic FLIRT check follow.
- Framing: vDentify targets patches known or suspected to fix a vulnerability and reports an
  evidence-grounded candidate CWE. It is not a detector for arbitrary updates. Central conclusion:
  evidence grounding stops fabricated evidence but does not settle whether a change is a fix.
- Chapter 4 has an FR/NFR requirements table (`tab:requirements`); Chapter 6 has Artifact
  Availability (private repo, tag `thesis-results`, IDA Classroom Free license from Dr. Nguyen An
  Khuong, never distributed); Chapter 7 has Ethical Considerations. No testing summary table.
- Gone from the code, never describe as present: CVE intelligence and web search, PoC agent, 4/5-agent
  crews, quality re-run loop (score is benchmark-only), report writer, correlation stage, CVSS and
  severity, VERIFIED state and proof-gap machinery, frontier expansion, evidence-round loop.

## Writing rules

- Invoke `research-paper-writing` and `humanizer` for every drafting pass.
- A citation must support the exact sentence it is attached to. Check numbers against the source,
  not a summary.
- Keep citation piles out of prose: at most two keys per `\cite`, and never a run of four bracket
  numbers. When a group of works is surveyed in Ch. 3, point Ch. 1 at that section with `\autoref`
  instead of repeating the citations.
- No invented or estimated numbers; no "first to" claims.
- Listings follow `thesis/`: short excerpts that show the main idea of real code or a real run
  artifact. They may be condensed to the essential lines (no "simplified" marker in the caption), but
  every identifier, field, and value shown must exist in the code; never show behavior the code
  does not have. Before writing any claim, figure label, or listing, read the code that implements
  it; `docs/` and README are not evidence.
- Leave out internal processing that does not change what the system does or how it is evaluated:
  transport protocols, retry counts, output caps and page sizes, structured-output modes,
  artifact caching, checkpoint hashes, internal tool channels. State the design decision, not
  the plumbing.
- Keep framework field names, variable names, and internal identifiers out of explanatory prose.
  Describe their purpose in ordinary language. Use monospace for a literal path, command, option,
  setting, API name, or schema type only when the exact name helps the reader; prefer a short
  description over repeating identifiers, especially outside implementation tables.
- For generated run artifacts, prefer a short description of what is saved over a table of JSON
  filenames. Name a file only when the exact name is needed to explain an operation.
- Fixed terms: candidate, investigation, hypothesis, finding, adjudication, proof procedure,
  semantic no-op, agent error, pipeline limitation.

## Formatting

The report follows `thesis/` (Hung's capstone) so the two read as one line of work. Audited rules:

- **Headings: Title Case** (`\section{Deterministic Seed Layer}`), minor words lowercase. Chapter
  names match his: Introduction, Preliminaries, Related Work, Proposed Solution, Implementation,
  Evaluation, Conclusion. Each chapter opens with an unnumbered paragraph before the first section.
- **Bold** only for: list lead-ins `\item \textbf{Label:}` (colon, continuation lowercase) in
  descriptive lists; `\item \textbf{Title Case Name.}` (period) for contributions;
  `\paragraph{Run-in head.}`; table header rows. **Never bold a tool or product name in prose**, the
  citation already marks it as a named work.
- **Italic** only for a defined term at the sentence that defines it, contrastive words, framework
  field names, agent role names, the quoted question, and the thesis title. One italic per term, at
  its definition only. Do not italicise an enumeration of literal label values (CWE abstraction
  levels, mapping usages, relation names): write them plain, as the later prose already does.
  Never italicise for emphasis.
- **Monospace** for every literal identifier, file name, flag, and config key, and always for them.
- Tables: `[H]`, `\centering`, `\small`/`\footnotesize` after it, pipe-delimited columns, `\hline`
  on every row, bold header row, caption below, `\label` right after. `tabularx` with ragged-right
  `Y` or `L{width}` for prose columns; long tables split by shaded group rows. Cells are short
  phrases; explanation goes in the text.
- Figures: `[H]` (the full-page architecture figure uses `[p]`), `\centering`,
  `\input{figs/<name>}`, caption below, label after. TikZ or pgfplots only, on an `x=1mm,y=1mm`
  grid, within 160 mm. Use the styles in `figures.tex` and its restrained palette with fixed
  meanings: white box = deterministic step/service/check, blue (`vdmodel`) = language-model stage,
  grey (`vddata`, `\vddoc`, `vddb`) = input/artifact, green/red = accepted/failed outcome only.
  Layers are dashed frames (`\vdgroup`) with the title outside the frame, placed where no arrow
  crosses it. Labels are one to four words; no description sublines, icons, or prose inside a
  figure. Connectors horizontal or vertical, never through a label or box. Figure type sizes are
  fixed in `figures.tex`, so check a figure standalone at 12pt with one-and-a-half spacing before
  building. Follow the `tikz-diagrams` skill (`~/.claude/skills/tikz-diagrams`).
- Listings: `\begin{lstlisting}[style=<lang>Code, caption={...}, label={lst:...}]` with the styles
  in `code_listing.tex` (json, python, ql, docker, bash, c, tree). Caption below; every listing is
  kept on one page and appears in the List of Listings.
- Plain list items (`\item` without a bold lead-in) start with a capital letter and end with a
  period.
- **Every caption ends with a period.** Cross-references: `\autoref` only. Citations go immediately
  after the cited term, before punctuation.
- Acronyms declared in `acronym.tex`; `\ac{}` in prose, `\acs{}` in captions, figures, and tables;
  plain text in headings. Flags: `\cliflag{name}`.
- **Register:** impersonal third person, "this project" / "the system"; never "we" or "I". Topic
  sentence first. Paragraphs of 2 to 4 sentences, sentences around 20 to 25 words.
- **No semicolons** in prose, captions, table cells, or figure labels. Split the sentence or use a
  comma instead. Code listings are exempt.
- **No em or en dashes in prose, and no spaced hyphen as a dash** (`thesis/` uses `" - "` 108 times;
  do not copy that). `---` only as the Chapter 6 placeholder marker.
- Don't repeat the same argument across chapters: explain once (method in Ch. 1 and 2.9, phase
  history in Ch. 1), refer back elsewhere. Ch. 7 draws conclusions, it doesn't recap the pipeline.
