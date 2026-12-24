# Documentation Style Guide (for humans + AI)

## Document types
- Tutorials: learning-oriented.
- How-to: task-oriented.
- Reference: factual, complete, no narrative.
- Explanation: why/how (design, trade-offs).

## Page template (top of file)
Add this metadata block at the top of each *developer* doc:

Status: draft|active|deprecated
Last updated: YYYY-MM-DD
Scope: <one sentence>
Source of truth: <code paths/spec>

## Writing rules
- Use meaningful headings; avoid back-to-back headings with no text.
- Use imperative verb headings for tasks ("Build", "Fix", "Verify").
- Keep paragraphs short; prefer lists.

## Protocol docs
- Always include: packet layout, bounds/caps, unknown-field strategy, and a "When it breaks" section with example log patterns.
- Link to fixtures/tests.

## Visual conventions (status, roadmap and plan pages)
- **Status icons:** ✅ implemented · 🟡 partial · 🔍 unverified · 🗓️ planned · 🔄 in progress · ❌ not implemented · 🧪 experimental. The canonical legend is in `docs/10_dev/status.md`. Always keep the status word next to the icon: screen readers announce emoji by their Unicode name, and the word keeps the page readable as plain text and in `grep`.
- **Progress bars:** write them as a code span of block characters followed by the percentage (`████░░░░░░ 40 %`), and state the counting rule next to the table. A bar is an indicator of a list, never a claim of interoperability or quality.
- **Alerts:** GitHub alerts (`> [!NOTE]`, `[!TIP]`, `[!IMPORTANT]`, `[!WARNING]`, `[!CAUTION]`) at most once or twice per page, never back to back and never nested in another element.
- **Diagrams:** use fenced `mermaid` blocks (for example a `gantt` for milestones) and keep a table with the same facts, because the diagram does not render outside GitHub.
- **No external images or badges** (for example shields.io) in `docs/`: text and Mermaid render offline, in diffs and in reviews, and do not depend on a third-party service.
