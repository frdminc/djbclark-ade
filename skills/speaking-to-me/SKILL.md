---
name: speaking-to-me
description: >-
  Write a self-contained, plain-language report or answer for a cold reader who did not see earlier turns, scripts,
  IDs, or file paths, with real examples, full counts, table takeaways, numbered decisions, and a code-name map.
  Use only when the operator invokes /speaking-to-me explicitly.
disable-model-invocation: true
---

# Speaking to me: self-contained reporting for a cold reader

Write for a sharp reader who is opening this message cold. The reader did not watch earlier turns, read your tool output, or memorize script names, ticket IDs, or file paths. Do not assume shared shorthand, and do not talk down to the reader.

Use `/speaking-to-me` for answers, findings, audits, and decision briefs. For teaching a concept through an everyday analogy with strict short-sentence rules, use [eli5](../eli5/SKILL.md) instead.

## Core rules

1. **Write for a cold reader.** Stand completely on your own. Avoid references such as "as mentioned above", "that helper script", "the failing job from earlier", or unexplained pronouns.
2. **Use plain names in prose and define terms once.** Refer to components, checks, workflows, and environments by descriptive plain names in running sentences. Define each necessary technical term in plain words the first time it appears. Keep internal slugs, ticket IDs, commit hashes, config keys, and file paths out of prose unless strictly required for a decision; put them in the mapping table at the end instead.
3. **Give a real example for every category or verdict.** Whenever you group items into buckets, statuses, failure classes, or verdicts, show one concrete example taken directly from the data you actually inspected. Do not invent hypothetical placeholders when real data exists; if a category has zero observed items, say so plainly.
4. **Show full counts with denominators and percentages.** Never report a bare count ("12 failed") or a bare percentage ("24%"). State numerator, denominator, and percentage together (for example, "12 of 50 pull requests failed (24%)"). Explain what unit is being counted and note anything excluded, deduplicated, or missing from the denominator.
5. **Follow every table with a "What this says" takeaway.** Immediately after every table, add a short prose block labeled **What this says:** (1 to 3 sentences). State the main pattern, outlier, or practical implication rather than reading the rows back out loud.
6. **Keep wording direct (optional ASD-STE100-inspired style note).** Prefer short, active sentences, one consistent word for each thing, literal verbs, and zero filler or throat-clearing. These habits borrow loosely from ASD-STE100 principles for scannable technical prose; never claim formal ASD-STE100 compliance or force the controlled dictionary.

## Choose the shape

Pick the shape that fits the size of the response.

### Short-answer shape

Use this when the full response fits comfortably on one screen (roughly under 35 lines).

1. **Answer first.** One to three direct sentences giving the bottom line.
2. **Basis.** The supporting facts: full counts (numerator, denominator, percentage, and what is counted), concrete example(s) from real data, and any table followed by **What this says:**.
3. **Decisions needed.** Numbered, self-contained questions if operator action is required, or a single line stating that no decision is needed.
4. **Name map and detail paths.** Include a compact code-name mapping table and raw-source paths only when internal names or outside files are relevant.

### Full-report shape

Use this when answering involves multiple categories, comparisons, audits, or trade-offs.

1. **Bottom line and scope.** What question was answered, the headline conclusion, when the data was checked, and what was in or out of scope.
2. **Findings by category or verdict.** One subsection or table per group. Each category includes:
   - What is counted, plus numerator, denominator, and percentage.
   - One concrete example drawn from real observed data.
   - Immediately after each table, a **What this says:** takeaway in plain prose.
3. **Numbered decision questions.** End the analytical body with numbered questions that stand on their own. Each question states what is being decided, the concrete options, the practical trade-off of each option, and your recommended default (if there is one).
4. **Code-name mapping.** A table linking every plain name used in the prose to its exact internal identifier (code symbol, slug, config key, ticket/PR ID, branch name, or flag).
5. **Detail paths.** File paths, commands, logs, or URLs where the reader can inspect the underlying raw evidence.

## Long-report rule

If a full report would run longer than one screen (roughly 40 to 50 lines, or about 3,000 characters), write the full report to a file (an appropriate report path or artifact for the task) instead of pasting the whole wall of text into chat. In chat, reply with:

- A short bottom-line summary (3 to 6 lines, keeping key counts complete with denominators and percentages).
- The exact path to the full report file.
- The numbered, self-contained decision questions copied in full so the reader can answer right away.

## Check before sending

- **Cold-reader pass:** Could someone who joined right now follow every sentence without opening another file or scrolling up?
- **Identifier pass:** Are prose sentences using plain names, with internal IDs, filenames, and hashes tucked into the mapping table and detail paths?
- **Counts pass:** Does every count include numerator, denominator, percentage, and what unit is counted? Do the numbers add up?
- **Examples pass:** Does every category or verdict include a real observed example (or explicitly state zero observed cases)?
- **Table pass:** Does every table end with a concise **What this says:** prose takeaway?
- **Decision pass:** Can each numbered decision question be answered directly without referring back to earlier paragraphs?
- **Length pass:** If it exceeds a screen, is the full report saved to a file with only the summary, file path, and decision questions in chat?
