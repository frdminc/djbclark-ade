---
name: steps
description: >-
  Step the operator through open items one at a time, each as its own
  multiple-choice prompt (AskUserQuestion; clarify on Hermes; a SendToUser
  question widget on Grok Bot) with the recommended option first, acting on
  each answer before the next. Use for /steps (optionally with item numbers or
  a topic), /steps plan (interview before writing a plan), "step me through it",
  "one at a time", "walk me through" a list of items or pending decisions.
  Start the walk immediately, without a slash command, when a question or decision
  needs the operator (ruling reaffirmed 2026-12-13), unless the operator has amended
  djbclark-ade AGENTS.md order 13 to put the queue 67 central questions system
  live for you.
---

# steps — one open item at a time, recommendation first

Canonical copy: `~/src/djbclark-ade/skills/steps/` (git: `~/src/djbclark-ade`, github.com/djbclark/djbclark-ade); every TUI reaches it via a direct skill-everywhere link `~/src/djbclark-ade/skills/steps`.
Hermes Telegram `/steps` is native skill slash. It injects this skill; call `clarify` (section 2b) so Telegram shows one button per choice. Do not register a plugin command that returns this file — that dumps the markdown and never starts the walk.
Claude Code: `/steps` is the skill's own slash command (the `claude/commands/` wrapper was removed 2026-11-06).
Grok Bot: a rendered copy `ade-steps` in `/home/box/agent-data/workflows/` (skill-everywhere `grokbot`
target, synced nightly by `/home/box/agent-data/shared/skills-sync/sync.sh`; 2026-10-23).

**Run it unasked** (operator rule 2026-11-21, universal: "When an agent has questions for me, automatically run
/steps unless our upcoming alternative non-blocking universal questions system is being used"). Start the walk
as soon as a question or decision genuinely needs djbclark. Ask the first question in the same turn when he has
what he needs to choose. Show any material he needs to review first, following Prompt tool rule 3a and
section 2 rule 6a. A worker sends its question to its lead (order 10); the lead decides what the orders and its standing
permissions already cover and runs `/steps` on the rest. Exception: the central questions system (djbclark-ade queue 67, `docs/central-questions-plan.md`)
is live only once the operator amends AGENTS.md order 13 to say so, and an agent is "enrolled" when that amendment
names it by role or repo (ids change at every launch and handoff); until then, `/steps` (not live as of 2026-11-21). After it, an enrolled agent's question goes there. Detail: `site-private/memory/feedback_questions_run_steps.md`.

He is choosing, not reading. Give him one decision per prompt, pre-ranked, and
do what he picked before asking the next one. Same motive as
`memory/feedback_walk_me_through_means_prompt_choices.md`. The difference is
pacing: that note allows four questions per call, but `/steps` asks **one per
call**, so each answer can change the next question.

**Always a picklist (operator, 2026-12-20).** Every `/steps` item, every
automatic `/steps` question, and every operator request for a `/steps` picklist
is a multiple-choice picklist: 2–4 distinct options, recommended option first
and marked `(Recommended)` (Hermes `clarify` marks the first choice itself).
Use the runtime's native chooser. Prose may give the queue titles, links, the
text he must read, and why that option is recommended. Prose never replaces the
picklist. Do not end a `/steps` turn with a status recap and "re-run `/steps`"
and no chooser. A skipped, dismissed, or unanswered card is not a decision: the
item stays pending, and the next `/steps` or picklist request presents the
chooser for that pending item again. Rule 4's numbered text is the picklist
only when no native chooser works.

Never dump the whole queue as numbered prose options for him to type back — the
prompt tool is the walk. (A runtime without a native chooser uses the numbered
one-at-a-time fallback in rule 4 of "Prompt tool" below, not a full-queue dump.
Grok Bot is not such a runtime: it has a question widget, rule 5.)

## Prompt tool

Use the native chooser your runtime actually has. Do not invent a second UX.

1. **Claude Code, Cursor, Pi, and any agent with
   `AskUserQuestion` or Cursor `AskQuestion`:** the native arrow-key chooser
   (`AskUserQuestion` on Claude-class agents; `AskQuestion` on Cursor). Keep
   using it even if you also have something else.
   Pi is the sole third-party TUI (2026-11-08, queue item 36). Its chooser is
   `ask_user_question` (the rpiv package, docs/pi-services.md), not
   `AskUserQuestion`: follow section 2a, with `header` at most 16 characters,
   labels at most 60, 2–4 options, and no option labelled `Other`,
   `Type something.` or `Next`. Without that tool, use rule 4.
2. **Hermes:** `clarify`. On Telegram that is a native card: the **question**
   in the message, and **one full-width button per choice whose label is the
   choice text** (not `1`/`2`/`3`), plus "✏️ Other (type answer)".
   Discord/Slack get the same card on those adapters. CLI/TUI get numbered
   text. If the card fails to render, Hermes already falls back to a numbered
   list — do not pre-empt that with prose options of your own.
3. **Codex:** for the terminal arrow-key picklist, use the native
   `request_user_input` chooser when it is available in Plan Mode. If the
   chooser is absent, disabled in Default mode, or otherwise unavailable to the
   operator, present the same decision immediately using rule 4. Wait for the
   answer to that decision in the current conversation. This also covers an
   automatic `/steps` when the Paseo `ade-codex-plan` plugin has not switched
   modes. While in Plan Mode with a working chooser, finish
   asking all `/steps` questions via `request_user_input` first; the moment
   questions are complete and you are ready to begin implementation, call
   `ade_codex_exit_plan_mode` (when available from the `ade-codex-plan`
   plugin) so `plan_mode` toggles off for the next turn and Paseo starts
   implementation in normal mode automatically. Without that tool, the agent
   cannot switch collaboration mode itself.
   `request_user_input_async` is a different surface: an `accepted` response
   establishes submission, not a visible arrow-key picklist. Use it only when
   the client is known to display its question UI. If the operator reports no
   chooser, use rule 4 for the same pending item with the same option numbers.
   Keep unanswered decisions pending. A preselected option or elapsed time is
   not an answer. Honor the native tool's question schema and limits.
3a. **Antigravity under Paseo (updated 2026-12-18, corrected the same day):**
   - **Native `ask_question` works on `agy 1.6.0`.** Call it directly when it is
     in your tool list. Every current Paseo build on our hosts advertises ACP form elicitation
     (`clientCapabilities.elicitation.form`). The old option name `elicitationForms`
     was retired in fork 8, so a search for it finds nothing and proves nothing.
     Verified 2026-12-18: `agy 1.6.0` sends `elicitation/create` on mac (auto and
     default modes), on bigmac (auto mode) and on vps-hub.
   - **The one known trigger for a hang is a PreToolUse hook that answers
     `{"decision":"ask"}`, on `agy` 1.5.27 or later**
     ([google-antigravity/antigravity-cli#2395](https://github.com/google-antigravity/antigravity-cli/issues/2395)).
     Such a hook sends `ask_question` to the tool-confirmation path, which never
     sends `elicitation/create`. The tool call stays `pending` and the turn hangs
     silently in `Status=running` with `PendingPermissions=[]`. `agy` 1.5.26 and
     earlier ignore that answer.
     On mac and bigmac the cause was leftover Orca hook files from before Orca
     1.4.266: `~/.orca/agent-hooks/antigravity-hook.sh` and
     `~/.gemini/config/hooks.json`, a wildcard (`"*"`) PreToolUse matcher. Orca.app
     had been uninstalled, but these files stayed. They were patched to print empty
     stdout on PreToolUse, matching upstream stablyai/orca#44660.
     **Pre-flight, before the first `ask_question` on a host** (a hung agent cannot
     run it; its lead or the watcher checks instead): look in
     `~/.gemini/config/hooks.json` (and any hook it runs) for a PreToolUse hook that
     prints `{"decision":"ask"}`. If one exists and is not fixed, use rule 4's
     numbered text walk on that host.
   - A hung `ask_question` blocks queued `paseo send` delivery and keeps quiet
     gates stuck (first seen 2026-11-23 on `cf860294-66f9-4421-a013-a29eea3800f1`;
     three times on mac 2026-12-18, one lasting 22 min). It never returns an empty
     `A1:` by itself.
   - **Keep Plan Mode active and emit zero pre-card prose in the same turn as `ask_question` (`~/CLAUDE.md` item 11, updated 2026-12-10):**
     1. Under `gemini-pro-orchestrator*` (`cortex/core/planexecute`), calling `exit_plan_mode`
        switches the turn to `gemini-flash-worker-agy`, whose execution prompt forbids asking
        the user questions and silently drops `ask_question` calls. Keep Plan Mode active
        across **all** `ask_question` cards and call `exit_plan_mode` only after the final
        answer (or call `enter_plan_mode` before the next card).
     2. Inside Plan Mode, emitting **any** pre-card prose in the same assistant turn before
        `ask_question` — even a single short queue line with markdown links — can cause Gemini
        (`gemini-pro-orchestrator` Carbon, observed 2026-12-10) to terminate on `<EOS>` without
        emitting the `ask_question` tool call. Emit `ask_question` as the turn's first output
        with zero pre-card text; send any queue list or clickable links needed *before* deciding
        (rule 2.6a) in an earlier message (non-decision summary links may wait for the closing
        summary), note `(Queued #N)` briefly inside `question`, and reserve `Ref:` strictly for the
        turn-ending closing reply.
   - **Recovery (`"2 then 1"` ruling, 2026-11-23):** to recover a session stuck
     in a hung `ask_question` turn, verify the stall with `bin/ade-unstick-ask --check --only-agent UUID`.
     Check [local control eligibility](../../docs/messaging-architecture.md#eligible-local-control).
     Use `bin/ade-unstick-ask --apply --only-agent UUID` with the same verified agent only after
     obtaining explicit operator authorization for the stop fallback.
4. **No working chooser** (including Codex Default mode under rule 3, a runtime
   without a question tool, or the Antigravity cases in rule 3a; Grok Bot uses
   rule 5): the walk falls back
   to a numbered text walk, still one
   item per message, still recommendation first. Do NOT refuse with a one-line
   "I cannot prompt" and stop. Instead:
   1. Number the options `1.`–`n.` with the recommendation first (labelled),
      recommendation-first ordering preserved, each numbered once. Numbering
      here is the fallback transport for a runtime that has no picker — it is
      NOT the "numbered prose dump" banned in section 1, which bans dumping
      the whole queue at once and skipping the one-per-call pacing.
   2. Ask exactly one question and wait for the reply before the next; act on
      each answer (or queue it, section 3) before asking the next, exactly as
      a native-chooser walk would.
   3. Say the queue size up front (`1/2`), and offer `stop` once per question.
      Keep it to a single short paragraph — do not re-dump the whole queue
      every turn.
   4. This fallback is for runtimes **without a working** picker only (rule 3a
      counts). Agents with a working native picker keep using it. If a picker
      becomes available between items, use it for the next item. Keep the
      current question pending until there is an explicit answer or `stop`.
5. **Grok Bot** (djbclark's cloud assistant on its own Linux box, 2026-10-23):
   the question widget, `SendToUser` with type `"widget"`. It is a native
   chooser, not the rule 4 fallback: one question per widget, the widget ends
   the turn, and his pick comes back as his next message. Shape and limits in
   section 2d.

Do not call `AskUserQuestion` on Hermes (it is not a tool here). Do not call
`clarify` on Claude Code. Grok Bot has neither; it uses the widget (2d).

## 1. Collect the items

1. **From the arguments.** Numbers (`/steps 2 4`, `/steps 1a 3`) refer to items in
   your most recent numbered reply. A topic (`/steps the backup stuff`) means the
   open items about that topic.
2. **Otherwise from the conversation.** Take every open item from the latest
   list: loose ends, options you offered, deferred work, questions you asked that
   he never answered.
3. **Drop anything he has already decided.** Don't re-litigate it.
4. **Never invent items to fill the walk.** If nothing is open, say so in one line
   and suggest `/loose` to audit for what might be.

Before the first prompt, show the queue as a short numbered list of titles
("4 items: 1. …"), so he knows how long this will take.

## 2. Ask one item per prompt

Shared rules for every prompt, whichever tool:

1. **One question per call.** Never batch.
2. **Recommended option first.** Distinct outcomes. Include "Leave it as is"
   or "Skip for now" where that is a real choice. 2–4 options. Mark the first
   option `(Recommended)` on every chooser except Hermes `clarify`, which marks
   the first choice itself (section 2b).
2a. **Every option label starts with its number** — `1. Client swap only`,
   `2. Full upgrade`, … — so he can answer "do the 3rd option, then the 2nd"
   and be understood (djbclark, 2026-10-20: "from now on, number options so it
   is easy to refer to them from here"). The number is part of the label text
   the tool shows, not something you add only in the prose; keep the numbering
   stable if you re-ask the same item, and in your reply refer back by the
   same number.
3. **"Other" is added by the tool.** He can type `stop` there to end the walk.
4. **Say what it is.** The question is not a title. Lead with position (`2/4`),
   then one or two sentences: what the item is, what it does, and why a choice
   is needed. Longer background is a short prose line *before* the call.
5. **Anything he may click, copy or paste goes in that prose line, as a
   markdown link** (`[label](url)` for web URLs, `[label](file:///abs/path)` for
   local files), never inside the question or an option:
   Paseo's question card is neither selectable nor linkified
   ([getpaseo/paseo#3164](https://github.com/getpaseo/paseo/issues/3164);
   djbclark, 2026-10-19). **Never put bare or relative filenames in `ask_question`
   prompts or replies** — Paseo's `assistant-file-links` resolves bare/relative
   tokens against the agent's `cwd`, which triggers a red `No file found for …`
   toast on `cwd: ~` leads (djbclark, 2026-12-01; see `docs/ref-labels.md` and
   `site-private-djbclark/memory/feedback_links_clickable_markdown.md`). The card
   carries only the decision text.
6. **Text he must read before deciding goes in the reply as wrapped markdown**
   (a PR or issue body, a draft message, a quoted document): a blockquote or
   plain prose, never `cat` output. Tool-output blocks do not word-wrap
   (Paseo shows a horizontal scrollbar); reply markdown does (djbclark,
   2026-10-20: "you should always do it that way"). Fixed-width only for
   diffs, commands and transcripts. The file stays the source of truth for
   `--body-file`. Memory: `feedback_long_text_as_wrapped_prose.md`.
6a. **Show it in a message before the card, never only promise it.** If the choice
    is "post/apply this text", write the full text in a reply message first, then
    call the card in a later step. A card whose question says "the draft above"
    with no draft in the transcript is a bug: a pick on text he has not seen is
    void and nothing is posted (2026-12-03: three cards on a PR comment went out
    with no draft shown, so "as written" answered nothing). After the card, read
    back what the pick authorizes before acting if the text was long or changed.

### 2a. `AskUserQuestion` (arrow keys)

1. Position in the `header` chip, `2/4`.
2. Put the what-it-is / what-it-does sentences in `question`.
3. Label the first option `(Recommended)` and say why in its description.
4. Put each option's consequence in its description.
5. Use `preview` when comparing concrete artifacts.

### 2b. `clarify` (Hermes / Telegram buttons)

`clarify` has no `header`, no per-option description, no `preview`. The choice
strings **are** the Telegram button labels.

1. Start `question` with the position, then what it is and does, e.g.
   `1/2 — landing-health pager: hourly Jobber job on this Mac that pages
   Telegram Inbox if a must-be-up listener is down. Investigate the last
   page and fix it?`
2. Pass 2–4 strings in `choices`. First string is the recommendation; Hermes
   marks it `(Recommended)` in CLI — do not write that label yourself.
3. Keep each choice under ~60 characters, self-contained (he should not need
   the message body to know what tapping the button does). Section 2b
   overrides shared rule 2a on Hermes: do not number the choice strings.
   Hermes and Telegram number the buttons; a leading `1.` becomes a double
   number and is not how he taps. Put the consequence in the string
   (`Skip — leave pager as-is`).
4. Artifacts go in the prose line before the call, not inside `choices`.
5. One entry in `questions`. `multi_select` stays off.

### 2c. `question` (OpenCode) — archived

**Archived (never a fallback):** OpenCode's `question` tool was the analogue of
`AskUserQuestion` (arrow-key chooser, 2–4 options, descriptions, optional
`multiple`; no `header` chip, so position went at the start of `question`).
Under the 2026-11-08 Pi-only ruling, OpenCode is not a live TUI; do not call
`question`. Use section 2a / rule 4 instead.

### 2d. Grok Bot widget (`SendToUser`, type `"widget"`)

Grok Bot's chooser (2026-10-23): `SendToUser` with type `"widget"` and
`widget: {prompt, options: [{label, value, style}], allowCustom, multiSelect, dismissOnMoveOn}`.
The card has no header chip, no per-option description, no `helpText` and no
`preview`, so each item is **two messages**:

1. **A `SendToUser` text message first** with everything that is not the
   decision: the position (`2/4`), what the item is, what it does, why a choice
   is needed (rule 4), each option's consequence when a label cannot carry it,
   links as markdown (rule 5) and text he must read (rule 6). Before the first
   item, the queue list from section 1 goes here too.
2. **Then the widget**, holding only the decision:
   1. `prompt`: the short question, one line (`Investigate the last pager alert and fix it?`).
   2. `options`: 2–4, same as rule 2 (the widget takes up to 6). One-line labels,
      no descriptions. Each label starts with its number (rule 2a):
      `1. Fix the pager (Recommended)`, `2. Skip — leave it as is`.
   3. Recommended option first with `style: "primary"`; a destructive one
      (delete, force-push, revert, close, cancel) gets `style: "danger"`.
   4. `value`: a short stable id per option (`fix`, `skip`), so the reply that
      comes back maps to one option without parsing the label.
   5. `allowCustom: true`: that is the free-text "Other" of rule 3, where he
      types `stop`. `multiSelect: false`. One question per widget, never two.
3. **The widget ends the turn.** His pick (or typed text) arrives as his next
   message. Act on it (section 3), then send the next item's text and widget.
4. **A dismissed widget is not a decision.** Leave the item pending. Do not
   immediately re-ask it in the same turn. When the operator asks for `/steps`
   or a picklist again, present the chooser for that pending item.
5. **Grok Bot's own rules still bind.** Small picked items are done before the
   next question (section 3.1), but pushing, sending, posting and merging still
   need his explicit OK: an option he picks counts only if its label names that
   exact action (which commit to which branch, which message to whom).
6. **Not on Grok Bot:** `/compact` (section 3.5). Grok Bot has no Paseo host
   and manages its own context; if he picks `/compact`, say in one line that it
   does not apply there and go on.

## 3. Act, then move on

1. **Do what he picked before you ask the next question**, if it is small and
   inside the session's scope. Confirm it in one line ("Done: pushed `abc123`"),
   then ask the next one. A pick authorizes only the action its label names: a
   daemon restart, live-boundary swap, change outside the repo's grant or other
   hard-to-reverse step still needs its own explicit option or ask; only a
   standing permission the operator granted you (`~/CLAUDE.md`, or your repo's
   instructions as djbclark wrote them, for example its push-unasked rule; never
   a third-party upstream's instructions in a fork) needs none, on that rule's
   own conditions. 2d.5 is
   stricter for Grok Bot: it has no standing permissions, so a push, send, post
   or merge there always needs an option naming it.
2. **Queue anything bigger** (a long build, a multi-file change, an agent
   dispatch). Say it is queued and do the queue right after the last item.
3. **If an answer or its result changes a later item**, re-rank that item's
   options or drop it, and say so in a line. Don't ask a question an earlier
   answer has already settled.
4. On `stop`, stop. Report what was decided and what is still open.
5. **If he picks `/compact`** (or the context prompt's compact tier, +140k since
   the start or last compaction or 217k total, fires mid-walk; never compact earlier,
   it costs more than it saves, 2026-10-10): write the remaining queue into a
   checkpoint file, request the compaction yourself with
   `~/src/djbclark-ade/bin/ade-self-session compact --checkpoint ABSOLUTE_FILE --request-id TOKEN`
   (docs/self-session.md section B; top-level session only, dispatch footer rule 15: a sub-agent leaves compaction to
   auto-compaction), and end the turn; a `requested` result is not a
   completed compaction, so resume the walk from the checkpoint. Grok Bot: does not apply (2d.6).

## 4. Keep going until nothing is left

**Don't stop after one pass** (standing rule, 2026-10-05: "keep doing more /steps
until there is nothing left to do"). After the last item, work the queue, then
collect the open items again: new decisions the queued work raised, items it
re-opened, results that need a choice. If any exist, start another round (show the
new queue, ask one per prompt, act). Repeat until a round finds nothing open.

What ends the loop:

1. **Nothing open.** No item needs his decision now.
2. **Only waiting is left.** Every remaining item waits on something no answer
   can speed up (a running agent, a quota reset, a build, him holding a phone).
   Say what each waits on and when; don't ask him to re-decide something already
   decided just to keep the loop going.
3. **`stop`.**

## 5. Close with a summary

End with a table: item, his choice, outcome (done / queued / skipped / left
open), covering every round. Number any remaining open items so he can run
`/steps` on them again.

## 6. Plan mode (`/steps plan [topic|file]`) — explicit only

Run only when the operator explicitly invokes `/steps plan`. Never offered
automatically, and a plain `/steps` never starts it.

1. **Read the material.** Read the plan or spec file if one is named. Scan the
   relevant code for the real design forks: `graft ask` and `graft skeleton`
   when graft is available, else Grep and Read.
2. **List 3-5 open decisions.** Genuinely open and non-obvious. Drop facts the
   code answers and decisions the operator has already made.
3. **Ask one per prompt**, with the prompt tool chosen in "Prompt tool" above.
   Recommended option first, marked `(recommended)`; each option one line with
   its trade-off; numbered per standing order 5. Act on each answer before the
   next prompt (section 2 and 3 apply).
4. **Write no code** before the interview ends.
5. **Then write the plan.** If the operator named a plan file, append
   `## Interview decisions (YYYY-MM-DD)` to it, with each decision and its
   answer. If no file was named, print that section in the reply. Then print
   the plan itself, about 25 lines, in this file's style.

## What this is not

1. Not an audit. `/loose` finds the loose ends and verifies each one, then calls
   `/steps` itself to walk them. `/steps` walks a list that already exists,
   wherever it came from.
2. Not a licence to widen scope. An option you recommend should close the item,
   not start new work he didn't ask for.
