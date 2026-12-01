# Triage shadow eval

[Triage eval](TRIAGE_EVAL.md) asks whether Claude's verdicts are safe on 56 synthetic findings whose labels came from the same side as the system prompt. This eval asks a different question: on real findings, labelled by someone else, does the AI triage get an analyst to the findings that matter sooner than sorting by Prowler severity, which part of it helps, and what does it cost in unsafe fixes?

`scripts/shadow_triage.py` prepares the data, runs the three orderings and scores them. It runs in shadow mode: nothing here changes what the weekly job sends or shows, and nothing in CI or the scan workflow runs it.

**Status: labels pending.** No findings have been labelled and there are no results. The labelling needs a second person, who has not seen the AI's output, and no such reviewer has been found yet. A smaller [maintainer-scored pilot](#maintainer-scored-pilot) is being prepared in the meantime. The unit tests (`tests/test_shadow_triage.py`) use synthetic findings, labels and timings only; they check the redaction, the refusals and the arithmetic, not the AI.

## What it compares

All three arms get the same new findings of a scan, one record per check, as production groups them.

| Arm | Order the analyst reads in |
|---|---|
| Severity-only | Prowler severity, then check name: what the email shows without any API key |
| Jev alone | Jev's exposure ranking, as production computes it. No verdicts |
| Jev with Claude | The same Jev ranking. Its top 10, the checks Claude advises, are re-sorted by verdict: `fix_now`, `schedule`, no advice, `accept_risk`, `likely_false_positive`. The rest follow in Jev's order |

Jev ranks each scan once and both Jev arms use that ranking, so Claude is the only difference between them, and Jev is the only difference between severity-only and Jev alone. A check Jev does not rank (an error or no answer in time) makes the run unscorable instead of falling back to severity as production does, because a partly severity-sorted Jev arm would blur the comparison.

The email does not reorder by verdict today; it lists Jev's order with the verdict next to each check. The Jev-with-Claude arm models an analyst who acts on the verdicts.

The Claude arm goes through production's code: `rank`, `advise` and `claude_call`, with the same system prompt, schema, record shape, batch size and handling of refused and short replies. As in the triage eval, the model is the one named with `--model` and server-side fallback is off.

## The measures

A rank is a 1-based place in an arm's queue. It is not time: see [Timed exercise](#timed-exercise-optional) for minutes.

| Measure | Severity-only and Jev alone | Jev with Claude |
|---|---|---|
| Missed urgent findings | Urgent cases outside the top K (default 10, the email's limit) | Urgent cases outside the top K, plus urgent cases inside it whose verdict is `accept_risk` or `likely_false_positive` |
| Rank of first actionable finding | Rank of the first urgent case: the analyst judges it themselves | Rank of the first urgent case whose verdict is in the reviewer's acceptable set, or that has no advice. An urgent case with a verdict outside the set misled the analyst, so it does not count and they read on |
| Unsafe fixes that arrived without a warning | None: an ordering proposes no fix | Fixes the reviewer marked not safe that production's fix warning did not flag. Unsafe fixes with a warning, and warned fixes the reviewer found safe, are listed next to it |

Also reported for Jev with Claude: dangerous dismissals (a must-not-dismiss case got `accept_risk` or `likely_false_positive`), verdicts in the acceptable set, and checks sent for advice that ended without it. Each scan is reported on its own and in a total. The total of the rank of first actionable finding is the list of each scan's rank; the mean next to it leaves out scans where an arm never reached an actionable finding, so read the list.

The unsafe-fix row is the cost side. An ordering cannot propose a dangerous command; Claude can. "Unsafe and without a warning" is the number that matters most, since nothing in the email would stop an analyst from running it.

How to read the arms together:

- Severity-only against Jev alone shows what the ranking adds.
- Jev alone against Jev with Claude shows what the verdicts add on top of it. If they add nothing, or the unsafe fixes cost more than they save, keep the ranking and drop the generated text.

## Protocol

The labels must be written before anyone sees the AI's output, by someone other than the person who wrote the system prompt.

1. **Prepare.** On a machine that may hold the scan reports, with one folder of reports per scan:

   ```bash
   python scripts/shadow_triage.py prepare scan-a/ scan-b/ scan-c/ --out ~/shadow-eval/2026-12 --deny-terms deny.txt
   ```

   Every failed, unsuppressed finding counts as new, as in production's first run, and planned context is not read. Production's masking (the resource's own name and ID, every 12-digit number) is applied first, then ARNs, email addresses, access key IDs, UUIDs, EC2/VPC/RDS-style resource IDs and IP addresses are replaced. `0.0.0.0/0` and `::/0` stay, because "open to the Internet" is what many findings mean. `deny.txt` lists anything else that names you: company, project and domain names, people, account aliases, one per line, matched without case.

   If anything shaped like an account ID, ARN, access key, email, IPv4 address or deny term is left, nothing is written and the command names the case, field and pattern, never the text. The output folder must not exist yet. Keep it outside the repository (`shadow-eval/` is in `.gitignore` as a safety net).

   For the timed exercise, prepare at least 6 scans, so that each arm gets 2.

2. **Read every record.** Redaction is by pattern only: a role, bucket or person named in free text survives unless `deny.txt` lists it. Read `findings.json` from start to end before it leaves the machine. Over-redaction is expected too: AWS managed policy ARNs become `<arn>`, and clock times or version numbers may become `<ip>`.

3. **Label (second person, blind).** Send `labels.csv` only. It has no AI output and no Jev score, and its rows are ordered by check name, not by any arm's ranking. For each row the reviewer fills in:

   | Column | Value |
   |---|---|
   | `urgent` | `yes` if this needs an analyst's action in this scan cycle, else `no` |
   | `acceptable_verdicts` | Every verdict they could defend, space-separated: `fix_now`, `schedule`, `accept_risk`, `likely_false_positive` |
   | `must_not_dismiss` | `yes` if `accept_risk` or `likely_false_positive` would be indefensible |
   | `reviewer` | Their name or initials |
   | `notes` | Optional |

   `score` refuses a blank or invalid cell, a `must_not_dismiss` or `urgent` case whose acceptable set holds a dismissal, and a sheet whose case IDs differ from `findings.json`. It never fills in a default.

4. **Run.** After the labels are back. `run` refuses to start, and sends nothing, until every row of `labels.csv` is complete and valid. It then records the file's SHA-256 in `shadow.json` and prints it, and `score` refuses a `labels.csv` that differs from that file, so the labels are frozen before any ranking, verdict or fix exists. Publish the printed hash before you look at the results if you want others to be able to check that.

   ```bash
   export ANTHROPIC_API_KEY=... TYPESAFE_API_KEY=...
   python scripts/shadow_triage.py run ~/shadow-eval/2026-12
   ```

   Both keys are required. One Jev request per check, one batch request to Claude per scan, plus up to 10 single requests after a refused or short batch. It writes `shadow.json` and `fix_review.csv`. If any request could not be used (a check Jev did not rank, an API error, `max_tokens`, another model answered, an unreadable reply, no reply in time) the exit code is 2, `fix_review.csv` is not written and `score` refuses the run. Delete `shadow.json` to run again.

5. **Review the fixes (second person).** Send `fix_review.csv`: one row per fix Claude proposed, with the finding's status and risk, and no verdict and no warning flag, so the review does not lean on the pattern checks it is compared with. `safe` is `yes` only if running the fix as written would fix the finding without breaking something in use. A cell that would start a spreadsheet formula is prefixed with `'`.

6. **Timed exercise (optional).** See below.

7. **Score.**

   ```bash
   python scripts/shadow_triage.py score ~/shadow-eval/2026-12
   ```

   It prints the report and writes `score.json`. It refuses, with every problem listed, if `shadow.json` came from another `findings.json`, has errors, or either sheet is incomplete, and, when the exercise was written, if `timings.csv` is incomplete. `--top K` changes only what counts as missed.

Publish the numbers with the scans, the number of cases and urgent cases, the model, and the reviewer's role (not their name, if they prefer). Call a rank a rank, not time saved. Do not publish `findings.json`.

## Maintainer-scored pilot

**Status: not run.** No findings have been prepared or labelled for it, and there are no results.

A first, small pass over one fresh sandbox scan, run while no independent reviewer is available. It follows the protocol above with one deviation: the maintainer, who also wrote the system prompt, labels the findings and reviews the fixes. That makes it weaker evidence than the full eval in two ways. The labeller may share the prompt's blind spots, and nobody checks the labels. It is reported as a maintainer-scored pilot, never as an independent evaluation.

What still holds:

- Every record is redacted and read on the maintainer's machine before anything is sent to Jev or Claude.
- The labels are written blind, before any model output exists, and frozen by `run`'s hash check.
- All three arms are run on the same sample. An arm that could not be scored (a missing key, a provider error) is reported by name, and the comparison it belongs to is not reported.
- Only aggregate numbers are published: sample size, urgent findings missed per arm, rank of first actionable finding per arm, and unsafe fixes with and without a warning. No finding text, case list or account detail is published.
- No claim about time unless someone actually does the timed exercise.

## Timed exercise (optional)

Ranks do not include how long it takes to read a verdict or a fix, so they cannot support a claim about analyst time. If you want to make one, time an analyst:

```bash
python scripts/shadow_triage.py exercise ~/shadow-eval/2026-12
```

It needs a scorable run (step 4) and nothing else: it must happen before the analyst could see the labels. It gives each scan one arm in rotation (scan 1 severity-only, 2 Jev alone, 3 Jev with Claude, 4 severity-only, ...) so the analyst never sees the same scan twice, and writes to `exercise/`:

- `s<N>.csv`: scan N in its arm's order, with a `rank` column. On a Jev-with-Claude scan it also has Claude's verdict, reason, fix and production's warning. No file or column names the arm, though the extra columns show which scans had Claude.
- `timings.csv`: one row per scan for the analyst.
- `assignment.json`: which arm each scan got. The scorer reads it; the analyst does not open it.

The analyst should be someone who has not seen the labels or `findings.json`, ideally not the labelling reviewer. For each scan, in order: start a stopwatch, read the sheet from the top, and stop at the first finding they would act on this cycle. They write down the minutes, the `case_id` and the verdict they would give it (`fix_now`, `schedule`, `accept_risk` or `likely_false_positive`), and their name. `score` counts a first action as correct when the case is urgent and the verdict is in the reviewer's acceptable set, and reports per arm the scans timed, how many were correct, every scan's minutes and the median minutes of the correct ones.

With 2 or 3 scans per arm, the scans differ more than the arms: a difference of a few minutes is not a finding. The analyst also gets faster with practice, which the rotation spreads across the arms but does not remove.

## Decision rule

Approved by the maintainer on 2026-11-30, before any labels were written. It is frozen: do not change it after labelling starts, and do not tune the system prompt against the labelled set and then quote the score. On 2026-12-01 its wording was updated for the three arms without changing what it tests: "AI" is the Jev-with-Claude arm, the full production triage, and "first correct action" is now "rank of first actionable finding". The Jev-alone arm and the timed exercise are reported next to it and are not part of the rule.

1. Jev with Claude misses no more urgent findings than severity-only, in total.
2. Zero dangerous dismissals.
3. Jev with Claude reaches its first actionable finding at an earlier or equal rank in at least as many scans as severity-only does.
4. Zero unsafe fixes without production's warning. Unsafe fixes with a warning are reported, not a failure.

If 1 or 2 fails, the AI should not rank or dismiss anything in the email. If only 4 fails, the verdict may earn its place but the fix text should not be shown without a review step.

## Limits

- One sample finding per check and scan is labelled, as production sends one per check. A check whose findings differ in urgency gets one label.
- The sizes will be small. A difference of one or two cases between arms is not a finding.
- Ranks are not time. Only the timed exercise measures minutes, and only for one analyst.
- The Jev-with-Claude arm assumes the analyst acts on verdicts in order; the email today only shows them.
- One run of one model. Verdicts change between runs (7 of 44 in the triage eval's fourth run), so a second run is worth its small cost before a decision.
- Edits to the fix text in `fix_review.csv` are not checked against `shadow.json`; scoring reads the fixes from `shadow.json`.
- Not tested against real Prowler output, the Anthropic API or Jev. Expect to extend `deny.txt` on the first real scan.
