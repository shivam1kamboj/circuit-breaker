# How it was built

My role is to decide the problem and then set up the workflow for it. I start from a board that has tickets for the AI tools to work on. I also create independent reviewers, so that no tool checks its own work. When a task is done, I ask for a brief and review the results and their interpretation. The AI tools (Claude Code and Google Antigravity) wrote much of the code.

[![Watch the workflow, 3 minutes, narrated](video/workflow.jpg)](https://shivam1kamboj.github.io/circuit-breaker/video/workflow.mp4)

*[Workflow video](https://shivam1kamboj.github.io/circuit-breaker/video/workflow.mp4) (3 minutes, [subtitles](video/workflow.srt))*

I call this workflow **Triple Point**. It can be installed in any project from [github.com/shivam1kamboj/triple-point](https://github.com/shivam1kamboj/triple-point).

## The roles

**The board** has three members. I am the owner, and I approve the tickets. The other two members are AI models running at high effort. One of them helps me plan the work, and the other one reviews the plan. A big decision is final when all three of us agree.

**The runners** are the AI coding tools, and there are at least two of them. One runner builds a ticket while the other one reviews a finished ticket. They can exchange these roles from one ticket to the next.

A small script keeps the rules of the board. For example, a runner can hold only one ticket at a time, and it cannot review a ticket that it worked on. If a ticket is sent back twice, I decide what happens next.

## The gate

The rule is that a review starts only after the gate is green. During this project the board tool did not enforce this rule. The reviewer ran the gate again on the exact commit. The gate is one command that runs all the tests. It also recomputes every stated number from the raw records and checks that they match. In this copy, the same checks run on every push ([checks.yml](.github/workflows/checks.yml)).

## One example: ticket T-002

A stolen session can switch roles and open new sessions even after it is blocked. The ticket was to follow these new sessions, and to test this with one run on AWS.

First, Claude Code built it and the run passed. The note said that the breaker had followed 181 new sessions, with a median of 4.7 seconds.

Then Antigravity reviewed the ticket and counted again from the raw record. It found that 179 of the 181 entries say "chased 0", which means that nothing new was blocked in them. Only 2 entries were real, and they took 4.2 and 4.9 seconds.

The code was correct, but the interpretation in the note was wrong. Therefore, the ticket was sent back. The note now says n = 2 and also shows the old number, so that the correction is visible ([the note](notes/phase2_step2_sts_window.md)). The second review passed it.

You can repeat this count from the main folder:

```bash
python3 -c "
import json
hops = json.load(open('data/step4_auto_20261217-142816.json'))['hops']
chased = [h['action'] for h in hops if str(h.get('action')).startswith('chased ')]
real = [a for a in chased if not a.startswith('chased 0')]
print(len(chased), 'entries,', len(real), 'real')"
```

It prints `181 entries, 2 real`. The ticket with both reviews is in [workflow/](workflow/README.md). One run is not enough to state a typical time, so the full study has 20 trials ([the 20 trials](notes/phase2_step3_trials.md)).

## What I learned

The independent review was the most useful part of this workflow. In the example above, the mistake was in the interpretation of the result, and the tests could not see it. The reviewer found it by computing the number again from the raw data.

It also helps to limit the review rounds. Otherwise, two AI tools can keep suggesting small changes to each other.
