# The workflow, as files

The files as they were used in this project. The automatic gate check in board.py was added after the first release. The story is in [HOW_IT_WAS_BUILT.md](../HOW_IT_WAS_BUILT.md). To use the workflow yourself, install the general version, [Triple Point](https://github.com/shivam1kamboj/triple-point).

- `control/tools/board.py`: the board. Tickets are text files; this script is the only thing that changes their status, so every tool follows the same rules.
- `control/tools/test_board.py`: its tests.
- `control/tools/gate.sh`: the quality gate, as used in the private repository (some paths in it exist only there).
- `control/playbooks/`: what a builder and a reviewer may and must do.
- `control/tickets/T-002-...md`: one real ticket with both rounds of review. Commit numbers in it refer to the private repository.

Try it from the main folder:

```bash
CBPOC_ROOT=workflow python3 workflow/control/tools/board.py check --no-write
python3 -m pytest -q workflow/control/tools
```
