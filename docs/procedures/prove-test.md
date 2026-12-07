# Prove a test can fail

The user names a test, or the tests added in the working tree. For each one:

1. **Find the fix it guards:** the lines in the diff that the test exists
   for. If there's no fix (a new feature), choose a small behavioral mutation
   that leaves the code compilable but violates the intended outcome.
2. **Preserve the starting state.** Inspect staged, unstaged and untracked
   changes. Prefer an isolated worktree or copy containing the exact candidate
   code and tests, including relevant uncommitted changes. Do not copy secrets.
   A worktree at HEAD alone does not include an uncommitted fix or test.
   If working in place, save exact recoverable copies of affected files outside
   the tracked tree and record the initial diffs and status. Keep the index
   unchanged. Do not use `git stash` or destructive reset/checkout commands.
3. **Establish a passing baseline.** Run the selected test on the fixed code,
   with the required features. Check the output confirms the intended test ran.
   If it does not pass, report the blocker before mutating anything.
4. **Put the bug back.** Revert or break only the selected production behavior;
   leave the test and its assertions unchanged.
5. **Run the same test command.** It must fail for the expected assertion or
   behavioral reason. A compilation error, missing dependency, unrelated
   timeout or zero matching tests does not prove the test catches the bug.
6. **Restore on every exit path**, including a failed command or interrupted
   attempt. Restore only your mutation, preserving any concurrent edits. If
   those edits overlap, compare against the saved copy rather than overwriting
   the file. Keep recovery copies until restoration is verified.
7. **Verify restoration and rerun.** Compare affected files with the saved
   candidate and check staged and unstaged diffs against the initial state.
   Run the same command again and confirm the intended test passes. In an
   isolated copy, also confirm the original workspace was not changed.

Report a table:

| Test and command | Bug put back | Expected failure observed? | Failure message | Restored and passing |
|---|---|---|---|---|

A test that still passes with the bug back does not demonstrate detection of
that mutation. Check that the mutation actually reintroduced the bug before
concluding the test is inadequate. Report unproven or blocked attempts honestly,
and propose a stronger assertion or mutation when needed.
