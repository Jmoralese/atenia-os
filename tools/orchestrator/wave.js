export const meta = {
  name: 'atenia-wave',
  description: 'AtenIA OS: run one wave of backlog tasks through implement, test, review, fix and integrate',
  phases: [
    { title: 'Build', detail: 'implement each task in its own worktree and open a PR' },
    { title: 'Test', detail: 'independent tests from acceptance checks' },
    { title: 'Review', detail: 'adversarial review and security audit, converging fix rounds' },
    { title: 'Integrate', detail: 'rebase, gates, CI, squash-merge, file follow-ups' },
  ],
}

const REPO = 'C:/code/atenia-os'
const COMMON = `
Repository: ${REPO} (GitHub: Jmoralese/atenia-os, public since 2026-11-29). Always use absolute paths.
Before anything else read ${REPO}/CLAUDE.md and ${REPO}/docs/process/ENGINEERING.md; they are binding (gates, Git flow, commit trailers, dev environment via WSL Ubuntu-24.04 + Docker, scripts/dev.sh).
Task definitions live in ${REPO}/plan/backlog.yaml. Never edit anything under plan/.
Architecture decisions: ${REPO}/docs/adr/ on main. ${args.adr_note || ''}
A gate or tool that does not exist yet is skipped and you say so explicitly; never pretend a gate ran.
Open GitHub issues labelled "follow-up" (gh issue list --label follow-up --state open) record real problems raised in earlier reviews. Builders: resolve the ones that belong to your task's area and reference them with "Closes #N" in the PR. Reviewers: an unresolved follow-up that this task was the right place to fix counts as a missing acceptance check.
The WSL VM has 8 GB of RAM (the Windows host has 16 GB and froze twice when WSL took more) shared by up to four parallel tasks: give QEMU guests at most 2 GB, never run more than one ISO or packages build at a time (check docker ps and pgrep qemu first and wait if another is running), and keep cargo at its configured 4 jobs. If a build crashes with a corrupted incremental cache, delete /target/debug/incremental and retry. Filesystem race and stress tests run only on a tmpfs such as /dev/shm, never on the WSL ext4 disk: on 2026-11-29 such races made the WSL kernel report a corrupt directory and remount the disk read-only. If the kernel log shows an EXT4-fs error, stop the wave and report it. Name every scratch file after your task (T0xx-...), because parallel tasks share the scratchpad and one overwrote another's file in wave 8.
GitHub Actions runs again (the repository is public since 2026-11-29). A PR merges only with green CI on its final head plus the local gates its task requires; state in the PR the exact scripts/dev.sh check and VM scenario results you ran.
Write files with the editor tools rather than shell heredocs (Windows host; backslashes in heredocs get mangled). Keep LF line endings.`

const FINDING = { type: 'object', properties: { file: { type: 'string' }, line: { type: 'number' }, problem: { type: 'string' }, fix: { type: 'string' } }, required: ['problem', 'fix'] }
const BUILD_SCHEMA = {
  type: 'object',
  properties: {
    status: { type: 'string', enum: ['pr_open', 'blocked', 'needs_decision'] },
    branch: { type: 'string' }, worktree: { type: 'string' }, pr_url: { type: 'string' },
    summary: { type: 'string' },
    evidence: { type: 'array', items: { type: 'object', properties: { command: { type: 'string' }, result: { type: 'string' } }, required: ['command', 'result'] } },
    blocker: { type: 'string' },
  },
  required: ['status', 'summary', 'evidence'],
}
const TEST_SCHEMA = { type: 'object', properties: { tests_added: { type: 'array', items: { type: 'string' } }, failures: { type: 'array', items: { type: 'string' } }, summary: { type: 'string' } }, required: ['tests_added', 'failures', 'summary'] }
const VERDICT_SCHEMA = {
  type: 'object',
  properties: {
    approve: { type: 'boolean' },
    blocking: { type: 'array', items: FINDING },
    follow_ups: { type: 'array', items: FINDING, description: 'Real problems that do not block this PR; each becomes a GitHub issue' },
    nonblocking: { type: 'array', items: { type: 'string' } },
  },
  required: ['approve', 'blocking', 'follow_ups', 'nonblocking'],
}
const FIX_SCHEMA = { type: 'object', properties: { status: { type: 'string', enum: ['fixed', 'blocked'] }, summary: { type: 'string' }, evidence: { type: 'array', items: { type: 'string' } } }, required: ['status', 'summary'] }
const MERGE_SCHEMA = { type: 'object', properties: { merged: { type: 'boolean' }, sha: { type: 'string' }, ci: { type: 'string' }, issues: { type: 'array', items: { type: 'string' } }, notes: { type: 'string' } }, required: ['merged', 'notes'] }

const ROLE_FILE = { architect: 'architect.md', implementer: 'implementer.md', integrator: 'implementer.md', tester: 'tester.md', docs: 'docs-writer.md' }
const MAX_FIX = 4

const CONVERGE = (prev) => `
This is a re-review after fix rounds. Previously raised blocking findings (all rounds) are listed below. Your job, in order:
1. Verify each previous blocking finding is really fixed. An unfixed or badly fixed one stays blocking.
2. A NEW problem is blocking only if it is (a) a concrete, exploitable security hole or a correctness bug with a stated scenario, (b) a contradiction between documents or between code and an ADR, or (c) a missing acceptance check. Everything else that is real goes to follow_ups (it becomes a tracked GitHub issue for the task that implements that area). Do not hold the PR hostage to an ever-growing list: depth beyond this task belongs to T003 (threat model), T025 (adversarial suite) and the implementing tasks.
Previous findings:
${JSON.stringify(prev.map(f => ({ file: f.file, line: f.line, problem: (f.problem || '').slice(0, 400) })), null, 1)}`

const tasks = args.tasks

const results = await pipeline(
  tasks,
  // ---- Build (or resume an open PR)
  async (t) => {
    if (t.resume) return { status: 'pr_open', branch: t.resume.branch, worktree: t.resume.worktree, pr_url: t.resume.pr_url, summary: 'resumed from a previous wave', evidence: [], resumed: true }
    return agent(`${COMMON}

Act as the role defined in ${REPO}/.claude/agents/${ROLE_FILE[t.role]} — read it and follow it.${t.role === 'integrator' ? ` You own the build system for this task (see ${REPO}/.claude/agents/integrator.md), but you do NOT merge.` : ''}
Your task: ${t.id} "${t.title}" from plan/backlog.yaml. Branch: task/${t.id}-${t.slug}. Worktree: ${REPO}/.worktrees/${t.id}, created from origin/main.
Meet every acceptance check. Then commit, push and open a PR (gh pr create --base main) titled in Conventional Commits form, ending with "(${t.id})". Do not merge.
${t.note || ''}`, { label: `build:${t.id}`, phase: 'Build', schema: BUILD_SCHEMA })
  },

  // ---- Test
  async (b, t) => {
    if (!b || b.status !== 'pr_open') return { build: b, test: null }
    if (b.resumed || t.role === 'docs' || t.role === 'architect' || t.role === 'tester') return { build: b, test: null }
    const test = await agent(`${COMMON}

Act as the role defined in ${REPO}/.claude/agents/tester.md — read it and follow it.
Task ${t.id} "${t.title}". Implementation on branch ${b.branch}, worktree ${b.worktree || REPO + '/.worktrees/' + t.id}, PR ${b.pr_url}.
Implementer summary: ${b.summary}
Strengthen the tests against the acceptance checks, run them, commit and push to the same branch. Do not fix product code; report failures.`, { label: `test:${t.id}`, phase: 'Test', schema: TEST_SCHEMA })
    return { build: b, test }
  },

  // ---- Review + converging fix rounds
  async (r, t) => {
    const b = r.build
    if (!b || b.status !== 'pr_open') return { ...r, review: null, approved: false }
    const wt = b.worktree || REPO + '/.worktrees/' + t.id
    let pending = []
    if (r.test && r.test.failures && r.test.failures.length) pending = r.test.failures.map(f => ({ problem: 'Test failure: ' + f, fix: 'Fix the product code so the test passes (do not weaken the test).' }))
    let history = []
    let pendingFile = null
    if (t.resume) { pendingFile = t.resume.pending_file; history = [{ problem: 'Read the JSON file ' + t.resume.pending_file + ': every entry in "pending" and "previous_rounds" was raised as blocking in earlier rounds; verify each is fixed.' }] }
    let rounds = 0, last = null, followUps = []
    while (true) {
      if (pending.length || pendingFile) {
        if (rounds === MAX_FIX) break
        rounds++
        const what = pendingFile ? `Read the JSON file ${pendingFile}: resolve every finding in "pending" (the "previous_rounds" entries were already fixed; do not regress them).` : `Resolve every one of these blocking findings:\n${JSON.stringify(pending, null, 2)}`
        const fix = await agent(`${COMMON}

Act as the role defined in ${REPO}/.claude/agents/${ROLE_FILE[t.role]} — read it and follow it.
Task ${t.id} "${t.title}", branch ${b.branch}, worktree ${wt}, PR ${b.pr_url}. First bring the branch up to date with origin/main (merge or rebase) so the current gates run.
Fix round ${rounds}/${MAX_FIX}. ${what}
Fix properly: no hacks, no weakened checks, no claims the design does not back. Re-run the gates, commit and push. Update the PR description to match the current head.`, { label: `fix${rounds}:${t.id}`, phase: 'Review', schema: FIX_SCHEMA })
        pendingFile = null
        if (!fix || fix.status === 'blocked') return { ...r, review: last, approved: false, rounds, follow_ups: followUps, blocked: fix ? fix.summary : 'fix agent failed' }
      }
      const conv = (rounds > 0 || t.resume) ? CONVERGE(history) : ''
      const diff = `git -C ${REPO} fetch -q origin && git -C ${REPO} diff origin/main...origin/${b.branch}`
      const reviewers = [() => agent(`${COMMON}

Act as the role defined in ${REPO}/.claude/agents/reviewer.md — read it and follow it. You are read-only on code.
Review PR ${b.pr_url} for task ${t.id} "${t.title}" (branch ${b.branch}; diff: ${diff}).
${conv}`, { label: `review${rounds}:${t.id}`, phase: 'Review', schema: VERDICT_SCHEMA })]
      if (t.security_review) reviewers.push(() => agent(`${COMMON}

Act as the role defined in ${REPO}/.claude/agents/security-auditor.md — read it and follow it. You are read-only on code.
Audit PR ${b.pr_url} for task ${t.id} "${t.title}" (branch ${b.branch}; diff: ${diff}).
${conv}`, { label: `security${rounds}:${t.id}`, phase: 'Review', schema: VERDICT_SCHEMA }))
      const verdicts = (await parallel(reviewers)).filter(Boolean)
      last = verdicts
      pending = verdicts.flatMap(v => v.blocking || [])
      followUps = followUps.concat(verdicts.flatMap(v => v.follow_ups || []))
      history = history.concat(pending)
      if (verdicts.length === reviewers.length && pending.length === 0 && verdicts.every(v => v.approve)) return { ...r, review: verdicts, approved: true, rounds, follow_ups: followUps }
      if (verdicts.length < reviewers.length && pending.length === 0) pending = [{ problem: 'A reviewer failed to return a verdict', fix: 'Nothing to change; re-review.' }]
    }
    return { ...r, review: last, approved: false, rounds, follow_ups: followUps, open_blocking: pending, blocked: `Blocking findings remain after ${MAX_FIX} fix rounds` }
  },

  // ---- Integrate
  async (r, t) => {
    if (!r || !r.approved) return { id: t.id, ...r, merge: null }
    const fu = (r.follow_ups || []).map(f => ({ file: f.file, problem: f.problem, fix: f.fix }))
    const merge = await agent(`${COMMON}

Act as the role defined in ${REPO}/.claude/agents/integrator.md — read it and follow it.
Integrate PR ${r.build.pr_url} (task ${t.id}, branch ${r.build.branch}, worktree ${r.build.worktree || REPO + '/.worktrees/' + t.id}). The review${t.security_review ? ' and security' : ''} verdicts approved it.
A check that failed before 2026-11-29 18:00 UTC with the annotation that the job was not started (GitHub billing) never ran: re-run it with gh run rerun and wait for the result. If the PR still has no CI checks, say so and proceed only after re-running scripts/dev.sh check on the final head (after any rebase) and, when the task has a VM scenario and the rebase changed code, that scenario too; post the results as a PR comment before merging. A job that ran and failed is red: never merge it. Other tasks of this wave may merge before you: rebase as needed.
Squash-merge with a Conventional Commits subject ending in "(${t.id})" and the trailers from ENGINEERING.md.
${fu.length ? `After merging, file each of these follow-ups as a GitHub issue (gh issue create, label "follow-up", create the label if missing; title prefixed with the area; body with problem, suggested fix, and "Raised in review of ${t.id}"). Merge near-duplicates into one issue:\n${JSON.stringify(fu, null, 1)}` : ''}
Finally: git -C ${REPO} checkout main && git -C ${REPO} pull --ff-only (the main checkout must stay clean).`, { label: `merge:${t.id}`, phase: 'Integrate', schema: MERGE_SCHEMA })
    return { id: t.id, ...r, merge }
  },
)

return results.map((r, i) => r ? {
  id: tasks[i].id,
  build_status: r.build ? r.build.status : 'agent_failed',
  pr: r.build ? r.build.pr_url : null,
  summary: r.build ? (r.build.summary || '').slice(0, 1500) : null,
  blocker: (r.build && r.build.blocker) || r.blocked || null,
  open_blocking: r.open_blocking || [],
  test_failures: r.test ? r.test.failures : [],
  approved: !!r.approved,
  rounds: r.rounds || 0,
  follow_ups: (r.follow_ups || []).length,
  merged: r.merge ? r.merge.merged : false,
  issues: r.merge ? (r.merge.issues || []) : [],
  merge_notes: r.merge ? (r.merge.notes || '').slice(0, 1200) : null,
} : { id: tasks[i].id, build_status: 'pipeline_dropped' })
