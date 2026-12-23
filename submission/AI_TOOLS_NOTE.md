# AI tools: what I used, and where they helped or hurt

## Used

- **ChatGPT** helped me write the detailed first prompt: the brief for the coding agent.
- **Claude Code with Claude Opus 5.6** wrote the code, tests and docs from that brief, one phase at a time. I approved
  each phase before the next. It also drafted the three submission documents, which I reviewed and corrected.
- **Inside the prototype,** Claude Opus 5.6 looks for vulnerabilities and Claude Sonnet 5.6 tries to disprove them.

## Helped

- **Building step by step.** This is where it helped me most. It built the project in small parts that I could
  try, question and approve one by one.
- **Testing its own work.** It wrote tests, tried real packages and broke its own code on purpose. That exposed mistakes
  which looked fine on paper.
- **Thinking like an attacker.** The brief asked for safe handling of hostile packages. It went further and found tricks
  the brief did not mention, such as damaged archives that hide files from the scan.
- **Being challenged.** When I asked it to argue against our own choices, it found real weak spots, and the decisions got
  better.

## Hurt

- **Wording and visuals.** This is where it hurt most. First drafts were crowded and too technical, and the documents and
  reports needed many rounds of feedback before they were clear to a reader.
- **Following instructions too literally.** One careless rule in a prompt made the model ignore real problems without
  saying so. Now it must also explain what it chose not to report.
- **Inconsistent answers.** The same question can get a different answer the next time. That is why ordinary code checks
  the evidence, and a person makes the final call.

## What I take from it

**AI finds, I decide.** It checked its own work well, through tests and real model calls, and it brought me the problems
it found. I decided what mattered, what to change and what to leave out. That split worked well, and the product design
follows the same idea: AI suspects, a person confirms.
