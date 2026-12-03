# Portfolio publishing guide

Run the lab and add your own evidence before sharing. In `docs/my-investigation.md`, record the commands you ran, the results you observed, which event IDs explain Alex's alert, and what changed when you modified Ren's case. Include one screenshot of your own terminal output if you want a visual for LinkedIn. Mention AI assistance accurately when describing how you used the starter.

## GitHub

Extract the ZIP and upload the contents of the `soc-auth-triage` folder to a repository named `soc-auth-triage`, so the README appears on the repository home page. Add your investigation write-up and pin the repository to your profile.

## LinkedIn draft

I’m learning SOC analysis and practiced investigating suspicious sign-ins in a Python lab with synthetic authentication logs. I traced correlated alerts back to individual events, adjusted the detection thresholds, and documented what evidence I would need before escalating a suspected account compromise.

Repository · [add your GitHub link]

## Indeed résumé entry

**SOC Authentication Triage Lab | Personal project**

- Investigated synthetic authentication logs with Python and correlated repeated failures with subsequent successful sign-ins.
- Validated detection thresholds against sample events and documented alert evidence, potential false positives, and escalation criteria.

Use these drafts after completing the work they describe.

## Interview prompts

- Why would a successful login after repeated failures receive higher priority?
- Which event IDs support your decision, and which details are still missing?
- How does grouping by account and IP affect the alerts? How would you test a rule for failures spread across multiple accounts?
