# SOC-001 · Suspicious authentication sequence

**Environment** Synthetic authentication lab  
**Priority** High for analyst review  
**Disposition** Suspicious successful login. Account compromise remains unconfirmed.

| Time (UTC) | Evidence | Finding |
| --- | --- | --- |
| 09:02:00–09:04:00 | E03–E07 | Five failures for Alex from 198.51.100.24. AUTH-01 fires at 09:04:00. |
| 09:04:30 | E08 | Alex succeeds from the same IP, 30 seconds after the fifth failure. AUTH-02 fires. |
| 09:05:00 | E09 | Alex succeeds from a second IP. Compare both sessions during triage. |
| 09:08:00–09:10:00 | E10–E14 | Five failures for Ren from 203.0.113.19. AUTH-01 fires at 09:10:00. |
| 09:16:00 | E15 | Ren succeeds six minutes after the last failure. The five-minute correlation window has elapsed. |

## Analyst assessment

Alex's successful login raises the priority because the same account and IP are associated with the preceding failure burst. A legitimate user correcting a password could produce the same sequence. Ren's failure burst warrants review at medium priority under this policy. Maya's single failure and subsequent success remain below the threshold.

## Follow-up in a real SOC

- Check MFA outcome, device identity, session ID, and user sign-in history for Alex at the two timestamps.
- Review post-login activity for unusual changes to credentials, roles, or account settings. Preserve the relevant logs and verify the sign-in with the user through an approved channel.
- Escalate if corroborating evidence indicates unauthorized access. Coordinate session revocation and credential reset through the incident-response process if containment is authorized.

The synthetic dataset ends with authentication results. MFA, session activity, business impact, and containment outcomes are unknown.
