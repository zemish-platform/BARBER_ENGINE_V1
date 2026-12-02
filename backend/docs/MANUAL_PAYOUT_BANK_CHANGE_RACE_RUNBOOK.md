# Manual payout sent before a bank change — operations runbook

Internal. For Finance admins (INDIA level) and the founder.

**When this applies:** an admin sent a payout by hand (bank transfer, UTR in hand) to the bank on a payout request. Before the result could be recorded, the system refused to record it:

- **Salon payout:** Approve (with UTR) returns **409 `PAYOUT_BANK_CHANGED`**. The request stays `REQUESTED`.
- **Field Agent payout:** Mark Paid returns **409 `PAYOUT_BANK_CHANGED`** or **403 `PAYOUT_KYC_INELIGIBLE`**. The request stays `PROCESSING`.
- **Either:** the Admin Panel shows "Bank verification mismatch or unavailable — do not pay this request until verified."

The guard works as designed: the request's bank is no longer the applicant's current verified payout bank, or the applicant is no longer payout-eligible. But the money may already have left the platform account. This runbook covers that gap.

The system has **no** special status or automatic correction for this case, and none should be invented. Every financial-record change below needs the explicit written approval given in step 5.

## 0. Stop — do not do these

1. **Do not reject a salon request** that was already paid by hand.
   - Reject releases the held funds back to the salon's available balance. The owner could then withdraw the same money again (double payment).
   - Leave it `REQUESTED`.
2. **Do not mark a Field Agent request PAID by any other means.** No direct database edit, and no re-approval after the KYC or bank is "fixed" just to get PAID through.
3. **Do not send a second transfer** to the new bank for the same request.
4. **Do not retry** a Field Agent request you marked FAILED until step 4 has proved the first transfer bounced.
5. **Do not paste full account numbers, PAN or Aadhaar** into tickets, chat or email.
   - Use the payout ID, masked account (last 4 digits), IFSC, amount and UTR.

A Field Agent request may be marked **FAILED** with the reason "Manual transfer sent before bank change — under review (ticket #…)". FAILED keeps the funds reserved: they are not returned to the agent's available balance, so this is safe.

## 1. Open an incident record (same day)

Record these:

- **Request:** payout request ID, applicant type (Salon / Field Agent), salon or agent code, amount.
- **Refusal:** time of the refused action, the admin who tried it, and the error code shown.
- **Transfer:** the admin who sent it, time sent, and UTR / bank reference.
- **Destination (from the request snapshot):** masked account (last 4 digits), IFSC, and beneficiary name. The Admin Panel payout detail shows these under "Payout goes to (snapshot at request)".

## 2. Collect evidence

1. **Platform bank statement or net-banking record** for the transfer: debit amount, date and time, UTR, beneficiary last 4 digits and IFSC. Export it as a PDF or screenshot.
2. **Bank-change timeline:**
   - In the KYC record's audit trail (Admin → KYC → applicant → **Audit** tab), find the `BANK_SUBMITTED` entry with "previous bank is no longer eligible".
   - Also check any later bank verification or KYC status change (rejected / expired / re-upload requested).
3. Put the transfer time beside the bank-change or KYC-change time. This proves which came first.

## 3. Verify the UTR

- The UTR on the bank statement must match the UTR the admin wrote down.
- The amount must match the request amount exactly.
- The beneficiary last 4 digits and IFSC must match the request snapshot, **not** the applicant's new bank.
- Any difference makes this a different incident (wrong amount or wrong account). Escalate it as a payment error under step 5.

## 4. Reconcile the outcome with the bank (T+1 to T+3 working days)

Check the platform account for a **return or reversal** of that UTR.

| Bank result | Meaning | Action |
|---|---|---|
| Transfer **returned / reversed** (e.g. old account closed) | No money reached the applicant | **Salon:** reject the request as normal (reason: "Transfer returned — bank changed"); the funds go back to the salon wallet. **Field Agent:** leave FAILED; the agent can request again to the verified bank. No ledger correction needed. |
| Transfer **credited** to the old account | The applicant was paid | Go to step 5. Leave the request as it is (Salon `REQUESTED`, Field Agent `FAILED`/`PROCESSING`). |
| Unclear after 3 working days | — | Ask the bank for a status letter for the UTR, keep the request as it is, and escalate. |

Contact the applicant through the official support channel only:

- Ask them to confirm they own the old account and received the credit.
- Do not reveal the old account details. Ask them to state the last 4 digits themselves.
- Record their answer in the incident.

## 5. Escalation and authorization of a ledger correction

A credited transfer means the payout record and the wallet must be made to match reality. This is a **financial record correction**.

**Who approves:** two people, in writing, on the incident:

1. the Finance owner (INDIA admin), **and**
2. the founder.

**The approval states:**

- the payout request ID;
- the UTR;
- the amount;
- the evidence from steps 2–4;
- the exact correction: "record request <ID> as paid with UTR <UTR> on <date>; held funds consumed, nothing released".

**Who executes:** engineering only, and only after approval.

- Use a reviewed, single-record correction run against that request ID.
- Keep its own audit entry (actor, approval reference, before/after values).
- Never run a bulk update. Never edit the database by hand from a shell.
- The correction must follow the existing lifecycle (Salon `REQUESTED → PAID`, Field Agent `PROCESSING → PAID`) and consume the held funds. It must not release them.

**Fallback:** if no supported correction path exists yet, the request stays held (no double payment is possible). The incident stays open, and engineering scopes the correction as a separate approved change.

**After the correction:**

- Confirm the applicant's wallet: no held balance for this request, and the available balance unchanged.
- Attach the final payout state to the incident and close it.

## 6. Prevention

- Before any manual transfer, open the payout detail. If the warning shows, **do not transfer**.
- Record the result (Approve with UTR, or Mark Paid) **immediately** after the transfer, not in a later batch. This keeps the window for this race small.
- Review every incident monthly. A repeat pattern needs a product decision, not an ad-hoc fix.
