# Buying AI that bills per outcome: a contract and dispute checklist

**What this is.** A short list of terms a buyer can ask for before signing or renewing, and
the steps for raising a disputed bill.

**What it isn't.** Legal advice. Have your own counsel turn any of it into contract language.

## Before you sign or renew

1. **Say what an outcome is.**
   - List the outcome types you pay for.
   - Say whether a conversation can be billed more than once.
2. **Decide on assumed resolutions.**
   - Some vendors bill a conversation as resolved when the customer simply stops replying.
     For example, Intercom's help center says a customer who doesn't ask for more help counts
     as a resolution ([Intercom][intercom]).
   - Decide whether you pay for those, and at what rate.
3. **Set a reopen window.** If the same conversation reopens within N hours, the outcome did
   not hold and is not billed.
4. **Set a return window.** If the same customer comes back within N hours, on any channel,
   the outcome is not billed.
5. **Name the events that cancel an outcome.** For example, a refund, an escalation or a
   chargeback within N hours. A refund the AI agent gave as the answer is the outcome
   working, not failing: say that those do not count.
6. **Exclude conversations where the customer asked for a person.**
7. **Get the data.** The vendor provides, each month and at no charge:
   - a conversation-level export with the outcome type, its time and whether the customer
     confirmed it;
   - an invoice at line level, carrying conversation ids.
8. **Keep the right to count.** You may count outcomes yourself or with a third party. The
   vendor's own validation does not replace your count.
9. **Agree a sample and a threshold.**
   - Each month, a sample of billed lines is reviewed.
   - If the share the review supports falls below an agreed level, the bill is adjusted for
     the month.
10. **Agree a dispute window.**
    - You have N days after an invoice to dispute lines.
    - The vendor answers within N days.
    - Disputed lines are credited or explained line by line.

## When a bill arrives

1. **Run the meter** on that month's export and invoice:
   `fiduciary meter run FOLDER --key KEY --out OUT`.
2. **Review the sample** in `sample.csv`, return it as `reviews.csv`, and run again.
3. **Send the vendor the disputed lines** from `lines.csv`, with the reasons and the event ids.
4. **Keep the evidence.** Keep `statement.json` and the input files together. Anyone holding
   both can rebuild every verdict with `fiduciary meter verify`, including the vendor.
5. **At renewal,** bring the month-by-month disputed share as evidence for the terms above.

[intercom]: https://www.intercom.com/help/en/articles/13513868-understanding-fin-outcomes
