# Agent inbox recovery and admission pacing

Queue-mode agents keep a private, atomic inbox journal scoped to their exact relay URL and agent identity. Admission is persisted after the current author policy and subscription rule pass and before queue dispatch. A successful turn retires only its own dispatched and acknowledged-steer inputs, never a newer request still waiting in that channel. Failure, process exit, or a failed checkpoint leaves inputs available for recovery. An owner cancel or rotation retires the active inputs it explicitly discards.

On restart, pending events pass through the ordinary current membership, author and rule checks again. The live subscription also resumes from the last recorded input timestamp, bounded to the last 72 hours, to cover the downtime gap. Completed event IDs suppress duplicate delivery; pending events retain their original identity and chronological order. Old lifecycle commands are not applied to a newly started session. Non-queue delivery modes retain their existing semantics.

The default directory is `.buzz-recovery` under the harness working directory. `BUZZ_ACP_RECOVERY_DIR` can select a durable local directory. On Unix, a nonblocking exclusive scope lock prevents two processes writing the same inbox, directories are private and files are owner-readable/writable only. A malformed or full journal and a failed write are surfaced as errors; the prior durable file is preserved. No credential is stored in the journal. Pending private messages remain private local data.

Recovery is at least once, not a grant to repeat an external effect. Before resuming, the agent must check the latest human instructions, source record, destination and receipt; reuse the established idempotent filing path. An unknown interrupted side effect requires reconciliation. A turn success is an input-processing receipt, not proof that a client artifact exists or a message was seen. Artifact storage readback and notifying receipts remain required separately.

The relay rate-limit hint is a minimum wait, with only additional jitter. Live and retried observer frames share a paced 60-send/minute budget, reserving admission for actual replies. Subscription recovery, typing and user messages keep their existing authentication and access checks; relay quotas are not increased.

After the live author gate, owner and explicitly allowlisted human requests take queue priority over routine workflow traffic. Human-only batches avoid burying those requests in an automation backlog; routine requests remain queued. Verified routine workflows do not steer an active turn in default Steer mode, so repeated scheduled pickups cannot continually extend its deadline. Explicit interrupt modes retain their existing behavior. Priority adds no authority.

## Verifying replies to human requests

Use `BUZZ_ACP_REQUIRE_HUMAN_REPLIES_IN` with a comma-separated list of exact channel UUIDs and both queue modes enabled. An owner or allowlisted human request in those channels gets its own turn. The relay must store an agent-signed reply directly referencing the request and mentioning that human before the normal success is recorded. Scheduled workflow turns continue without requiring a chat reply.

An unconfirmed reply stays in the inbox. The harness checks the relay before asking the agent to recover the answer. A publication-only turn can look up existing receipts and report the result. A failed or truncated query delays recovery. If the repair ends without a reply, the harness can post a fixed failure notice to the original requester, with no model text or client details. A verified chat reply is evidence of delivery. Recap filing still requires its own artifact readback.

## Regression evidence

- A restart restores pending requests and suppresses completed IDs.
- A newer queued request survives completion of the previous turn.
- Adapter steer acknowledgement is not task completion; a failed turn keeps both inputs.
- A failed atomic save preserves the last durable state.
- Relay and principal scopes stay separate, with a single writer per Unix scope.
- Retry hints never shorten the server's wait, and replayed telemetry uses the live send budget.

## Release boundary

This change must ship in the managed agent's installed `buzz-acp` binary. Committing or merging source alone does not update a running agent. Prepare and review the exact candidate, preserve the configured model and effort, install through the authorized desktop release process, restart STANLEY once, and verify a synthetic private request plus a scheduled pickup. Do not force a client send, change production data, publish Lovable, or treat a local test as deployment evidence.

A desktop monitor checks process exits every five seconds independently of open agent panels. A failed local runtime with start-on-launch enabled is scheduled for a bounded restart through the existing spawn/configuration path. Attempts back off, with at most five attempts per fifteen-minute window. Recovery is limited to the exact active relay and agent pair, respects shutdown, and cancels on an explicit Stop. Normal clean exits are not treated as crashes. Existing orphan cleanup runs with the live tracked PID set before a recovery spawn.

This change does not start a closed desktop application or override intentional Stop. The desktop must be running for its local work to execute. Release acceptance must verify the stopped-worker monitor, inbox replay, scheduled pickup, saved artifact and visible notification together before declaring the daily recap operation recovered.
