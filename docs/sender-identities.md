# Choosing a sender

Check each tool's `tools/list` schema for `from_email` before relying on it.
Older servers may ignore unknown arguments. Review the actual From address
and display name, recipients, subject, rendered body and attachments before
approving a send. Reconfirm after any change.

An SMTP account can have a [list of authorized senders](account-setup.md#multiple-senders-on-one-smtp-account).
The list controls the From address, SMTP envelope sender and domain of each
new Message-ID. Authentication still uses the account's credentials.
The provider may reject or rewrite an address. Never guess or probe for
provider aliases. Shared names, signatures and saved headers can reveal
the account behind an alias.

## SMTP tools

With a list, supply one listed bare address in `from_email` for
`smtp_send_message` and `smtp_forward_message`, even with only one entry.
Forwarding uses the caller's recipients and selected sender, including
when complete forwarding is available.
The original To and Cc have no bearing on the choice. An omitted or null
value means no explicit choice. A blank or unauthorized choice fails with
`invalid_input`. Matching ignores ASCII case across the whole address,
preserves dots and tags and uses the spelling in the configuration.

Without a list, omit `from_email` or pass `null` to retain the configured
legacy From address or SMTP login. Explicit choices are rejected. Where
`smtp_preview_reply` or `smtp_preview_forward` is available, use the same
choice on every preview page and on send. A preview does not grant permission
to send or reserve an address.

## Replies

For `smtp_reply_message` with a list, an explicit authorized choice wins.
Otherwise exactly one distinct listed address must appear in the original
To or Cc. A repeated address across the two fields counts once. Display
names, Bcc, delivery headers and guessed aliases cannot select a sender.
For zero or multiple matches, supply `from_email`. The same sender policy
applies to `draft_reply` when that tool is available on an SMTP-backed
IMAP account.

A reply or forward source ID must match the requested account and current
mailbox UIDVALIDITY. SMTP replies use the original From on servers without
`smtp_preview_reply`. Where that preview exists, SMTP replies prefer
Reply-To and fall back to From only if Reply-To is absent. `draft_reply`
also prefers Reply-To whenever that tool exists. A malformed selected field
blocks the reply. Each mailbox field used must occur at most once and parse
completely. Groups expand in order. An explicit sender bypasses inference.
Reply-all still validates every original To and Cc field.

Ordinary replies keep their primary targets, including self. Reply-all
removes self and duplicates, taking primary targets and then To as To,
followed by Cc as Cc. It keeps the first spelling and display name.
Without a list, self is the effective sender. With a list, self includes
every listed address, the legacy effective sender and valid SMTP and IMAP
login mailboxes. Only listed addresses can send. If only Cc remains,
omit To. An empty recipient set fails.

## IMAP drafts

With an SMTP sender list, `draft_create` requires a listed `from_email`,
even for a message with threading headers. For `draft_update`, omission or
`null` inherits the stored sender only when there is exactly one From header
with one valid, currently authorized mailbox. An explicit listed address can
repair even a revoked or malformed sender. The replacement uses the current
display name and configured spelling. The original must still be in the
account's Drafts folder, have a valid UID and meet any applicable Cc-only
edit rules. Supply the full replacement content and review the new draft.

Without a list, omit the choice to use the SMTP sender, or the IMAP login
when SMTP is unavailable. EWS and Graph retain their native sender handling.
All three cases reject explicit choices.

`draft_send` rejects the `from_email` key on every backend, including a null
value. For a listed account the server authorizes the one stored mailbox
again before submission. The envelope sender uses that stored spelling and
the message keeps its original From and Message-ID. Bcc recipients stay in
the envelope, the Bcc header is removed and Date is refreshed. The server
removes the draft only after successful submission.
