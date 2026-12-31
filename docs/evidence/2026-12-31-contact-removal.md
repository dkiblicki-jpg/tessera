# Local contact removal evidence — 2026-12-31

Removing a local contact also deletes its retained local chat, so no message
rows are left orphaned behind an invisible contact.

## Android

- `ChatBackend.deleteContact` -> `AndroidChatBackend` ->
  `LocalContacts.delete` (SQLCipher).
- `ChatViewModel.removeContact`:
  - deletes the conversation history first;
  - deletes the local contact;
  - refreshes contacts/conversations;
  - clears selected chat/messages/attachments/safety state;
  - reports `Contact and local chat removed (N messages).`
- `ChatThreadScreen`:
  - “Remove contact” action + destructive confirmation;
  - explicitly local-only;
  - cancels the single generic notification via `NotificationHelper.cancel`.
- Test `removeContactDeletesLocalChatAndContact` against the fake backend.
- Local build: `:app:testDebugUnitTest :app:assembleDebug` succeeded;
  `:app` 26 tests, 4 files, 0 failures.

## iOS

- `AppModel.removeContact(contact:)`:
  - deletes the conversation via `client.deleteConversation`;
  - removes the contact via `client.contacts.remove(accountId:)`;
  - reloads conversations/contacts.
- `ChatView` menu: “Remove contact” with destructive confirmation; dismisses
  after deletion.
- Not built or tested locally: no Xcode/Swift in this environment.

## Limitations

- Local-only. The server and the peer keep their existing state; already
  uploaded opaque envelopes expire by TTL/ack.
- Removing the contact deletes the local chat as well. To keep the chat and
  only delete messages, use “Delete local chat”; to keep the contact, use
  “Delete local chat” too.
- There is no server-side “remove contact” because the server has no contact
  graph.
- On Android, the single generic notification id is cancelled, not
  per-conversation notifications.
- No Compose UI test for the dialog; only the ViewModel path is covered.
- iOS removal is unverified.
