export interface SmsMessage {
  readonly to: string;
  readonly body: string;
}

export interface SmsSender {
  send(message: SmsMessage): Promise<void>;
}

/**
 * Production adapter must use an approved SMS provider with a DPA, rate
 * limits and no message-content logging. This implementation is only a
 * test/development sink; it is not imported by the production entrypoint.
 */
export class RecordingSmsSender implements SmsSender {
  readonly messages: SmsMessage[] = [];
  async send(message: SmsMessage): Promise<void> {
    this.messages.push(message);
  }
}

/**
 * Self-hosted pilot configuration without an SMS provider. Invite-only
 * onboarding does not call SMS; any SMS path is explicitly unavailable rather
 * than silently succeeding or leaking a code into logs.
 */
export class DisabledSmsSender implements SmsSender {
  async send(_message: SmsMessage): Promise<void> {
    throw new Error('sms_disabled');
  }
}
