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
