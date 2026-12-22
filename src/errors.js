// Error classes that decide the HTTP answer to Brevo (see brevo.js).
// PermanentError: the item can never succeed (bad shape). Brevo must not retry it.
// TransientError: storage or another temporary failure. Answer 429 so Brevo retries.

export class PermanentError extends Error {
  constructor(message) {
    super(message);
    this.name = 'PermanentError';
  }
}

export class TransientError extends Error {
  constructor(message) {
    super(message);
    this.name = 'TransientError';
    this.transient = true;
  }
}
