// SPDX-License-Identifier: Apache-2.0
import nodemailer from 'nodemailer';

const LOOPBACK = new Set(['127.0.0.1', '::1', 'localhost']);
const EMAIL = /^[^\s@<>"(),;:\\[\]]+@[a-z0-9.-]+$/i;

function mailbox(value, field) {
  const email = typeof value === 'string' ? value : value?.email;
  if (typeof email !== 'string' || !EMAIL.test(email.trim())) throw new Error(`Invalid ${field} address`);
  const name = typeof value === 'object' && typeof value.name === 'string' && value.name.trim() ? value.name.trim() : null;
  return name ? { name, address: email.trim() } : email.trim();
}
const list = (value, field) => (value == null ? [] : Array.isArray(value) ? value : [value]).map((item) => mailbox(item, field));
const addressOf = (entry) => (typeof entry === 'string' ? entry : entry.address).toLowerCase();

function attachment(item) {
  if (!item || typeof item.filename !== 'string' || !(item.content instanceof Uint8Array)) throw new Error('Invalid attachment');
  // Bytes only: never let a caller turn an attachment into a file or URL read.
  return { filename: item.filename, contentType: typeof item.type === 'string' ? item.type : 'application/octet-stream', content: Buffer.from(item.content.buffer, item.content.byteOffset, item.content.byteLength),
    ...(item.disposition === 'inline' && typeof item.contentId === 'string' ? { cid: item.contentId, contentDisposition: 'inline' } : { contentDisposition: 'attachment' }) };
}

/**
 * Native replacement for the Cloudflare `EMAIL_SENDER` binding. Messages are
 * submitted to the installation's own Stalwart, which queues, retries and signs
 * them. Only senders of the installation domain are accepted. Errors carry the
 * SMTP class (5xx permanent, otherwise retryable) but never the server text.
 */
export function createSmtpEmailSender({ transport, domain }) {
  domain = String(domain ?? '').toLowerCase();
  if (!domain) throw new Error('Installation domain is required for transactional mail');
  return {
    async send(message) {
      const from = mailbox(message?.from, 'sender');
      if (addressOf(from).split('@')[1] !== domain) throw new Error('Sender domain not allowed for this installation');
      const to = list(message.to, 'recipient'), cc = list(message.cc, 'recipient'), bcc = list(message.bcc, 'recipient');
      if (!to.length && !cc.length && !bcc.length) throw new Error('At least one recipient is required');
      if (typeof message.subject !== 'string' || (typeof message.text !== 'string' && typeof message.html !== 'string')) throw new Error('Subject and body are required');
      const attachments = (message.attachments ?? []).map(attachment);
      let info;
      try {
        info = await transport.sendMail({
          from, to, cc, bcc, subject: message.subject,
          ...(typeof message.text === 'string' ? { text: message.text } : {}),
          ...(typeof message.html === 'string' ? { html: message.html } : {}),
          ...(message.headers ? { headers: Object.fromEntries(Object.entries(message.headers).filter(([, value]) => typeof value === 'string')) } : {}),
          attachments,
          disableFileAccess: true, disableUrlAccess: true,
        });
      } catch (error) {
        const code = Number(error?.responseCode);
        if (code >= 500 && code < 600) throw new Error(`SMTP ${code}: message rejected by submission server`);
        if (code >= 400 && code < 500) throw new Error(`SMTP ${code}: submission deferred, retry later`);
        throw new Error('SMTP submission server unavailable, retry later');
      }
      if (info?.rejected?.length) throw new Error('SMTP 550: message rejected by submission server');
      return { messageId: info?.messageId ?? null };
    },
  };
}

/** Transport to the bundled Stalwart submission listener (loopback, no TLS). */
export function createStalwartTransport({ host = '127.0.0.1', port = 1587, user, password, name }) {
  if (!LOOPBACK.has(host)) throw new Error('Unencrypted SMTP submission is allowed only on loopback');
  if (!user || typeof password !== 'string' || password.length < 32) throw new Error('Transactional SMTP credentials are missing');
  return nodemailer.createTransport({ host, port, secure: false, ignoreTLS: true, name, auth: { user, pass: password },
    connectionTimeout: 15_000, greetingTimeout: 15_000, socketTimeout: 30_000, logger: false, debug: false, disableFileAccess: true, disableUrlAccess: true });
}
