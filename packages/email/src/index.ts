export type {
  EmailHooks,
  EmailMessage,
  EmailProvider,
  EmailRequestInfo,
} from "./types.js";
export { EmailSendError } from "./errors.js";
export { signWebhookPayload } from "./sign.js";
export {
  classifySmtpError,
  createConsoleProvider,
  createSmtpProvider,
  createWebhookProvider,
  type ConsoleProviderOptions,
  type SmtpProviderOptions,
  type SmtpTransport,
  type WebhookProviderOptions,
} from "./providers.js";
export {
  renderCodeEmail,
  type BrandOptions,
  type ButtonInfo,
  type ButtonStyle,
  type CodeEmailInput,
} from "./render.js";
