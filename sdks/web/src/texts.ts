/**
 * Every text of the login element, in English. `{…}` is filled in by the element.
 * Documented for translators in docs/login-element-texts.md; a test compares the two.
 */
export const DEFAULT_TEXTS = {
  "signin.title": "Sign in",
  "signin.submit": "Sign in",
  "email.title": "Sign in with an emailed code",
  "email.submit": "Email me a code",
  "emailCode.title": "Enter the code from the email",
  "emailCode.submit": "Sign in",
  "totp.title": "Enter your authenticator code",
  "totp.submit": "Verify",
  "totpRecovery.title": "Enter a recovery code",
  "totpRecovery.submit": "Verify",
  "register.title": "Create an account",
  "register.submit": "Create passkey",
  "registerPassword.title": "Create an account",
  "registerPassword.submit": "Create account",
  "recover.title": "Recover your account",
  "recover.submit": "Create a new passkey",
  "forgot.title": "Reset your password",
  "forgot.submit": "Send reset code",
  "reset.title": "Choose a new password",
  "reset.submit": "Set new password",

  "action.passkey": "Sign in with a passkey",
  "action.emailCode": "Email me a code",
  "action.forgotPassword": "Forgot password?",
  "action.createAccount": "Create an account",
  "action.lostPasskey": "Lost your passkey?",
  "action.usePassword": "Use a password instead",
  "action.usePasskey": "Use a passkey instead",
  "action.haveAccount": "Have an account? Sign in",
  "action.useRecoveryCode": "Use a recovery code",
  "action.useAuthenticator": "Use an authenticator code",
  "action.newCode": "Send a new code",
  "action.back": "Back to sign in",
  "action.retry": "Try again",
  "action.show": "Show",
  "action.hide": "Hide",
  "action.showPassword": "Show password",
  "action.hidePassword": "Hide password",

  "field.identifier": "Username or email",
  "field.username": "Username",
  "field.password": "Password",
  "field.newPassword": "New password",
  "field.email": "Email",
  "field.emailOptional": "Email (optional)",
  "field.emailedCode": "Code from the email",
  "field.authenticatorCode": "Authenticator code",
  "field.recoveryCode": "Recovery code",
  "field.accountName": "Account name (optional)",
  "field.inviteToken": "Invite token",

  "hint.username": "3–32 letters, digits, dots, hyphens or underscores.",
  "hint.email": "Lets you reset your password once it is verified.",
  "hint.password": "At least {min} characters.",
  "hint.recoveryCode": "One of the codes you saved, starting with pkr-.",
  "hint.accountName": "Shown next to the passkey on your device. We don’t store it.",

  "status.loading": "Loading sign-in options…",
  "status.browserCheck": "Verifying your browser…",
  "status.passkey": "Waiting for your passkey…",
  "status.codeSent":
    "If {email} has an account, a code is on its way. It can take a minute.",
  "status.passwordChanged": "Password changed. Sign in with your new password.",
  "status.signingIn": "Signing you in…",

  "codes.title": "Save your recovery codes",
  "codes.passwordRemoved":
    "Your old password no longer works. You can set a new one in your account settings.",
  "codes.email":
    "This account uses the email {email}. If it isn’t yours, change it in your account settings now.",
  "codes.totp":
    "This account uses an authenticator app. If you didn’t set it up, turn it off in your account settings with one of these codes.",
  "codes.hint":
    "Each one gets you back in once if you lose your passkey. They are shown only now.",
  "codes.copy": "Copy codes",
  "codes.copied": "Codes copied.",
  "codes.copyBlocked": "Copying is blocked here. Select the codes above.",
  "codes.download": "Download",
  "codes.fileName": "recovery-codes.txt",
  "codes.saved": "I have saved these codes",
  "codes.continue": "Continue",

  "badge": "Passkeys by headless-auth",

  "error.invalid_credentials": "That username or password isn’t right.",
  "error.invalid_code": "That code isn’t right, or it has expired.",
  "error.invalid_totp_token": "That took too long. Sign in again.",
  "error.password_too_weak": "That password is too short or too long.",
  "error.password_too_common": "That password is easy to guess. Try a few unrelated words.",
  "error.username_taken": "That username is taken. Try another one.",
  "error.invite_required": "Enter your invite token.",
  "error.invalid_invite": "That invite token is invalid, expired or already used.",
  "error.registration_closed": "New accounts can’t be created right now.",
  "error.unknown_credential": "That passkey isn’t registered here. Try another one.",
  "error.credential_exists": "This device already has a passkey for the account.",
  "error.assertion_failed": "That passkey couldn’t be checked. Try again.",
  "error.attestation_failed": "That passkey couldn’t be saved. Try again.",
  "error.expired": "That took too long. Try again.",
  "error.bad_request": "Something you entered isn’t valid. Check it, then try again.",
  "error.rate_limited": "Too many attempts. Wait a few minutes, then try again.",
  "error.passkey_dismissed": "The passkey prompt was closed or timed out. Try again.",
  "error.unknown": "Something went wrong. Try again.",
} as const;

export type LoginTextKey = keyof typeof DEFAULT_TEXTS;

/** Replacements for the login element's texts; `error.<code>` works for every server error code. */
export type LoginTexts = {
  [Key in LoginTextKey | `error.${string}`]?: string | undefined;
};

/** A text to show, with the values for its placeholders. */
export type Text = LoginTextKey | readonly [LoginTextKey, Record<string, string | number>];

export function fillText(text: string, values: Record<string, string | number>): string {
  return text.replace(/\{(\w+)\}/g, (placeholder, name: string) =>
    Object.hasOwn(values, name) ? String(values[name]) : placeholder,
  );
}
