# Texts of the login element

`<headless-auth-login>` is in English. Set its `texts` property to use another language or
your own wording:

```html
<headless-auth-login api-url="…" client-id="default"></headless-auth-login>
<script>
  document.querySelector("headless-auth-login").texts = {
    "signin.title": "Anmelden",
    "field.password": "Passwort",
    "error.invalid_credentials": "Benutzername oder Passwort ist falsch.",
  };
</script>
```

- Anything you leave out stays English.
- It works before and after the element's script has loaded, and at any time later: the
  screen changes at once and keeps what the user has typed.
- Set the property again to change it. The new object replaces the old one.
- Texts are shown as plain text, never as HTML.
- Keep the parts in braces, such as `{email}`. The element fills them in.
- The `label` attribute still sets the passkey button and goes before `action.passkey`.
- For a screen reader to use the right voice, set `lang` on the page or on the element.
  Right-to-left languages also need `dir="rtl"`.

With the SDK package, `LoginTexts` is the type of this object, so your editor completes the
keys and finds typing mistakes.

The server's emails have their own texts: see `EMAIL_TEMPLATES_FILE` in
[Configuration](configuration.md).

## Titles and submit buttons

One pair for each screen.

| Key | English |
| --- | --- |
| `signin.title` | Sign in |
| `signin.submit` | Sign in |
| `email.title` | Sign in with an emailed code |
| `email.submit` | Email me a code |
| `emailCode.title` | Enter the code from the email |
| `emailCode.submit` | Sign in |
| `totp.title` | Enter your authenticator code |
| `totp.submit` | Verify |
| `totpRecovery.title` | Enter a recovery code |
| `totpRecovery.submit` | Verify |
| `register.title` | Create an account |
| `register.submit` | Create passkey |
| `registerPassword.title` | Create an account |
| `registerPassword.submit` | Create account |
| `recover.title` | Recover your account |
| `recover.submit` | Create a new passkey |
| `forgot.title` | Reset your password |
| `forgot.submit` | Send reset code |
| `reset.title` | Choose a new password |
| `reset.submit` | Set new password |

## Other buttons and links

`action.showPassword` and `action.hidePassword` are what a screen reader says for
`action.show` and `action.hide`; start them with the same word.

| Key | English |
| --- | --- |
| `action.passkey` | Sign in with a passkey |
| `action.emailCode` | Email me a code |
| `action.forgotPassword` | Forgot password? |
| `action.createAccount` | Create an account |
| `action.lostPasskey` | Lost your passkey? |
| `action.usePassword` | Use a password instead |
| `action.usePasskey` | Use a passkey instead |
| `action.haveAccount` | Have an account? Sign in |
| `action.useRecoveryCode` | Use a recovery code |
| `action.useAuthenticator` | Use an authenticator code |
| `action.newCode` | Send a new code |
| `action.back` | Back to sign in |
| `action.retry` | Try again |
| `action.show` | Show |
| `action.hide` | Hide |
| `action.showPassword` | Show password |
| `action.hidePassword` | Hide password |

## Fields

| Key | English |
| --- | --- |
| `field.identifier` | Username or email |
| `field.username` | Username |
| `field.password` | Password |
| `field.newPassword` | New password |
| `field.email` | Email |
| `field.emailOptional` | Email (optional) |
| `field.emailedCode` | Code from the email |
| `field.authenticatorCode` | Authenticator code |
| `field.recoveryCode` | Recovery code |
| `field.accountName` | Account name (optional) |
| `field.inviteToken` | Invite token |

## Hints under the fields

`{min}` is the server's `PASSWORD_MIN_LENGTH`.

| Key | English |
| --- | --- |
| `hint.username` | 3–32 letters, digits, dots, hyphens or underscores. |
| `hint.email` | Lets you reset your password once it is verified. |
| `hint.password` | At least {min} characters. |
| `hint.recoveryCode` | One of the codes you saved, starting with pkr-. |
| `hint.accountName` | Shown next to the passkey on your device. We don’t store it. |

## Progress

Also read out by screen readers.

| Key | English |
| --- | --- |
| `status.loading` | Loading sign-in options… |
| `status.browserCheck` | Verifying your browser… |
| `status.passkey` | Waiting for your passkey… |
| `status.codeSent` | If {email} has an account, a code is on its way. It can take a minute. |
| `status.passwordChanged` | Password changed. Sign in with your new password. |
| `status.signingIn` | Signing you in… |

## The recovery code screen

`codes.fileName` is the name of the downloaded file. `codes.passwordRemoved`,
`codes.email` and `codes.totp` appear only after a recovery.

| Key | English |
| --- | --- |
| `codes.title` | Save your recovery codes |
| `codes.passwordRemoved` | Your old password no longer works. You can set a new one in your account settings. |
| `codes.email` | This account uses the email {email}. If it isn’t yours, change it in your account settings now. |
| `codes.totp` | This account uses an authenticator app. If you didn’t set it up, turn it off in your account settings with one of these codes. |
| `codes.hint` | Each one gets you back in once if you lose your passkey. They are shown only now. |
| `codes.copy` | Copy codes |
| `codes.copied` | Codes copied. |
| `codes.copyBlocked` | Copying is blocked here. Select the codes above. |
| `codes.download` | Download |
| `codes.fileName` | recovery-codes.txt |
| `codes.saved` | I have saved these codes |
| `codes.continue` | Continue |

## Badge

Shown only with `show-badge`.

| Key | English |
| --- | --- |
| `badge` | Passkeys by headless-auth |

## Errors

`error.<code>` works for every error code of the server, also for those not listed here.
`error.passkey_dismissed` is for a passkey prompt that was closed or timed out.

An error without a text of its own shows `error.unknown`. The server's own message, in
English and written for developers, never appears on the page. It goes to the browser's
console, and the code is in the `headless-auth-error` event. Mistakes in the page itself,
such as a missing `client-id`, always stay in English.

| Key | English |
| --- | --- |
| `error.invalid_credentials` | That username or password isn’t right. |
| `error.invalid_code` | That code isn’t right, or it has expired. |
| `error.invalid_totp_token` | That took too long. Sign in again. |
| `error.password_too_weak` | That password is too short or too long. |
| `error.password_too_common` | That password is easy to guess. Try a few unrelated words. |
| `error.username_taken` | That username is taken. Try another one. |
| `error.invite_required` | Enter your invite token. |
| `error.invalid_invite` | That invite token is invalid, expired or already used. |
| `error.registration_closed` | New accounts can’t be created right now. |
| `error.unknown_credential` | That passkey isn’t registered here. Try another one. |
| `error.credential_exists` | This device already has a passkey for the account. |
| `error.assertion_failed` | That passkey couldn’t be checked. Try again. |
| `error.attestation_failed` | That passkey couldn’t be saved. Try again. |
| `error.expired` | That took too long. Try again. |
| `error.bad_request` | Something you entered isn’t valid. Check it, then try again. |
| `error.rate_limited` | Too many attempts. Wait a few minutes, then try again. |
| `error.passkey_dismissed` | The passkey prompt was closed or timed out. Try again. |
| `error.unknown` | Something went wrong. Try again. |
