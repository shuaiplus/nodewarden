const APP_NAME = 'NodeWarden';
const REPO_URL = 'https://github.com/taxin404/nodewarden';

export interface EmailContent {
  subject: string;
  html: string;
  text: string;
}

export interface TemplateContext {
  appUrl: string;
}

function escapeHtml(value: unknown): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function oneLine(value: unknown): string {
  return String(value ?? '').replace(/[\r\n]+/g, ' ').trim();
}

function button(label: string, href: string): string {
  return `<p style="margin:24px 0"><a href="${escapeHtml(href)}" style="display:inline-block;padding:12px 20px;border-radius:8px;background:#2563eb;color:#ffffff;text-decoration:none;font-weight:600">${escapeHtml(label)}</a></p>`;
}

function codeBlock(code: string): string {
  return `<p style="margin:24px 0;padding:16px;border-radius:8px;background:#f1f5f9;border:1px solid #e2e8f0;text-align:center;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:28px;font-weight:700;letter-spacing:6px;color:#0f172a">${escapeHtml(code)}</p>`;
}

function detailList(items: Array<[string, string]>): string {
  return `<ul style="margin:16px 0;padding-left:20px;line-height:1.7">${items
    .map(([label, value]) => `<li><strong>${escapeHtml(label)}:</strong> ${escapeHtml(value)}</li>`)
    .join('')}</ul>`;
}

function renderLayout(
  ctx: TemplateContext,
  subject: string,
  bodyHtml: string,
  bodyText: string,
  preheader?: string
): EmailContent {
  const appUrl = escapeHtml(ctx.appUrl);
  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>${escapeHtml(subject)}</title>
</head>
<body style="margin:0;padding:0;background:#f6f8fb;color:#0f172a;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif">
${preheader ? `<div style="display:none;max-height:0;overflow:hidden;opacity:0">${escapeHtml(preheader)}</div>` : ''}
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f6f8fb">
<tr><td align="center" style="padding:32px 16px">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;background:#ffffff;border:1px solid #e2e8f0;border-radius:14px;overflow:hidden">
<tr><td style="padding:22px 28px;border-bottom:1px solid #eef2f7">
<a href="${appUrl}" style="color:#2563eb;text-decoration:none;font-size:20px;font-weight:800;letter-spacing:-0.02em">${APP_NAME}</a>
</td></tr>
<tr><td style="padding:28px;font-size:16px;line-height:1.7">
${bodyHtml}
</td></tr>
<tr><td style="padding:18px 28px;border-top:1px solid #eef2f7;background:#fafbfd;color:#64748b;font-size:12px;line-height:1.6">
<p style="margin:0 0 6px">This email was sent by ${APP_NAME}. If you did not request this action, you can safely ignore it.</p>
<p style="margin:0"><a href="${appUrl}" style="color:#64748b">${appUrl}</a> &middot; <a href="${escapeHtml(REPO_URL)}" style="color:#64748b">${APP_NAME} on GitHub</a></p>
</td></tr>
</table>
</td></tr>
</table>
</body>
</html>`;

  const text = `${bodyText}

--
${APP_NAME}: ${ctx.appUrl}
${REPO_URL}
`;

  return { subject, html, text };
}

function paragraphs(lines: string[]): string {
  return lines.map((line) => `<p style="margin:0 0 14px">${line}</p>`).join('');
}

export function welcomeTemplate(ctx: TemplateContext): EmailContent {
  return renderLayout(
    ctx,
    'Welcome',
    paragraphs([
      `Thank you for creating an account at <a href="${escapeHtml(ctx.appUrl)}" style="color:#2563eb">${escapeHtml(ctx.appUrl)}</a>. You may now log in with your new account.`,
      'If you did not request to create an account, you can safely ignore this email.',
    ]) + button('Open NodeWarden', ctx.appUrl),
    `Thank you for creating an account at ${ctx.appUrl}. You may now log in with your new account.

If you did not request to create an account, you can safely ignore this email.`
  );
}

export function welcomeMustVerifyTemplate(ctx: TemplateContext, verifyUrl: string): EmailContent {
  return renderLayout(
    ctx,
    'Welcome',
    paragraphs([
      `Thank you for creating an account at <a href="${escapeHtml(ctx.appUrl)}" style="color:#2563eb">${escapeHtml(ctx.appUrl)}</a>. Before you can log in with your new account, you must verify this email address.`,
    ]) + button('Verify Email Address Now', verifyUrl) + paragraphs([
      'If you did not request to create an account, you can safely ignore this email.',
    ]),
    `Thank you for creating an account at ${ctx.appUrl}. Before you can log in with your new account, you must verify this email address.

Verify Email Address Now: ${verifyUrl}

If you did not request to create an account, you can safely ignore this email.`
  );
}

export function verifyEmailTemplate(ctx: TemplateContext, verifyUrl: string): EmailContent {
  return renderLayout(
    ctx,
    'Verify Your Email',
    paragraphs(['Verify this email address for your account.']) +
      button('Verify Email Address Now', verifyUrl) +
      paragraphs(['If you did not request to verify your account, you can safely ignore this email.']),
    `Verify this email address for your account by opening the link below.

Verify Email Address Now: ${verifyUrl}

If you did not request to verify your account, you can safely ignore this email.`
  );
}

export function registerVerifyEmailTemplate(ctx: TemplateContext, verifyUrl: string): EmailContent {
  return renderLayout(
    ctx,
    'Verify Your Email',
    paragraphs(['Verify this email address to finish creating your account.']) +
      button('Verify Email Address Now', verifyUrl) +
      paragraphs(['If you did not request to verify your account, you can safely ignore this email.']),
    `Verify this email address to finish creating your account by opening the link below.

Verify Email Address Now: ${verifyUrl}

If you did not request to verify your account, you can safely ignore this email.`
  );
}

export function passwordHintTemplate(ctx: TemplateContext, hint: string | null): EmailContent {
  const baseLines = [
    'You (or someone) recently requested your master password hint.',
  ];
  const recovery =
    `If you cannot remember your master password, there is no way to recover your data. The only option to gain access to your account again is to delete the account so that you can register again and start over. All data associated with your account will be deleted.`;
  const ignore = 'If you did not request your master password hint, you can safely ignore this email.';

  if (hint) {
    return renderLayout(
      ctx,
      'Your master password hint',
      paragraphs(baseLines) +
        `<p style="margin:0 0 14px">Your hint is: <strong>${escapeHtml(hint)}</strong></p>` +
        paragraphs([
          `Log in to the web vault: <a href="${escapeHtml(ctx.appUrl)}" style="color:#2563eb">${escapeHtml(ctx.appUrl)}</a>`,
          recovery,
          ignore,
        ]),
      `${baseLines[0]}

Your hint is: *${oneLine(hint)}*
Log in to the web vault: ${ctx.appUrl}

${recovery}

${ignore}`
    );
  }

  return renderLayout(
    ctx,
    'Your master password hint',
    paragraphs([
      'You (or someone) recently requested your master password hint. Unfortunately, your account does not have a master password hint.',
      recovery,
      ignore,
    ]),
    `You (or someone) recently requested your master password hint. Unfortunately, your account does not have a master password hint.

${recovery}

${ignore}`
  );
}

export function twoFactorEmailTemplate(ctx: TemplateContext, code: string): EmailContent {
  return renderLayout(
    ctx,
    'NodeWarden Login Verification Code',
    paragraphs(['Your two-step verification code is:']) +
      codeBlock(code) +
      paragraphs(['Use this code to complete logging in with NodeWarden.']),
    `Your two-step verification code is: ${code}

Use this code to complete logging in with NodeWarden.`
  );
}

export function recoverTwoFactorTemplate(ctx: TemplateContext, ip: string, datetime: string): EmailContent {
  return renderLayout(
    ctx,
    `Two-Step Login Recovered From ${oneLine(ip)}`,
    paragraphs(['Two-step login on your account has been disabled by using the account recovery code.']) +
      detailList([
        ['Date', datetime],
        ['IP Address', ip],
      ]) +
      paragraphs(['If you did not perform this action, you should immediately take steps to secure your account.']),
    `Two-step login on your account has been disabled by using the account recovery code.

* Date: ${oneLine(datetime)}
* IP Address: ${oneLine(ip)}

If you did not perform this action, you should immediately take steps to secure your account.`
  );
}

export function newDeviceLoggedInTemplate(
  ctx: TemplateContext,
  input: { ip: string; datetime: string; deviceName: string; deviceType: string }
): EmailContent {
  const deviceName = oneLine(input.deviceName) || 'Unknown device';
  return renderLayout(
    ctx,
    `New Device Logged In From ${deviceName}`,
    paragraphs(['Your account was just logged into from a new device.']) +
      detailList([
        ['Date', input.datetime],
        ['IP Address', input.ip],
        ['Device Name', deviceName],
        ['Device Type', input.deviceType],
      ]) +
      paragraphs([
        `You can deauthorize all devices that have access to your account from the web vault (<a href="${escapeHtml(ctx.appUrl)}" style="color:#2563eb">${escapeHtml(ctx.appUrl)}</a>) under Settings &gt; My Account &gt; Deauthorize Sessions.`,
      ]),
    `Your account was just logged into from a new device.

* Date: ${oneLine(input.datetime)}
* IP Address: ${oneLine(input.ip)}
* Device Name: ${deviceName}
* Device Type: ${oneLine(input.deviceType)}

You can deauthorize all devices that have access to your account from the web vault (${ctx.appUrl}) under Settings > My Account > Deauthorize Sessions.`
  );
}

export function sendsOtpTemplate(ctx: TemplateContext, code: string): EmailContent {
  return renderLayout(
    ctx,
    'Your NodeWarden Sends Verification Code',
    paragraphs(['Your email verification code is:']) +
      codeBlock(code) +
      paragraphs(['Use this code to access the shared secret in NodeWarden.']),
    `Your email verification code is: ${code}

Use this code to access the shared secret in NodeWarden.`
  );
}

export function smtpTestTemplate(ctx: TemplateContext, transport: string): EmailContent {
  return renderLayout(
    ctx,
    'NodeWarden SMTP Test',
    paragraphs([
      `This is a test email to verify the ${escapeHtml(transport)} email configuration for <a href="${escapeHtml(ctx.appUrl)}" style="color:#2563eb">${escapeHtml(ctx.appUrl)}</a>.`,
      'When you can read this email it is probably configured correctly.',
    ]),
    `This is a test email to verify the ${transport} email configuration for ${ctx.appUrl}.

When you can read this email it is probably configured correctly.`
  );
}

export function changeEmailTemplate(ctx: TemplateContext, code: string): EmailContent {
  return renderLayout(
    ctx,
    'Your Email Change',
    paragraphs(['To finalize changing your email address, enter the following code in the web vault:']) +
      codeBlock(code) +
      paragraphs(['If you did not try to change your email address, contact your administrator.']),
    `To finalize changing your email address enter the following code in the web vault: ${code}

If you did not try to change your email address, contact your administrator.`
  );
}

export function changeEmailExistingTemplate(ctx: TemplateContext, existingAddress: string, actingAddress: string): EmailContent {
  return renderLayout(
    ctx,
    'Your Email Change',
    paragraphs([
      `A user (${escapeHtml(actingAddress)}) recently tried to change their account to use this email address (${escapeHtml(existingAddress)}). An account already exists with this email (${escapeHtml(existingAddress)}).`,
      'If you did not try to change an email address, contact your administrator.',
    ]),
    `A user (${oneLine(actingAddress)}) recently tried to change their account to use this email address (${oneLine(existingAddress)}). An account already exists with this email (${oneLine(existingAddress)}).

If you did not try to change an email address, contact your administrator.`
  );
}

export function changeEmailInvitedTemplate(ctx: TemplateContext, existingAddress: string, actingAddress: string): EmailContent {
  return renderLayout(
    ctx,
    'Your Email Change',
    paragraphs([
      `A user (${escapeHtml(actingAddress)}) recently tried to change their account to use this email address (${escapeHtml(existingAddress)}). You have already been invited to join NodeWarden using this address.`,
      `To change your email address you first would have to delete the account associated with this email address (${escapeHtml(existingAddress)}).`,
      'Once that is done you can change the email address of your existing account to this address. Any invitation would have to be redone.',
      'If you did not try to change an email address, contact your administrator.',
    ]),
    `A user (${oneLine(actingAddress)}) recently tried to change their account to use this email address (${oneLine(existingAddress)}). You have already been invited to join NodeWarden using this address.

To change your email address you first would have to delete the account associated with this email address (${oneLine(existingAddress)}).

Once that is done you can change the email address of your existing account to this address. Any invitation would have to be redone.

If you did not try to change an email address, contact your administrator.`
  );
}

export function deleteAccountTemplate(ctx: TemplateContext, deleteUrl: string): EmailContent {
  return renderLayout(
    ctx,
    'Delete Your Account',
    paragraphs(['Click the link below to delete your account.']) +
      button('Delete Your Account', deleteUrl) +
      paragraphs(['If you did not request this email to delete your account, you can safely ignore it.']),
    `Click the link below to delete your account.

Delete Your Account: ${deleteUrl}

If you did not request this email to delete your account, you can safely ignore it.`
  );
}

export function incompleteTwoFactorLoginTemplate(
  ctx: TemplateContext,
  input: { ip: string; datetime: string; deviceName: string; deviceType: string; timeLimitMinutes: number }
): EmailContent {
  const deviceName = oneLine(input.deviceName) || 'Unknown device';
  return renderLayout(
    ctx,
    `Incomplete Two-Step Login From ${deviceName}`,
    paragraphs([
      `Someone attempted to log into your account with the correct master password, but did not provide the correct token or action required to complete the two-step login process within ${escapeHtml(String(input.timeLimitMinutes))} minutes of the initial login attempt.`,
    ]) +
      detailList([
        ['Date', input.datetime],
        ['IP Address', input.ip],
        ['Device Name', deviceName],
        ['Device Type', input.deviceType],
      ]) +
      paragraphs([
        'If this was not you or someone you authorized, then you should change your master password as soon as possible, as it is likely to be compromised.',
      ]),
    `Someone attempted to log into your account with the correct master password, but did not provide the correct token or action required to complete the two-step login process within ${oneLine(String(input.timeLimitMinutes))} minutes of the initial login attempt.

* Date: ${oneLine(input.datetime)}
* IP Address: ${oneLine(input.ip)}
* Device Name: ${deviceName}
* Device Type: ${oneLine(input.deviceType)}

If this was not you or someone you authorized, then you should change your master password as soon as possible, as it is likely to be compromised.`
  );
}
