import nodemailer from 'nodemailer';
import type { VerificationProviders } from './verification';

export interface SmtpConfig {
  host: string;
  port: number;
  user: string | null;
  pass: string | null;
  from: string;
}

export function createSmtpEmailSender(
  config: SmtpConfig,
): NonNullable<VerificationProviders['sendEmailOtp']> {
  const transporter = nodemailer.createTransport({
    host: config.host,
    port: config.port,
    secure: config.port === 465,
    auth:
      config.user && config.pass
        ? { user: config.user, pass: config.pass }
        : undefined,
  });

  return async ({ to, code, expiresAt }) => {
    await transporter.sendMail({
      from: config.from,
      to,
      subject: 'Exposure Audit Gateway — Verification Code',
      text: [
        `Your one-time verification code is: ${code}`,
        '',
        `This code expires at ${expiresAt.toISOString()}.`,
        'If you did not request this verification, you can safely ignore this message.',
      ].join('\n'),
    });
  };
}
