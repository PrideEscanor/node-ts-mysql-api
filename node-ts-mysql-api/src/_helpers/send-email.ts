import nodemailer from 'nodemailer';
import config from '../config/config.json';

export default async function sendEmail({ to, subject, html, from = config.emailfrom }: any) {
  const transporter = nodemailer.createTransport({
    ...config.smtpOptions,
    tls: { rejectUnauthorized: false }
  });
  await transporter.sendMail({ from, to, subject, html });
}
