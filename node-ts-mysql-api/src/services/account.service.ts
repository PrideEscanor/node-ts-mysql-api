import bcrypt from 'bcryptjs';
import jwt, { type SignOptions } from 'jsonwebtoken';
import crypto from 'crypto';
import { Op } from 'sequelize';
import config from '../config/config.json';
import Role from '../_helpers/role';
import db from '../_helpers/db';
import sendEmail, { verificationEmailTemplate, resetPasswordEmailTemplate } from '../_helpers/send-email';

// ─── Types ────────────────────────────────────────────────────────────────────

export interface RegisterParams {
  title: string;
  firstName: string;
  lastName: string;
  email: string;
  password: string;
  confirmPassword: string;
  origin: string;
}

export interface VerifyEmailParams {
  token: string;
}

export interface AuthenticateParams {
  email: string;
  password: string;
  ipAddress: string;
}

export interface RefreshTokenParams {
  token: string;
  ipAddress: string;
}

export interface RevokeTokenParams {
  token: string;
  ipAddress: string;
}

export interface ForgotPasswordParams {
  email: string;
  origin: string;
}

export interface ResetPasswordParams {
  token: string;
  password: string;
  confirmPassword: string;
}

export interface UpdateAccountParams {
  title?: string;
  firstName?: string;
  lastName?: string;
  email?: string;
  password?: string;
  confirmPassword?: string;
  role?: string;
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

function generateJwt(accountId: number): string {
  const options: SignOptions = { expiresIn: config.jwt.accessTokenExpiry as SignOptions['expiresIn'] };
  return jwt.sign({ id: accountId }, config.jwt.secret, options);
}

async function generateRefreshToken(accountId: number, ipAddress: string): Promise<any> {
  return db.RefreshToken.create({
    account: accountId,
    token: crypto.randomBytes(40).toString('hex'),
    expires: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000), // 7 days
    createdByIp: ipAddress,
  });
}

function basicDetails(account: any): object {
  const { id, title, firstName, lastName, email, role, created, updated, isVerified } = account;
  return { id, title, firstName, lastName, email, role, created, updated, isVerified };
}

// ─── Service Methods ──────────────────────────────────────────────────────────

export async function register(params: RegisterParams): Promise<void> {
  if (params.password !== params.confirmPassword) {
    throw 'Passwords do not match';
  }

  const exists = await db.Account.findOne({ where: { email: params.email } });
  if (exists) {
    await sendEmail({
      to: params.email,
      subject: 'Email Already Registered',
      html: `<p>Your email <strong>${params.email}</strong> is already registered.</p>`,
    });
    return;
  }

  const accountCount = await db.Account.count();
  const role = accountCount === 0 ? Role.Admin : Role.User;
  const verificationToken = crypto.randomBytes(40).toString('hex');

  const account: any = await db.Account.create({
    title: params.title,
    firstName: params.firstName,
    lastName: params.lastName,
    email: params.email,
    passwordHash: await bcrypt.hash(params.password, 10),
    role,
    verificationToken,
  });

  await sendEmail({
    to: account.email,
    subject: 'Sign-up Verification - Verify Email',
    html: verificationEmailTemplate(params.origin, verificationToken),
  });
}

export async function verifyEmail(params: VerifyEmailParams): Promise<void> {
  const account: any = await db.Account.findOne({ where: { verificationToken: params.token } });
  if (!account) throw 'Verification failed';

  account.verified = new Date();
  account.verificationToken = undefined;
  account.updated = new Date();
  await account.save();
}

export async function authenticate(params: AuthenticateParams): Promise<{
  jwtToken: string;
  refreshToken: string;
  account: object;
}> {
  const account: any = await (db.Account as any).scope('withHash').findOne({ where: { email: params.email } });

  if (!account || !account.isVerified || !(await bcrypt.compare(params.password, account.passwordHash))) {
    throw 'Email or password is incorrect';
  }

  const jwtToken = generateJwt(account.id);
  const refreshToken = await generateRefreshToken(account.id, params.ipAddress);

  return { jwtToken, refreshToken: refreshToken.token, account: basicDetails(account) };
}

export async function refreshToken(params: RefreshTokenParams): Promise<{
  jwtToken: string;
  refreshToken: string;
  account: object;
}> {
  const existingToken: any = await db.RefreshToken.findOne({
    where: { token: params.token },
    include: [{ model: db.Account, as: 'account' }],
  });

  if (!existingToken || !existingToken.isActive) {
    throw 'Invalid token';
  }

  const account: any = existingToken.account;

  // Rotate: revoke old, create new
  existingToken.revoked = new Date();
  existingToken.revokedByIp = params.ipAddress;

  const newRefreshToken = await generateRefreshToken(account.id, params.ipAddress);
  existingToken.replacedByToken = newRefreshToken.token;
  await existingToken.save();

  const jwtToken = generateJwt(account.id);
  return { jwtToken, refreshToken: newRefreshToken.token, account: basicDetails(account) };
}

export async function revokeToken(params: RevokeTokenParams): Promise<void> {
  const token: any = await db.RefreshToken.findOne({ where: { token: params.token } });
  if (!token || !token.isActive) throw 'Invalid token';

  token.revoked = new Date();
  token.revokedByIp = params.ipAddress;
  await token.save();
}

export async function forgotPassword(params: ForgotPasswordParams): Promise<void> {
  const account: any = await db.Account.findOne({ where: { email: params.email } });
  if (!account) return; // always return OK to prevent email enumeration

  account.resetToken = crypto.randomBytes(40).toString('hex');
  account.resetTokenExpires = new Date(Date.now() + 24 * 60 * 60 * 1000); // 1 day
  account.updated = new Date();
  await account.save();

  await sendEmail({
    to: account.email,
    subject: 'Reset Password',
    html: resetPasswordEmailTemplate(params.origin, account.resetToken),
  });
}

export async function resetPassword(params: ResetPasswordParams): Promise<void> {
  if (params.password !== params.confirmPassword) throw 'Passwords do not match';

  const account: any = await db.Account.findOne({
    where: {
      resetToken: params.token,
      resetTokenExpires: { [Op.gt]: new Date() },
    },
  });

  if (!account) throw 'Invalid token';

  account.passwordHash = await bcrypt.hash(params.password, 10);
  account.passwordReset = new Date();
  account.resetToken = undefined;
  account.resetTokenExpires = undefined;
  account.updated = new Date();
  await account.save();
}

export async function getAll(): Promise<object[]> {
  const accounts = await db.Account.findAll();
  return accounts.map((a: any) => basicDetails(a));
}

export async function getById(id: number): Promise<object> {
  const account = await db.Account.findByPk(id);
  if (!account) throw 'Account not found';
  return basicDetails(account);
}

export async function create(params: RegisterParams): Promise<object> {
  if (await db.Account.findOne({ where: { email: params.email } })) {
    throw `Email "${params.email}" is already registered`;
  }
  if (params.password !== params.confirmPassword) throw 'Passwords do not match';

  const accountCount = await db.Account.count();
  const role = accountCount === 0 ? Role.Admin : Role.User;

  const account = await db.Account.create({
    title: params.title,
    firstName: params.firstName,
    lastName: params.lastName,
    email: params.email,
    passwordHash: await bcrypt.hash(params.password, 10),
    role,
    verified: new Date(),
  });

  return basicDetails(account);
}

export async function update(id: number, params: UpdateAccountParams): Promise<object> {
  const account: any = await db.Account.findByPk(id);
  if (!account) throw 'Account not found';

  if (params.email && params.email !== account.email) {
    const emailTaken = await db.Account.findOne({ where: { email: params.email } });
    if (emailTaken) throw `Email "${params.email}" is already taken`;
  }

  if (params.password) {
    if (params.password !== params.confirmPassword) throw 'Passwords do not match';
    account.passwordHash = await bcrypt.hash(params.password, 10);
  }

  if (params.title) account.title = params.title;
  if (params.firstName) account.firstName = params.firstName;
  if (params.lastName) account.lastName = params.lastName;
  if (params.email) account.email = params.email;
  if (params.role) account.role = params.role;
  account.updated = new Date();

  await account.save();
  return basicDetails(account);
}

export async function deleteAccount(id: number): Promise<void> {
  const account = await db.Account.findByPk(id);
  if (!account) throw 'Account not found';
  await account.destroy();
}

export async function ownsRefreshToken(accountId: number, token: string): Promise<boolean> {
  const found = await db.RefreshToken.findOne({ where: { token, account: accountId } });
  return !!found;
}
