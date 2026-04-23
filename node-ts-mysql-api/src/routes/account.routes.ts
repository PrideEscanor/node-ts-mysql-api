import { Router, Request, Response, NextFunction } from 'express';
import authorize from '../_middleware/authorize';
import Role from '../_helpers/role';
import accountService from '../accounts/account.service';

const router = Router();

function ipAddress(req: Request): string {
  return req.ip ?? req.socket.remoteAddress ?? 'unknown';
}

function origin(req: Request): string {
  return req.get('origin') ?? `${req.protocol}://${req.get('host')}`;
}

// ─── Public Routes ────────────────────────────────────────────────────────────

router.post('/register', async (req: Request, res: Response, next: NextFunction) => {
  try {
    await accountService.register(req.body, origin(req));
    res.json({ message: 'Registration successful, please check your email for verification instructions' });
  } catch (err) { next(err); }
});

router.post('/verify-email', async (req: Request, res: Response, next: NextFunction) => {
  try {
    await accountService.verifyEmail(req.body);
    res.json({ message: 'Verification successful, you can now login' });
  } catch (err) { next(err); }
});

router.post('/authenticate', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const result = await accountService.authenticate({ ...req.body, ipAddress: ipAddress(req) });
    setRefreshTokenCookie(res, result.refreshToken);
    res.json(result);
  } catch (err) { next(err); }
});

router.post('/refresh-token', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const result = await accountService.refreshToken({ token: req.cookies['refreshToken'], ipAddress: ipAddress(req) });
    setRefreshTokenCookie(res, result.refreshToken);
    res.json(result);
  } catch (err) { next(err); }
});

router.post('/revoke-token', authorize(), async (req: any, res: Response, next: NextFunction) => {
  try {
    const token: string = req.body.token || req.cookies['refreshToken'];
    if (!token) { res.status(400).json({ message: 'Token is required' }); return; }

    if (!req.auth.ownsToken(token) && req.auth.role !== Role.Admin) {
      res.status(403).json({ message: 'Unauthorized' }); return;
    }

    await accountService.revokeToken({ token, ipAddress: ipAddress(req) });
    res.json({ message: 'Token revoked' });
  } catch (err) { next(err); }
});

router.post('/forgot-password', async (req: Request, res: Response, next: NextFunction) => {
  try {
    await accountService.forgotPassword({ email: req.body.email }, origin(req));
    res.json({ message: 'Please check your email for password reset instructions' });
  } catch (err) { next(err); }
});

router.post('/validate-reset-token', async (req: Request, res: Response, next: NextFunction) => {
  try {
    await accountService.validateResetToken(req.body);
    res.json({ message: 'Token is valid' });
  } catch (err) { next(err); }
});

router.post('/reset-password', async (req: Request, res: Response, next: NextFunction) => {
  try {
    await accountService.resetPassword(req.body);
    res.json({ message: 'Password reset successful, you can now login' });
  } catch (err) { next(err); }
});

// ─── Protected Routes ─────────────────────────────────────────────────────────

router.get('/', authorize(Role.Admin), async (_req: Request, res: Response, next: NextFunction) => {
  try {
    res.json(await accountService.getAll());
  } catch (err) { next(err); }
});

router.get('/:id', authorize(), async (req: any, res: Response, next: NextFunction) => {
  try {
    const id = parseInt(String(req.params['id']));
    if (req.auth.role !== Role.Admin && req.auth.id !== id) {
      res.status(403).json({ message: 'Forbidden' }); return;
    }
    res.json(await accountService.getById(id));
  } catch (err) { next(err); }
});

router.post('/', authorize(Role.Admin), async (req: Request, res: Response, next: NextFunction) => {
  try {
    res.status(201).json(await accountService.create(req.body));
  } catch (err) { next(err); }
});

router.put('/:id', authorize(), async (req: any, res: Response, next: NextFunction) => {
  try {
    const id = parseInt(String(req.params['id']));
    if (req.auth.role !== Role.Admin && req.auth.id !== id) {
      res.status(403).json({ message: 'Forbidden' }); return;
    }
    if (req.body.role && req.auth.role !== Role.Admin) delete req.body.role;
    res.json(await accountService.update(id, req.body));
  } catch (err) { next(err); }
});

router.delete('/:id', authorize(), async (req: any, res: Response, next: NextFunction) => {
  try {
    const id = parseInt(String(req.params['id']));
    if (req.auth.role !== Role.Admin && req.auth.id !== id) {
      res.status(403).json({ message: 'Forbidden' }); return;
    }
    await accountService.delete(id);
    res.json({ message: 'Account deleted successfully' });
  } catch (err) { next(err); }
});

// ─── Helper ───────────────────────────────────────────────────────────────────

function setRefreshTokenCookie(res: Response, token: string): void {
  res.cookie('refreshToken', token, {
    httpOnly: true,
    expires: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
    sameSite: 'strict',
  });
}

export default router;
