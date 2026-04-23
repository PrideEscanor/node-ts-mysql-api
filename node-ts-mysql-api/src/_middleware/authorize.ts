import { expressjwt } from 'express-jwt';
import { Response, NextFunction } from 'express';
import config from '../config/config.json';
import db from '../_helpers/db';

const secret = config.secret;

export default function authorize(roles: any = []) {
  if (typeof roles === 'string') {
    roles = [roles];
  }

  return [
    expressjwt({ secret, algorithms: ['HS256'], requestProperty: 'auth' }),

    async (req: any, res: Response, next: NextFunction) => {
      try {
        const id = req.auth?.id ?? req.auth?.sub;
        console.log('[authorize] req.auth:', req.auth);
        console.log('[authorize] resolved id:', id);
        const account: any = await db.Account.findByPk(id);
        console.log('[authorize] account found:', account?.id, 'role:', account?.role, 'roles required:', roles);

        if (!account || (roles.length && !roles.includes(account.role))) {
          console.log('[authorize] REJECTED - account:', !!account, 'role check failed:', roles.length && !roles.includes(account?.role));
          return res.status(401).json({ message: 'Unauthorized' });
        }

        req.user = req.auth;
        req.user.role = account.role;
        const refreshTokens = await db.RefreshToken.findAll({ where: { accountId: account.id } });
        req.user.ownsToken = (token: string) => !!refreshTokens.find((x: any) => x.token === token);
        next();
      } catch (err) {
        next(err);
      }
    },
  ];
}
