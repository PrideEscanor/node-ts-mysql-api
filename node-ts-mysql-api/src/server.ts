import express from 'express';
import bodyParser from 'body-parser';
import cookieParser from 'cookie-parser';
import cors from 'cors';
import jwt from 'jsonwebtoken';
import errorHandler from './_middleware/error-handler';
import './_helpers/db';
import db from './_helpers/db';
import config from './config/config.json';
import accountsController from './accounts/accounts.controller';
import swaggerDocs from './_helpers/swagger';

const app = express();

app.use(bodyParser.urlencoded({ extended: false }));
app.use(bodyParser.json());
app.use(cookieParser());
app.use(cors({ origin: (origin, callback) => callback(null, true), credentials: true }));


app.get('/debug-token', async (req: any, res: any) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.json({ error: 'no token' });
  try {
    const decoded: any = jwt.verify(token, config.secret);
    const account = await db.Account.findByPk(decoded.id ?? decoded.sub);
    res.json({
      decoded,
      accountFound: !!account,
      accountRole: account ? (account as any).role : null
    });
  } catch (e: any) {
    res.json({ jwtError: e.message });
  }
});


app.use('/accounts', accountsController);
app.use('/api-docs', swaggerDocs);
app.use(errorHandler);

const port = process.env.NODE_ENV === 'production' ? (process.env.PORT || 80) : 4000;
app.listen(port, () => console.log('Server listening on port ' + port));
