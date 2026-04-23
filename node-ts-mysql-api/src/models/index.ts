import { Sequelize } from 'sequelize';
import config from '../config/config.json';
import { Account, initAccountModel } from './account.model';
import { RefreshToken, initRefreshTokenModel } from './refresh-token.model';

const { host, port, name, user, password } = config.database;

export const sequelize = new Sequelize(name, user, password, {
  host,
  port,
  dialect: 'mysql',
  logging: false,
});

initAccountModel(sequelize);
initRefreshTokenModel(sequelize);

// Associations
Account.hasMany(RefreshToken, { foreignKey: 'accountId', as: 'refreshTokens' });
RefreshToken.belongsTo(Account, { foreignKey: 'accountId', as: 'account' });

export { Account, RefreshToken };
