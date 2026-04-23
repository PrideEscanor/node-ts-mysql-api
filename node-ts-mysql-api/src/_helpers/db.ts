import mysql from 'mysql2/promise';
import { Sequelize, Model, ModelStatic } from 'sequelize';
import config from '../config/config.json';
import accountModel from '../accounts/account.model';
import refreshTokenModel from '../accounts/refresh-token.model';

interface Db {
  sequelize: Sequelize;
  Account: ModelStatic<Model>;
  RefreshToken: ModelStatic<Model>;
}

const db = {} as Db;
export default db;

initialize();

async function initialize(): Promise<void> {
  const { host, port, user, password, database } = config.database;

  const connection = await mysql.createConnection({ host, port, user, password });
  await connection.query(`CREATE DATABASE IF NOT EXISTS \`${database}\`;`);
  await connection.end();
  console.log(`✅ Database "${database}" ready`);

  const sequelize = new Sequelize(database, user, password, {
    host,
    port,
    dialect: 'mysql',
    logging: false,
  });

  db.Account = accountModel(sequelize);
  db.RefreshToken = refreshTokenModel(sequelize);
  db.sequelize = sequelize;

  db.Account.hasMany(db.RefreshToken, { onDelete: 'CASCADE' });
  db.RefreshToken.belongsTo(db.Account);

  await sequelize.sync();
  console.log('✅ Database models synced');
}
