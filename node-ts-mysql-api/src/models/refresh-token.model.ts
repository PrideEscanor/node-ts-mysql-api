import { DataTypes, Model, Optional, Sequelize } from 'sequelize';

export interface RefreshTokenAttributes {
  id: number;
  accountId: number;
  token: string;
  expires: Date;
  created: Date;
  createdByIp: string;
  revoked?: Date;
  revokedByIp?: string;
  replacedByToken?: string;
  isExpired: boolean;
  isActive: boolean;
}

export interface RefreshTokenCreationAttributes
  extends Optional<
    RefreshTokenAttributes,
    'id' | 'revoked' | 'revokedByIp' | 'replacedByToken' | 'isExpired' | 'isActive' | 'created'
  > {}

export class RefreshToken
  extends Model<RefreshTokenAttributes, RefreshTokenCreationAttributes>
  implements RefreshTokenAttributes
{
  declare id: number;
  declare accountId: number;
  declare token: string;
  declare expires: Date;
  declare created: Date;
  declare createdByIp: string;
  declare revoked?: Date;
  declare revokedByIp?: string;
  declare replacedByToken?: string;
  declare isExpired: boolean;
  declare isActive: boolean;
}

export function initRefreshTokenModel(sequelize: Sequelize): void {
  RefreshToken.init(
    {
      id: { type: DataTypes.INTEGER, autoIncrement: true, primaryKey: true },
      accountId: { type: DataTypes.INTEGER, allowNull: false },
      token: { type: DataTypes.STRING, allowNull: false },
      expires: { type: DataTypes.DATE, allowNull: false },
      created: { type: DataTypes.DATE, defaultValue: DataTypes.NOW },
      createdByIp: { type: DataTypes.STRING, allowNull: false },
      revoked: { type: DataTypes.DATE },
      revokedByIp: { type: DataTypes.STRING },
      replacedByToken: { type: DataTypes.STRING },
      isExpired: {
        type: DataTypes.VIRTUAL,
        get(this: RefreshToken) {
          return new Date() >= this.expires;
        },
      },
      isActive: {
        type: DataTypes.VIRTUAL,
        get(this: RefreshToken) {
          return !this.revoked && new Date() < this.expires;
        },
      },
    },
    {
      sequelize,
      modelName: 'RefreshToken',
      tableName: 'refresh_tokens',
      timestamps: false,
    }
  );
}
