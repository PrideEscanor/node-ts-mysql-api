import { DataTypes, Model, Optional, Sequelize } from 'sequelize';
import Role from '../_helpers/role';

export type RoleType = typeof Role[keyof typeof Role];

export interface AccountAttributes {
  id: number;
  email: string;
  passwordHash: string;
  title: string;
  firstName: string;
  lastName: string;
  role: RoleType;
  verificationToken?: string;
  verified?: Date;
  resetToken?: string;
  resetTokenExpires?: Date;
  passwordReset?: Date;
  isVerified: boolean;
  created: Date;
  updated: Date;
}

export interface AccountCreationAttributes
  extends Optional<
    AccountAttributes,
    | 'id'
    | 'verificationToken'
    | 'verified'
    | 'resetToken'
    | 'resetTokenExpires'
    | 'passwordReset'
    | 'isVerified'
    | 'created'
    | 'updated'
  > {}

export class Account
  extends Model<AccountAttributes, AccountCreationAttributes>
  implements AccountAttributes
{
  declare id: number;
  declare email: string;
  declare passwordHash: string;
  declare title: string;
  declare firstName: string;
  declare lastName: string;
  declare role: RoleType;
  declare verificationToken?: string;
  declare verified?: Date;
  declare resetToken?: string;
  declare resetTokenExpires?: Date;
  declare passwordReset?: Date;
  declare isVerified: boolean;
  declare created: Date;
  declare updated: Date;
}

export function initAccountModel(sequelize: Sequelize): void {
  Account.init(
    {
      id: { type: DataTypes.INTEGER, autoIncrement: true, primaryKey: true },
      email: { type: DataTypes.STRING, allowNull: false, unique: true },
      passwordHash: { type: DataTypes.STRING, allowNull: false },
      title: { type: DataTypes.STRING, allowNull: false },
      firstName: { type: DataTypes.STRING, allowNull: false },
      lastName: { type: DataTypes.STRING, allowNull: false },
      role: { type: DataTypes.ENUM(...Object.values(Role)), allowNull: false, defaultValue: Role.User },
      verificationToken: { type: DataTypes.STRING },
      verified: { type: DataTypes.DATE },
      resetToken: { type: DataTypes.STRING },
      resetTokenExpires: { type: DataTypes.DATE },
      passwordReset: { type: DataTypes.DATE },
      isVerified: {
        type: DataTypes.VIRTUAL,
        get(this: Account) {
          return !!(this.verified || this.passwordReset);
        },
      },
      created: { type: DataTypes.DATE, defaultValue: DataTypes.NOW },
      updated: { type: DataTypes.DATE, defaultValue: DataTypes.NOW },
    },
    {
      sequelize,
      modelName: 'Account',
      tableName: 'accounts',
      timestamps: false,
    }
  );
}
