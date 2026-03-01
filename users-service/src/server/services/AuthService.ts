import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';

export class AuthService {
  async authenticate(username: string, password: string) {
    const user = await UserService.getUser(username);
    if (!user) {
      throw new Error('User not found');
    }
    const isValidPassword = await bcrypt.compare(password, user.password);
    if (!isValidPassword) {
      throw new Error('Invalid password');
    }
    const token = jwt.sign({ userId: user.id }, process.env.SECRET_KEY, {
      expiresIn: '1h',
    });
    return token;
  }
}