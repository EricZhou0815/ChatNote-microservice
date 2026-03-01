import { Request, Response } from 'express';
import { UserService } from '../services/UserService';
import { AuthService } from '../services/AuthService';

export class AuthController {
    private userService: UserService;
    private authService: AuthService;

    constructor(userService: UserService, authService: AuthService) {
        this.userService = userService;
        this.authService = authService;
    }

    public async login(req: Request, res: Response) {
        try {
            const { email, password } = req.body;
            const user = await this.userService.getUserByEmail(email);
            if (!user) {
                return res.status(401).send('Invalid email or password');
            }
            const isValidPassword = await this.authService.comparePasswords(password, user.password);
            if (!isValidPassword) {
                return res.status(401).send('Invalid email or password');
            }
            const token = await this.authService.generateToken(user);
            return res.send({ token });
        } catch (error) {
            return res.status(500).send('Internal server error');
        }
    }
}