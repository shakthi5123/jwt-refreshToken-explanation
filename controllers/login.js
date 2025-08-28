// login.js (controller)
import User from "../models/User.js";
import jwt from "jsonwebtoken";
import bcrypt from "bcrypt";

const generateAccessToken = (userId) => {
  return jwt.sign({ id: userId }, process.env.JWT_SECRET, { expiresIn: "15m" });
};

const generateRefreshToken = (userId) => {
  return jwt.sign({ id: userId }, process.env.JWT_SECRET, { expiresIn: "7d" });
};

export const login = async (req, res) => {
  try {
    const { email, password } = req.body;

    // 1. Find user
    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ message: "User not found" });

    // 2. Check password
    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(400).json({ message: "Invalid credentials" });

    // 3. Generate tokens
    const accessToken = generateAccessToken(user._id);
    const refreshToken = generateRefreshToken(user._id);

    // 4. Save refresh token in DB
    user.refreshToken = refreshToken;
    await user.save();

    // 5. Send refresh token as HttpOnly cookie
    res.cookie("jwt", refreshToken, {
      httpOnly: true,   // cannot be accessed by JS
      secure: false,    // set true in production with HTTPS
      sameSite: "strict",
    });

    // 6. Send access token in response
    res.json({ accessToken });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
};