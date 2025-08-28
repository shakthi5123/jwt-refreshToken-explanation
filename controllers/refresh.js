// refresh.js (controller)
import User from "../models/User.js";
import jwt from "jsonwebtoken";

const generateAccessToken = (userId) => {
  return jwt.sign({ id: userId }, process.env.JWT_SECRET, { expiresIn: "15m" });
};

const generateRefreshToken = (userId) => {
  return jwt.sign({ id: userId }, process.env.JWT_SECRET, { expiresIn: "7d" });
};

export const refresh = async (req, res) => {
  try {
    // 1. Get refresh token from cookie
    const refreshToken = req.cookies.jwt;
    if (!refreshToken) return res.status(401).json({ message: "No token found" });

    // 2. Find user with that token
    const user = await User.findOne({ refreshToken });
    if (!user) return res.status(403).json({ message: "Invalid token" });

    // 3. Verify token
    jwt.verify(refreshToken, process.env.JWT_SECRET, async (err, decoded) => {
      if (err || user._id.toString() !== decoded.id) {
        return res.status(403).json({ message: "Invalid token" });
      }

      // 4. Generate new tokens
      const newAccessToken = generateAccessToken(user._id);
      const newRefreshToken = generateRefreshToken(user._id);

      // 5. Save new refresh token in DB
      user.refreshToken = newRefreshToken;
      await user.save();

      // 6. Send new refresh token in cookie
      res.cookie("jwt", newRefreshToken, {
        httpOnly: true,
        secure: false,
        sameSite: "strict",
      });

      // 7. Send new access token in response
      res.json({ accessToken: newAccessToken });
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
};