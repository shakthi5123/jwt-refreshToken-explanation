import User from "../models/User"
import bcryt from "bcrypt"
import jwt from "jsonwebtoken"

/* ---------------- helpers ---------------- */
const createAccessToken = (userId) => {
    jwt.sign({ id: userId }, process.env.JWT_SECRET, { expiresIn: "15"});
}

const createRefreshToken = (userId) => {
    jwt.sign({ id: userId}, process.env.JWT_SECRET, { expiresIn: "7d"})
}

/* ---------------- SIGNUP ---------------- */
export const signup = async (req, res) => {
    try {
        const { email, password } = req.body
        if( !email || !password )return res.status(400).json({ error: "Email and password required" });

        // prevent duplicate users
        const exists = await User.findOne({email})
        if (exists) return res.status(409).json({ error: "User already exists" });

        // hash password
        const hashed = await bcryt.hash(password, 10)

        const user = new User({ email, password: hashed})
        await user.save()

        return res.status(201).json({ message: "User created" });
    } catch (err) {
        console.error(err);
        return res.status(500).json({ error: "Server error" });
    }
}


/* ---------------- LOGIN ---------------- */
export const login = async(req, res) => {
    try {
        const { email, password } = req.body
        if (!email || !password) return res.status(400).json({ error: "Email and password required" });

        const user = await User.findOne({ email });
        if (!user) return res.status(400).json({ error: "Invalid credentials" });

        const match = await bcryt.compare(password, user.password)
        if (!match) return res.status(400).json({ error: "Invalid credentials" });

    // create tokens
    const accessToken = createAccessToken(user._id)
    const refreshToken = createRefreshToken(user._id)

    // store refresh token in DB (single current refresh token per user)
    user.refreshToken = refreshToken
    await user.save()

    // set refresh token in httpOnly cookie
    res.cookie("jwt", refreshToken, {
        httpOnly: true,
        secure: false,
        samesite: "strict",
        maxAge: 7 * 24 * 60 * 60 * 1000 // 7 days
    })

    // send access token in body
    return res.json({ accessToken })
    } catch (error) {
        console.error(err);
        return res.status(500).json({ error: "Server error" });
    }
}

/* ---------------- REFRESH (Rotation) ----------------
  Steps:
  1. Read cookie refresh token from req.cookies.jwt.
  2. Find user with that refresh token in DB.
  3. Verify token signature + user id.
  4. If OK -> create NEW refresh token (rotation) and NEW access token.
  5. Save new refresh token in DB and set cookie to new refresh token.
*/

export const refresh = async (req, res) => {
    try {
        const token = req.cookie?.jwt
        if(!token) return res.sendStatus(401); // no token

        // find user with this refresh token
        const user = await User.findOne({refreshToken: token})
        if (!user) return res.sendStatus(403); // token not in DB (maybe revoked)

        // verify token
        jwt.verify(token, process.env.JWT_SECRET, async (err, decoded) => {
            if(err || user._id.toString() !== decoded)
                return res.sendStatus(403);
        })

        // rotate: issue new refresh token and access token
        const newRefreshToken = createRefreshToken(user._id);
        const newAccessToken = createAccessToken(user._id);

        // save rotated refresh token in DB
      user.refreshToken = newRefreshToken;
      await user.save();

      // set new cookie
      res.cookie("jwt", newRefreshToken, {
        httpOnly: true,
        secure: false,
        sameSite: "strict",
        maxAge: 7 * 24 * 60 * 60 * 1000
      });

      return res.json({ accessToken: newAccessToken });

    } catch (err) {
        console.error(err);
        return res.status(500).json({ error: "Server error" });
    }
}

/* ---------------- LOGOUT ----------------
  Steps:
  1. Read cookie.
  2. If there is a user with that refresh token, clear it from DB.
  3. Clear cookie.
*/

export const logout = async (req, res) => {
  try {
    const token = req.cookies?.jwt;
    if (!token) {
      res.clearCookie("jwt");
      return res.sendStatus(204);
    }

    const user = await User.findOne({ refreshToken: token });
    if (user) {
      user.refreshToken = null;
      await user.save();
    }

    res.clearCookie("jwt");
    return res.json({ message: "Logged out" });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: "Server error" });
  }
}