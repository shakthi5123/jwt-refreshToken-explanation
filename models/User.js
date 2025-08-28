import mongoose from "mongoose";

const userSchema = new mongoose.Schema({
    email: { type: String, required: true, unique: true },
    password: { type: String, required: true },
    refreshToken: { type: String } // store latest refresh token
}, { timestamps: true })

export default mongoose.model("User", userSchema);