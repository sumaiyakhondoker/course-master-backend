// middleware to authenticate JWT tokens

const jwt = require("jsonwebtoken");
const User = require("../models/User");

const authMiddleware = async (req, res, next) => {
  const header = req.headers.authorization;
  if (!header || !/^Bearer \S+$/.test(header)) {
    return res.status(401).json({ message: "Not authorized" });
  }

  try {
    const decoded = jwt.verify(header.slice(7), process.env.JWT_SECRET);
    if (!decoded.id) {
      return res.status(401).json({ message: "Not authorized" });
    }

    const user = await User.findById(decoded.id).select("_id role isBanned");
    if (!user || user.isBanned) {
      return res.status(401).json({ message: "Not authorized" });
    }

    req.user = { id: String(user._id), role: user.role };
    next();
  } catch (err) {
    if (err.name === "JsonWebTokenError" || err.name === "TokenExpiredError" || err.name === "NotBeforeError") {
      return res.status(401).json({ message: "Not authorized" });
    }
    next(err);
  }
};

module.exports = authMiddleware;
