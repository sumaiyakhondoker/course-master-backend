const bcrypt = require("bcrypt");

(async () => {
  if (!process.env.PASSWORD_TO_HASH) {
    throw new Error("PASSWORD_TO_HASH is required");
  }
  const hash = await bcrypt.hash(process.env.PASSWORD_TO_HASH, 10);
  console.log(hash);
})();
