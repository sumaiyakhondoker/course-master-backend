const test = require("node:test");
const assert = require("node:assert/strict");
const { randomBytes } = require("node:crypto");
const express = require("express");
const jwt = require("jsonwebtoken");
const User = require("../src/models/User");
const Course = require("../src/models/Course");

test("BUG-001 authentication and admin authorization", async () => {
  const oldSecret = process.env.JWT_SECRET;
  const oldAdminKey = process.env.ADMIN_REGISTRATION_KEY;
  const oldEmailUser = process.env.EMAIL_USER;
  const oldEmailPassword = process.env.EMAIL_PASSWORD;
  process.env.JWT_SECRET = randomBytes(32).toString("hex");
  process.env.ADMIN_REGISTRATION_KEY = randomBytes(32).toString("hex");
  delete process.env.EMAIL_USER;
  delete process.env.EMAIL_PASSWORD;

  const users = new Map();
  const originals = { findOne: User.findOne, findById: User.findById, create: User.create };
  const originalCreateCourse = Course.create;
  Course.create = async (data) => ({ _id: randomBytes(12).toString("hex"), ...data });
  User.findOne = async ({ email }) => users.get(email);
  User.findById = (id) => ({ select: async () => [...users.values()].find((user) => user._id === String(id)) });
  User.create = async (data) => {
    const user = { ...data, _id: randomBytes(12).toString("hex"), isBanned: false };
    users.set(user.email, user);
    return user;
  };

  const app = express();
  app.use(express.json());
  app.use("/api/auth", require("../src/routes/auth.routes"));
  app.use("/api/admin", require("../src/routes/admin.routes"));
  app.use("/api/users", require("../src/routes/user.routes"));
  app.use("/api/enrollments", require("../src/routes/enrollment.routes"));
  app.use("/api/assignments", require("../src/routes/assignment.routes"));
  app.use("/api/quizzes", require("../src/routes/quiz.routes"));
  app.use((err, req, res, next) => res.status(500).json({ message: "Server error" }));
  const server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const request = async (path, token, method = "GET", body) => {
    const response = await fetch(base + path, {
      method,
      headers: {
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(body ? { "Content-Type": "application/json" } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    return { status: response.status, body: await response.json() };
  };

  try {
    const protectedPaths = [
      "/api/auth/me", "/api/admin/enrollments", "/api/users/",
      "/api/enrollments/my", "/api/assignments/my", "/api/quizzes/my",
    ];
    for (const path of protectedPaths) {
      assert.equal((await request(path)).status, 401, `${path} missing token`);
      assert.equal((await request(path, "invalid.token.value")).status, 401, `${path} invalid token`);
    }

    const account = { name: "Temporary Test", email: "temporary@example.invalid", password: randomBytes(24).toString("hex") };
    assert.equal((await request("/api/auth/register", null, "POST", { ...account, role: "admin" })).status, 400);
    assert.equal((await request("/api/auth/register", null, "POST", { ...account, adminKey: "wrong-key" })).status, 400);
    const registered = await request("/api/auth/register", null, "POST", account);
    assert.equal(registered.status, 201);
    assert.equal(registered.body.user.role, "student");
    const badLogin = await request("/api/auth/login", null, "POST", { email: account.email, password: "wrong-password" });
    assert.equal(badLogin.status, 400);
    const login = await request("/api/auth/login", null, "POST", account);
    assert.equal(login.status, 200);
    assert.equal((await request("/api/auth/me", login.body.token)).status, 200);
    assert.equal((await request("/api/admin/enrollments", login.body.token)).status, 403);
    assert.equal((await request("/api/users/", login.body.token)).status, 403);

    const adminAccount = { name: "Temporary Admin", email: "temporary-admin@example.invalid", password: randomBytes(24).toString("hex") };
    const admin = await request("/api/auth/register", null, "POST", { ...adminAccount, role: "admin", adminKey: process.env.ADMIN_REGISTRATION_KEY });
    assert.equal(admin.status, 201);
    assert.equal(admin.body.user.role, "admin");
    assert.equal((await request("/api/admin/courses", admin.body.token, "POST", { title: "Test" })).status, 201);
    users.get(adminAccount.email).role = "student";
    assert.equal((await request("/api/admin/enrollments", admin.body.token)).status, 403);

    const forgedRole = jwt.sign({ id: registered.body.user.id, role: "admin" }, process.env.JWT_SECRET);
    assert.equal((await request("/api/admin/enrollments", forgedRole)).status, 403);
    const expired = jwt.sign({ id: registered.body.user.id }, process.env.JWT_SECRET, { expiresIn: -1 });
    assert.equal((await request("/api/auth/me", expired)).status, 401);

    const user = users.get(account.email);
    user.isBanned = true;
    assert.equal((await request("/api/auth/me", login.body.token)).status, 401);
    assert.equal((await request("/api/auth/login", null, "POST", account)).status, 400);
    users.delete(account.email);
    assert.equal((await request("/api/auth/me", login.body.token)).status, 401);
  } finally {
    server.close();
    Object.assign(User, originals);
    Course.create = originalCreateCourse;
    if (oldSecret === undefined) delete process.env.JWT_SECRET; else process.env.JWT_SECRET = oldSecret;
    if (oldAdminKey === undefined) delete process.env.ADMIN_REGISTRATION_KEY; else process.env.ADMIN_REGISTRATION_KEY = oldAdminKey;
    if (oldEmailUser === undefined) delete process.env.EMAIL_USER; else process.env.EMAIL_USER = oldEmailUser;
    if (oldEmailPassword === undefined) delete process.env.EMAIL_PASSWORD; else process.env.EMAIL_PASSWORD = oldEmailPassword;
  }
});
