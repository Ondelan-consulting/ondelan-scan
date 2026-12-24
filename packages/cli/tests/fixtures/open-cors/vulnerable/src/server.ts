import cors from "cors";
import express from "express";
const app = express();
app.use(cors({ origin: "*", credentials: true }));
app.use((_req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Credentials", "true");
  next();
});
