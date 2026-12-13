const express = require("express");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());

app.get("/api/hello", (req, res) => {
    res.json({
        message: "Hello from Node.js backend!",
        service: "CloudShield Backend",
        status: "ok"
    });
});

app.get("/api/health", (req, res) => {
    res.json({
        status: "healthy"
    });
});

app.listen(PORT, "0.0.0.0", () => {
    console.log(`CloudShield backend listening on port ${PORT}`);
});
