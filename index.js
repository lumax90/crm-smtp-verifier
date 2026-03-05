const express = require("express");
const dns = require("dns");
const net = require("net");
const cors = require("cors");

const app = express();
app.use(cors());
app.use(express.json());

const API_KEY = process.env.API_KEY || "pixl-smtp-secret-key";
const PORT = process.env.PORT || 3025;

// ─── Auth middleware ───
function auth(req, res, next) {
    const key = req.headers["x-api-key"];
    if (key !== API_KEY) {
        return res.status(401).json({ error: "Invalid API key" });
    }
    next();
}

// ─── Get MX records ───
function getMxRecords(domain) {
    return new Promise((resolve, reject) => {
        dns.resolveMx(domain, (err, records) => {
            if (err) return reject(err);
            records.sort((a, b) => a.priority - b.priority);
            resolve(records);
        });
    });
}

// ─── SMTP Check ───
function smtpCheck(email, mxHost, timeout = 10000) {
    return new Promise((resolve) => {
        const socket = new net.Socket();
        let step = 0;
        let resolved = false;
        const domain = email.split("@")[1];

        const finish = (result) => {
            if (resolved) return;
            resolved = true;
            try { socket.destroy(); } catch { }
            resolve(result);
        };

        socket.setTimeout(timeout);
        socket.on("timeout", () =>
            finish({ exists: false, catchAll: false, message: "Timeout", isError: true })
        );
        socket.on("error", (err) =>
            finish({ exists: false, catchAll: false, message: err.message, isError: true })
        );

        socket.on("data", (data) => {
            const response = data.toString();
            const code = parseInt(response.substring(0, 3), 10);

            switch (step) {
                case 0: // Greeting
                    if (code === 220) {
                        step++;
                        socket.write("EHLO verify.pixl.dev\r\n");
                    } else {
                        finish({ exists: false, catchAll: false, message: `Greeting: ${code}` });
                    }
                    break;
                case 1: // EHLO
                    if (code === 250) {
                        step++;
                        socket.write("MAIL FROM:<verify@pixl.dev>\r\n");
                    } else {
                        finish({ exists: false, catchAll: false, message: `EHLO: ${code}` });
                    }
                    break;
                case 2: // MAIL FROM
                    if (code === 250) {
                        step++;
                        // Catch-all check first with a random fake address
                        socket.write(`RCPT TO:<nonexist_${Date.now()}@${domain}>\r\n`);
                    } else {
                        finish({ exists: false, catchAll: false, message: `MAIL FROM: ${code}` });
                    }
                    break;
                case 3: // Catch-all probe
                    if (code === 250) {
                        // Accepts anything = catch-all domain
                        finish({ exists: true, catchAll: true, message: "Catch-all domain" });
                    } else {
                        // Not catch-all, reset and test real email
                        step = 5;
                        socket.write("RSET\r\n");
                    }
                    break;
                case 5: // RSET
                    if (code === 250) {
                        step++;
                        socket.write("MAIL FROM:<verify@pixl.dev>\r\n");
                    } else {
                        finish({ exists: false, catchAll: false, message: `RSET: ${code}` });
                    }
                    break;
                case 6: // Second MAIL FROM
                    if (code === 250) {
                        step++;
                        socket.write(`RCPT TO:<${email}>\r\n`);
                    } else {
                        finish({ exists: false, catchAll: false, message: `MAIL FROM2: ${code}` });
                    }
                    break;
                case 7: // Real RCPT TO
                    if (code === 250) {
                        finish({ exists: true, catchAll: false, message: "Mailbox exists" });
                    } else if ([550, 551, 553, 554].includes(code)) {
                        finish({ exists: false, catchAll: false, message: "Mailbox not found" });
                    } else {
                        finish({ exists: false, catchAll: false, message: `RCPT TO: ${code}` });
                    }
                    socket.write("QUIT\r\n");
                    break;
            }
        });

        socket.connect(25, mxHost);
    });
}

// ─── POST /verify — Verify single email ───
app.post("/verify", auth, async (req, res) => {
    try {
        const { email } = req.body;
        if (!email || !email.includes("@")) {
            return res.status(400).json({ error: "Valid email required" });
        }

        const domain = email.split("@")[1];
        console.log(`🔍 Verifying: ${email}`);

        let mxRecords;
        try {
            mxRecords = await getMxRecords(domain);
        } catch {
            return res.json({ email, result: "invalid", message: "No MX records", mxHost: null });
        }

        if (!mxRecords.length) {
            return res.json({ email, result: "invalid", message: "No MX records", mxHost: null });
        }

        const mxHost = mxRecords[0].exchange;
        const check = await smtpCheck(email, mxHost);

        let result;
        if (check.isError) result = "error";
        else if (check.catchAll) result = "catch_all";
        else if (check.exists) result = "valid";
        else result = "invalid";

        console.log(`  → ${email}: ${result} (${check.message})`);

        res.json({ email, result, mxHost, message: check.message });
    } catch (err) {
        console.error("Verify error:", err);
        res.status(500).json({ error: err.message });
    }
});

// ─── POST /verify-batch — Verify multiple emails ───
app.post("/verify-batch", auth, async (req, res) => {
    try {
        const { emails } = req.body;
        if (!Array.isArray(emails) || emails.length === 0) {
            return res.status(400).json({ error: "emails array required" });
        }

        // Limit batch size
        const batch = emails.slice(0, 20);
        const results = [];

        for (const email of batch) {
            if (!email || !email.includes("@")) {
                results.push({ email, result: "invalid", message: "Invalid format" });
                continue;
            }

            const domain = email.split("@")[1];
            console.log(`🔍 Batch verifying: ${email}`);

            try {
                const mxRecords = await getMxRecords(domain);
                if (!mxRecords.length) {
                    results.push({ email, result: "invalid", message: "No MX records" });
                    continue;
                }

                const mxHost = mxRecords[0].exchange;
                const check = await smtpCheck(email, mxHost);

                let result;
                if (check.isError) result = "error";
                else if (check.catchAll) result = "catch_all";
                else if (check.exists) result = "valid";
                else result = "invalid";

                console.log(`  → ${email}: ${result}`);
                results.push({ email, result, mxHost, message: check.message });

                // If we found a valid one, stop early (for enrichment optimization)
                if (result === "valid") break;

            } catch (err) {
                results.push({ email, result: "error", message: err.message });
            }

            // Small delay between checks
            await new Promise((r) => setTimeout(r, 300));
        }

        res.json({ success: true, results });
    } catch (err) {
        console.error("Batch verify error:", err);
        res.status(500).json({ error: err.message });
    }
});

// ─── Health check ───
app.get("/health", (_req, res) => {
    res.json({ status: "ok", port25: true, uptime: process.uptime() });
});

app.listen(PORT, () => {
    console.log(`⚡ SMTP Verifier running on port ${PORT}`);
    console.log(`   API Key: ${API_KEY.substring(0, 8)}...`);
});
