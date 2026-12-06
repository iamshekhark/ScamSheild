// Nodemailer SMTP Transporter Wrapper with Timeouts, Input Validation, and Resilience

let nodemailer;
try {
  nodemailer = require("nodemailer");
} catch {
  try {
    const path = require("node:path");
    nodemailer = require(path.join(__dirname, "..", "node_modules", "nodemailer"));
  } catch (err) {
    throw new Error("Missing nodemailer dependency. Run 'npm install' or 'npm install --prefix mail-service'. Details: " + err.message);
  }
}

// Auto-load dotenv from mail-service/.env or root if not yet populated
if (!process.env.SMTP_HOST) {
  try {
    const path = require("node:path");
    require("dotenv").config({ path: path.join(__dirname, "..", ".env") });
    if (!process.env.SMTP_HOST) {
      require("dotenv").config({ path: path.join(__dirname, "..", "..", ".env") });
    }
  } catch {}
}

class MailerService {
  constructor(config = {}) {
    if (config.transporter) {
      this.transporter = config.transporter;
      this.host = config.host || "mock-transport";
      this.port = parseInt(config.port || "587", 10);
      this.secure = config.secure ?? false;
      this.user = config.user || "mock-user@example.com";
      this.pass = config.pass || "mock-pass";
      this.from = config.from || process.env.FROM_EMAIL || "ScamShield Security <alerts@scamshield.local>";
      this.connectionTimeout = 10000;
      this.greetingTimeout = 10000;
      this.socketTimeout = 15000;
      return;
    }

    this.host = config.host !== undefined ? config.host : (process.env.SMTP_HOST || "");
    this.port = parseInt(config.port !== undefined ? config.port : (process.env.SMTP_PORT || "587"), 10);
    this.secure = config.secure ?? (process.env.SMTP_SECURE === "true" || this.port === 465);
    this.user = config.user !== undefined ? config.user : (process.env.SMTP_USER || "");
    this.pass = config.pass !== undefined ? config.pass : (process.env.SMTP_PASS || "");
    this.from = config.from !== undefined ? config.from : (process.env.FROM_EMAIL || "ScamShield Security <alerts@scamshield.local>");

    this.connectionTimeout = parseInt(config.connectionTimeout || process.env.SMTP_CONNECTION_TIMEOUT || "10000", 10);
    this.greetingTimeout = parseInt(config.greetingTimeout || process.env.SMTP_GREETING_TIMEOUT || "10000", 10);
    this.socketTimeout = parseInt(config.socketTimeout || process.env.SMTP_SOCKET_TIMEOUT || "15000", 10);

    this.transporter = null;
    this.initTransporter();
  }

  initTransporter() {
    if (!this.host || !this.user) {
      // Unconfigured or testing mode
      this.transporter = null;
      return;
    }

    this.transporter = nodemailer.createTransport({
      host: this.host,
      port: this.port,
      secure: this.secure,
      auth: {
        user: this.user,
        pass: this.pass
      },
      connectionTimeout: this.connectionTimeout,
      greetingTimeout: this.greetingTimeout,
      socketTimeout: this.socketTimeout
    });
  }

  isConfigured() {
    return Boolean(this.transporter);
  }

  validateSmtpConfig() {
    const issues = [];
    if (!this.host) issues.push("Missing SMTP_HOST");
    if (!this.user) issues.push("Missing SMTP_USER");
    if (!this.pass) issues.push("Missing SMTP_PASS");
    return {
      valid: issues.length === 0,
      issues
    };
  }

  async verifyConnection() {
    if (!this.transporter) {
      return { configured: false, status: "SMTP unconfigured (missing host or user)" };
    }
    try {
      await this.transporter.verify();
      return { configured: true, status: "SMTP connection verified" };
    } catch (err) {
      return { configured: true, status: "SMTP verification failed", error: err.message };
    }
  }

  validateEmail(email) {
    if (!email || typeof email !== "string") return false;
    // Standard RFC-5322 permissive email regex
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    return emailRegex.test(email.trim());
  }

  async sendMail({ to, subject, html, text }) {
    if (!to || !this.validateEmail(to)) {
      throw new Error(`Invalid destination email address: '${to}'`);
    }

    if (!subject || typeof subject !== "string" || !subject.trim()) {
      throw new Error("Missing email subject");
    }

    if (!html && !text) {
      throw new Error("Email body content (html or text) is required");
    }

    if (!this.transporter) {
      throw new Error("SMTP transporter is not configured on this server");
    }

    const mailOptions = {
      from: this.from,
      to: to.trim(),
      subject: subject.trim(),
      text: text || undefined,
      html: html || undefined
    };

    let info;
    try {
      info = await this.transporter.sendMail(mailOptions);
    } catch (err) {
      // Categorize and sanitize SMTP failure errors without leaking credentials
      if (err.code === "EAUTH" || err.responseCode === 535 || /invalid login|credentials|username and password/i.test(err.message)) {
        throw new Error("SMTP authentication failed. Please verify email credentials.");
      }
      if (err.code === "ETIMEDOUT" || err.code === "ESOCKETTIMEDOUT" || err.code === "ECONNRESET" || err.code === "ENOTFOUND" || /timeout|greeting/i.test(err.message)) {
        throw new Error("SMTP connection timeout. Mail server is unreachable.");
      }
      if (err.code === "EENVELOPE" || err.responseCode === 550 || err.responseCode === 553 || /rejected|recipient/i.test(err.message)) {
        throw new Error(`Recipient address '${to}' was rejected by the mail server.`);
      }

      // Default sanitized error
      let safeMsg = err.message || "Failed to send email via SMTP transporter";
      if (this.pass && safeMsg.includes(this.pass)) {
        safeMsg = safeMsg.replace(new RegExp(this.pass, "g"), "[REDACTED]");
      }
      throw new Error(safeMsg);
    }

    // Explicit rejected-recipient check: reject if recipient was rejected by server
    if (info && Array.isArray(info.rejected) && info.rejected.length > 0) {
      throw new Error(`Recipient address '${to}' was rejected by the mail server.`);
    }

    return {
      success: true,
      messageId: info.messageId,
      accepted: info.accepted,
      rejected: info.rejected || []
    };
  }
}

module.exports = {
  MailerService
};
