const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const cors = require('cors');
const path = require('path');
const { v4: uuidv4 } = require('uuid');

const app = express();
const port = 3000;

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Initialize SQLite database
const db = new sqlite3.Database(path.join(__dirname, 'database.sqlite'), (err) => {
    if (err) {
        console.error('Error opening database', err.message);
    } else {
        console.log('Connected to the SQLite database.');
        db.run(`CREATE TABLE IF NOT EXISTS licenses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            license_key TEXT UNIQUE,
            ip_address TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            used_at DATETIME
        )`);
    }
});

// Helper to get true IP even behind proxies (like Ngrok or Vercel)
function getClientIp(req) {
    let ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress || req.ip;
    if (ip && ip.includes(',')) {
        ip = ip.split(',')[0].trim();
    }
    return ip;
}

// Generate a new license key (Admin only)
app.post('/api/generate', (req, res) => {
    const newKey = 'TRND-' + uuidv4().split('-')[0].toUpperCase() + '-' + uuidv4().split('-')[1].toUpperCase();
    
    db.run(`INSERT INTO licenses (license_key) VALUES (?)`, [newKey], function(err) {
        if (err) {
            return res.status(500).json({ success: false, error: err.message });
        }
        res.json({ success: true, key: newKey });
    });
});

// Verify a license key from the extension
app.post('/api/verify', (req, res) => {
    const { key } = req.body;
    const clientIp = getClientIp(req);

    if (!key) {
        return res.status(400).json({ success: false, error: 'Key is required' });
    }

    db.get(`SELECT * FROM licenses WHERE license_key = ?`, [key], (err, row) => {
        if (err) {
            return res.status(500).json({ success: false, error: 'Database error' });
        }
        
        if (!row) {
            return res.status(404).json({ success: false, error: 'Invalid License Key' });
        }

        // First time use: Bind IP
        if (!row.ip_address) {
            db.run(`UPDATE licenses SET ip_address = ?, used_at = CURRENT_TIMESTAMP WHERE id = ?`, [clientIp, row.id], (updateErr) => {
                if (updateErr) {
                    return res.status(500).json({ success: false, error: 'Failed to bind IP' });
                }
                return res.json({ success: true, message: 'License Activated', boundIp: clientIp });
            });
        } 
        // Subsequent use: Check IP
        else {
            if (row.ip_address === clientIp) {
                return res.json({ success: true, message: 'License Verified', boundIp: clientIp });
            } else {
                return res.status(403).json({ success: false, error: 'This license is already bound to another device/IP.' });
            }
        }
    });
});

// Get all licenses for Admin UI
app.get('/api/licenses', (req, res) => {
    db.all(`SELECT * FROM licenses ORDER BY created_at DESC`, [], (err, rows) => {
        if (err) {
            return res.status(500).json({ success: false, error: err.message });
        }
        res.json({ success: true, data: rows });
    });
});

app.listen(port, () => {
    console.log(`Admin Server running at http://localhost:${port}`);
});
