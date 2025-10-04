const express = require('express');
const { Pool } = require('pg');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');
const nodemailer = require('nodemailer');
require('dotenv').config();

// --- Nodemailer Setup ---
const transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASS,
    },
});
console.log('Nodemailer transporter configured.');

// --- Core App Setup ---
const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());
app.use(express.static('public'));

// --- PostgreSQL Connection ---
const pool = new Pool({
    user: process.env.DB_USER,
    host: process.env.DB_HOST,
    database: process.env.DB_NAME,
    password: process.env.DB_PASSWORD,
    port: process.env.DB_PORT,
});
console.log('PostgreSQL Connection Pool created.');

// --- In-Memory OTP Storage ---
const otpStore = {};

// --- Database Setup Function ---
async function setupDatabase() {
    console.log('---!! RUNNING DATABASE SETUP !!---');
    const client = await pool.connect();
    try {
        const setupQuery = `
            DROP TABLE IF EXISTS appointments;
            DROP TABLE IF EXISTS faculty_profiles;
            DROP TABLE IF EXISTS users;

            CREATE TABLE users ( 
                id SERIAL PRIMARY KEY, 
                name VARCHAR(255) NOT NULL, 
                email VARCHAR(255) UNIQUE NOT NULL, 
                password VARCHAR(255) NOT NULL, 
                role VARCHAR(50) NOT NULL, 
                year_semester VARCHAR(100), 
                department VARCHAR(255), 
                designation VARCHAR(255), 
                office VARCHAR(255), 
                phone VARCHAR(20),
                created_at TIMESTAMPTZ DEFAULT NOW() 
            );
            
            CREATE TABLE faculty_profiles ( 
                user_id INT PRIMARY KEY, 
                availability JSONB DEFAULT '{}'::jsonb, 
                show_schedule BOOLEAN DEFAULT TRUE, 
                show_location BOOLEAN DEFAULT TRUE, 
                CONSTRAINT fk_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE 
            );
            
            CREATE TABLE appointments ( 
                id SERIAL PRIMARY KEY, 
                student_id INT NOT NULL, 
                faculty_id INT NOT NULL, 
                purpose TEXT NOT NULL, 
                date VARCHAR(50) NOT NULL, 
                time VARCHAR(50) NOT NULL, 
                status VARCHAR(50) DEFAULT 'pending', 
                created_at TIMESTAMPTZ DEFAULT NOW(), 
                CONSTRAINT fk_student FOREIGN KEY(student_id) REFERENCES users(id) ON DELETE CASCADE, 
                CONSTRAINT fk_faculty FOREIGN KEY(faculty_id) REFERENCES users(id) ON DELETE CASCADE 
            );

            CREATE INDEX idx_appointments_student_id ON appointments(student_id);
            CREATE INDEX idx_appointments_faculty_id ON appointments(faculty_id);
        `;
        await client.query(setupQuery);
        console.log('Tables created successfully.');

        const salt = await bcrypt.genSalt(10);
        const facultyPasswordHash = await bcrypt.hash('password', salt);
        const studentPasswordHash = await bcrypt.hash('password', salt);

        const facultyResult = await client.query(
            `INSERT INTO users (name, email, password, role, department, designation, office, phone) 
             VALUES ($1, $2, $3, 'faculty', 'Computer Science Engineering', 'Professor', 'Block IV - S01', '1234567890') 
             RETURNING id`, 
            ['Dr. Muzafar Rasool', 'm.rasool@i.com', facultyPasswordHash]
        );
        console.log('Faculty user inserted.');

        await client.query(
            `INSERT INTO users (name, email, password, role, department, year_semester, phone) 
             VALUES ($1, $2, $3, 'student', 'Computer Science Engineering', '3rd Year', '0987654321')`, 
            ['Syed Afaan', 'afaan@s.com', studentPasswordHash]
        );
        console.log('Student user inserted.');
        
        await client.query(
            `INSERT INTO faculty_profiles (user_id) VALUES ($1)`, 
            [facultyResult.rows[0].id]
        );
        console.log('Faculty profile created.');

        console.log('---!! DATABASE SETUP COMPLETE !!---');
    } catch (error) {
        console.error('---!! DATABASE SETUP FAILED !!---', error);
    } finally {
        client.release();
    }
}

// --- Middleware ---
const authMiddleware = (req, res, next) => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({ message: 'Authorization denied. No token provided.' });
    }
    try {
        const token = authHeader.split(' ')[1];
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        req.user = decoded;
        next();
    } catch (error) {
        res.status(401).json({ message: 'Token is not valid.' });
    }
};

// --- AUTHENTICATION APIS ---
app.post('/api/auth/login', async (req, res) => {
    const { email, password, role } = req.body;
    try {
        const result = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
        const user = result.rows[0];
        if (!user) return res.status(401).json({ message: 'Invalid credentials.' });

        const isMatch = await bcrypt.compare(password, user.password); 
        if (!isMatch) return res.status(401).json({ message: 'Invalid credentials.' });

        if (user.role !== role) {
            return res.status(401).json({ message: `This account is not a ${role} account.` });
        }

        const payload = { id: user.id, name: user.name, email: user.email, role: user.role };
        const token = jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: '3h' });
        
        const userResponse = {
            id: user.id, name: user.name, email: user.email, role: user.role,
            department: user.department, yearSemester: user.year_semester,
            designation: user.designation, office: user.office, phone: user.phone
        };
        
        res.json({ message: 'Login successful', token, user: userResponse });
    } catch (error) {
        res.status(500).json({ message: 'Server error during login.' });
    }
});

app.post('/api/auth/send-otp', async (req, res) => {
    const { email } = req.body;
    try {
        const existingUser = await pool.query('SELECT id FROM users WHERE email = $1', [email]);
        if (existingUser.rows.length > 0) {
            return res.status(400).json({ message: 'User with this email already exists.' });
        }
        
        const otp = Math.floor(100000 + Math.random() * 900000).toString();
        const expires = Date.now() + 5 * 60 * 1000;
        otpStore[email] = { otp, expires };
        console.log(`Generated OTP for ${email}: ${otp}`);

        const mailOptions = {
            from: process.env.EMAIL_USER,
            to: email,
            subject: 'Your OTP for IUST Appointment Portal',
            text: `Your One-Time Password is: ${otp}\n\nThis OTP is valid for 5 minutes.`,
        };

        await transporter.sendMail(mailOptions);
        res.json({ message: 'OTP sent successfully to your email.' });
    } catch (error) {
        console.error('Error in send-otp:', error);
        res.status(500).json({ message: 'Error sending OTP. Please try again later.' });
    }
});

app.post('/api/auth/register', async (req, res) => {
    const { name, email, password, phone, role, department, yearSemester, designation, office, otp } = req.body;
    try {
        const storedOtpData = otpStore[email];
        if (!storedOtpData || Date.now() > storedOtpData.expires || storedOtpData.otp !== otp) {
            return res.status(400).json({ message: 'Invalid or expired OTP.' });
        }
        delete otpStore[email];

        const existingUser = await pool.query('SELECT id FROM users WHERE email = $1', [email]);
        if (existingUser.rows.length > 0) {
            return res.status(400).json({ message: 'User with this email already exists.' });
        }

        const salt = await bcrypt.genSalt(10);
        const hashedPassword = await bcrypt.hash(password, salt);

        const query = role === 'student' ?
            `INSERT INTO users (name, email, password, role, department, year_semester, phone) VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *` :
            `INSERT INTO users (name, email, password, role, department, designation, office, phone) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING *`;
        const values = role === 'student' ?
            [name, email, hashedPassword, role, department, yearSemester, phone] :
            [name, email, hashedPassword, role, department, designation, office, phone];

        const result = await pool.query(query, values);
        const newUser = result.rows[0];

        if (role === 'faculty') {
            await pool.query('INSERT INTO faculty_profiles (user_id) VALUES ($1)', [newUser.id]);
        }

        res.json({ message: 'Registration successful' });
    } catch (error) {
        console.error('Registration error:', error);
        res.status(500).json({ message: 'Registration failed' });
    }
});

// --- DATA APIS ---
app.get('/api/faculty', authMiddleware, async (req, res) => {
    try {
        const result = await pool.query("SELECT id, name, email, department, designation, office FROM users WHERE role = 'faculty'");
        res.json(result.rows);
    } catch (error) { 
        res.status(500).json({ message: 'Error fetching faculty directory.' }); 
    }
});

app.get('/api/appointments', authMiddleware, async (req, res) => {
    try {
        const { id: userId, role: userRole } = req.user;
        let queryText = `
            SELECT a.id, a.purpose, a.date, a.time, a.status,
                   s.id as "studentId", s.name AS "studentName", s.email AS "studentEmail",
                   f.id as "facultyId", f.name AS "facultyName"
            FROM appointments a
            JOIN users s ON a.student_id = s.id
            JOIN users f ON a.faculty_id = f.id
        `;
        const queryParams = [];

        if (userRole === 'student') {
            queryText += ' WHERE a.student_id = $1 ORDER BY a.created_at DESC';
            queryParams.push(userId);
        } else if (userRole === 'faculty') {
            queryText += ' WHERE a.faculty_id = $1 ORDER BY a.created_at DESC';
            queryParams.push(userId);
        }

        const result = await pool.query(queryText, queryParams);
        res.json(result.rows);
    } catch (error) {
        res.status(500).json({ message: 'Error fetching appointments.' });
    }
});

app.post('/api/appointments', authMiddleware, async (req, res) => {
    const { facultyId, purpose, date, time } = req.body;
    try {
        const result = await pool.query(
            `INSERT INTO appointments (student_id, faculty_id, purpose, date, time, status) VALUES ($1, $2, $3, $4, $5, 'pending') RETURNING *`,
            [req.user.id, facultyId, purpose, date, time]
        );
        res.json({ message: 'Appointment created successfully', appointment: result.rows[0] });
    } catch (error) {
        res.status(500).json({ message: 'Error creating appointment.' });
    }
});

app.post('/api/appointments/:id/status', authMiddleware, async (req, res) => {
    if (req.user.role !== 'faculty') return res.status(403).json({ message: 'Permission denied.' });
    try {
        const { status } = req.body;
        const { id } = req.params;
        const result = await pool.query(`UPDATE appointments SET status = $1 WHERE id = $2 AND faculty_id = $3 RETURNING *`, [status, id, req.user.id]);
        if (result.rows.length === 0) return res.status(404).json({ message: 'Appointment not found or you do not have permission.' });
        res.json({ message: `Appointment ${status}!`, appointment: result.rows[0] });
    } catch (error) { 
        res.status(500).json({ message: 'Error updating appointment status.' }); 
    }
});

// --- PROFILE APIS ---
app.get('/api/users/profile', authMiddleware, async (req, res) => {
    try {
        const result = await pool.query('SELECT id, name, email, role, department, year_semester, designation, office, phone FROM users WHERE id = $1', [req.user.id]);
        if (result.rows.length === 0) return res.status(404).json({ message: 'User not found.' });
        res.json(result.rows[0]);
    } catch (error) {
        res.status(500).json({ message: 'Error fetching profile.' });
    }
});

app.put('/api/users/profile', authMiddleware, async (req, res) => {
    const { name, email, phone, department, yearSemester, designation, office } = req.body;
    try {
        const result = await pool.query(
            `UPDATE users SET name = $1, email = $2, phone = $3, department = $4, year_semester = $5, designation = $6, office = $7
             WHERE id = $8 RETURNING id, name, email, role, department, year_semester, designation, office, phone`,
            [name, email, phone, department, yearSemester, designation, office, req.user.id]
        );
        res.json({ message: 'Profile updated successfully!', user: result.rows[0] });
    } catch (error) {
        res.status(500).json({ message: 'Error updating profile.' });
    }
});

// --- Serve Frontend ---
app.get('*', (req, res) => {
    res.sendFile(path.join(__dirname, 'index.html'));
});

// --- Start Server ---
app.listen(PORT, async () => {
    console.log(`Server is running on http://localhost:${PORT}`);
    // await setupDatabase(); // Run once to set up, then comment out
});