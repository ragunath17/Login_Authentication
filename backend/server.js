const express = require('express');
const cors = require('cors');
const dotenv = require('dotenv');
const bodyParser = require('body-parser');
const cookieParser = require('cookie-parser'); // ✅ add this
const authRoutes = require('./routes/authRoutes');

dotenv.config();

const app = express();

// ✅ Parse JSON and cookies
app.use(bodyParser.json());
app.use(cookieParser());

// ✅ Enable CORS with credentials for cookies
app.use(cors({
    origin: 'http://localhost:3000', // your React app’s URL
    credentials: true, // allow cookies and auth headers
}));

// ✅ Routes
app.use('/api', authRoutes);

// ✅ Start server
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
