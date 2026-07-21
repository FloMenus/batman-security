const jwt = require('jsonwebtoken');

const checkJWT = (req, res, next) => {
    const cookies = req.headers.cookie || '';
    const token = cookies.split(';').find(c => c.trim().startsWith('token='))?.split('=')[1];

    if (!token) return res.status(401).redirect('/auth/login');

    try {
        req.user = jwt.verify(token, process.env.JWT_SECRET);
        next();
    } catch (err) {
        return res.status(401).redirect('/auth/login');
    }
};

module.exports = checkJWT;
