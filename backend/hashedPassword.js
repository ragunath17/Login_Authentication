const bcrypt = require('bcryptjs');

(async () => {
    const password = 'test@123';
    const hashed = await bcrypt.hash(password, 10);
    console.log('Hashed password:', hashed);
})();
