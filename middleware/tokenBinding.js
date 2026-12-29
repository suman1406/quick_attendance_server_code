const crypto = require('node:crypto');
require('dotenv').config();

// v4.public payloads are readable, so bind tokens to a server-only secret
// and their intended purpose without placing that raw secret on the wire.
function tokenBinding(purpose) {
    const secret = process.env.TOKEN_BINDING_SECRET;
    if (typeof secret !== 'string' || secret.trim().length < 32) {
        throw new Error('TOKEN_BINDING_SECRET must be configured with at least 32 characters');
    }
    if (purpose !== 'otp' && purpose !== 'web') {
        throw new Error('Invalid token purpose');
    }
    return crypto.createHmac('sha256', secret).update('quick-attendance:' + purpose).digest('hex');
}
module.exports = tokenBinding;
