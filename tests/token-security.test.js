const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { V4: { verify } } = require('paseto');
const workdir = fs.mkdtempSync(path.join(os.tmpdir(), 'attendance-token-test-'));
const originalDir = process.cwd();
const secret = crypto.randomBytes(32).toString('hex');
process.env.TOKEN_BINDING_SECRET = secret;

async function run() {
    const tokenBinding = require('../middleware/tokenBinding');
    delete process.env.TOKEN_BINDING_SECRET;
    assert.throws(() => tokenBinding('web'), /TOKEN_BINDING_SECRET/);
    process.env.TOKEN_BINDING_SECRET = secret;
    assert.notEqual(tokenBinding('web'), tokenBinding('otp'));
    assert.notEqual(tokenBinding('web'), secret);
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
    fs.mkdirSync(path.join(workdir, 'RSA'));
    fs.writeFileSync(path.join(workdir, 'RSA/private_key.pem'), privateKey.export({ type: 'pkcs8', format: 'pem' }));
    fs.writeFileSync(path.join(workdir, 'RSA/public_key.pem'), publicKey.export({ type: 'spki', format: 'pem' }));
    process.chdir(workdir);
    const createOtpToken = require('../middleware/otpTokenGenerator');
    const createWebToken = require('../middleware/webTokenGenerator');
    const [otpValidator] = require('../middleware/otpTokenValidator');
    const webValidator = require('../middleware/webTokenValidator');
    const payload = { userRole: '0', email: 'fixture@example.invalid', userEmail: 'fixture@example.invalid' };
    const otp = await createOtpToken({ ...payload });
    const web = await createWebToken({ ...payload });
    const webPayload = await verify(web, publicKey);
    const otpPayload = await verify(otp, publicKey);
    assert.equal(webPayload.secret_key, tokenBinding('web'));
    assert.equal(otpPayload.secret_key, tokenBinding('otp'));
    assert.ok(!JSON.stringify(webPayload).includes(secret));
    assert.ok(!JSON.stringify(otpPayload).includes(secret));
    async function check(validator, token, expected) {
        let passed = false, status = 200;
        const req = { headers: { authorization: 'Bearer ' + token } };
        const res = { status(code) { status = code; return this; }, send() { return this; } };
        await validator(req, res, () => { passed = true; });
        assert.equal(passed, expected);
        assert.equal(status, expected ? 200 : 401);
    }
    await check(webValidator, web, true);
    await check(otpValidator, otp, true);
    await check(webValidator, otp, false);
    await check(otpValidator, web, false);
    console.log('Token binding, missing configuration, PASETO round-trip and scope isolation passed.');
}
run().catch(() => { console.error('Token security tests failed.'); process.exitCode = 1; }).finally(() => {
    process.chdir(originalDir);
    for (const file of ['RSA/private_key.pem','RSA/public_key.pem']) {
        const dest = path.join(workdir,file);
        if (fs.existsSync(dest)) fs.unlinkSync(dest);
    }
    if (fs.existsSync(path.join(workdir,'RSA'))) fs.rmdirSync(path.join(workdir,'RSA'));
    fs.rmdirSync(workdir);
});
