const crypto = require('crypto');

function genRsa() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
}

function genEc() {
  return crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
}

function genDsa() {
  return crypto.generateKeyPairSync('dsa', { modulusLength: 2048 });
}

function md5sum(data) {
  return crypto.createHash('md5').update(data).digest('hex');
}

function sha1sum(data) {
  return crypto.createHash('sha1').update(data).digest('hex');
}

module.exports = { genRsa, genEc, genDsa, md5sum, sha1sum };
