const admin = require("firebase-admin");

if (!admin.apps.length) {
    const serviceAccount = JSON.parse(
        process.env.fa_creds
    );

    admin.initializeApp({
        credential: admin.credential.cert(serviceAccount),
        databaseURL:
            "https://skunkplatform-db-default-rtdb.firebaseio.com"
    });
}

module.exports = admin;
