const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// 🛑 UPDATE THIS URL IF YOUR API GATEWAY ID IS DIFFERENT
const API_URL = "https://xgsye65sue.execute-api.ap-south-1.amazonaws.com/cli/save";

// 1. Grab arguments from the terminal
const text = process.argv[2];
const password = process.argv[3];
const apiKey = process.argv[4];
const filePath = process.argv[5]; // NEW: Optional file path

if (!text || !password || !apiKey) {
    console.log("\n❌ ERROR: Missing arguments.");
    console.log("👉 Usage: node deaddrop.js <secret_text> <password> <api_key> [optional_file_path]\n");
    process.exit(1);
}

async function encryptAndSend() {
    try {
        console.log("\n🔒 1. Encrypting metadata locally using Node.js CPU...");

        let fileName = null;
        let fileBuffer = null;

        // NEW: Check if the user provided a file, and read it into memory
        if (filePath) {
            if (!fs.existsSync(filePath)) throw new Error(`File not found: ${filePath}`);
            fileName = path.basename(filePath);
            fileBuffer = fs.readFileSync(filePath);
            console.log(`📄 Found file attachment: ${fileName} (${(fileBuffer.length / 1024).toFixed(2)} KB)`);
        }

        // A. Generate random Salt and IV
        const salt = crypto.randomBytes(16);
        const iv = crypto.randomBytes(12);

        // B. Derive Key (PBKDF2 - 100,000 iterations to match browser)
        const key = crypto.pbkdf2Sync(password, salt, 100000, 32, 'sha256');

        // C. Encrypt the Metadata (Text + Filename)
        const metadata = JSON.stringify({ text: text, fileName: fileName, fileType: "application/octet-stream" });
        const metaCipher = crypto.createCipheriv('aes-256-gcm', key, iv);

        let encryptedMeta = metaCipher.update(metadata, 'utf8');
        encryptedMeta = Buffer.concat([encryptedMeta, metaCipher.final()]);
        const metaAuthTag = metaCipher.getAuthTag();

        // D. Combine: Salt + IV + Ciphertext + AuthTag
        const combinedMeta = Buffer.concat([salt, iv, encryptedMeta, metaAuthTag]);
        const finalMetaBlob = combinedMeta.toString('base64');

        console.log("🚀 2. Transmitting metadata to AWS B2B API...");

        // 2. Send to API Gateway
        const response = await fetch(API_URL, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${apiKey}` 
            },
            body: JSON.stringify({
                secret: finalMetaBlob,
                hasFile: !!filePath, // Tell AWS we have a file!
                sendAlert: false,
                expireSeconds: 86400
            })
        });

        if (response.status === 403) throw new Error("403 Forbidden: API Key is invalid.");
        if (!response.ok) throw new Error(`AWS Error: ${response.status}`);
        
        const result = await response.json();

        // 3. NEW: Encrypt & Upload the File directly to S3 Vault
        if (filePath && result.uploadUrl) {
            console.log("📁 3. Encrypting file attachment...");
            
            const fileCipher = crypto.createCipheriv('aes-256-gcm', key, iv);
            let encryptedFile = fileCipher.update(fileBuffer);
            encryptedFile = Buffer.concat([encryptedFile, fileCipher.final()]);
            const fileAuthTag = fileCipher.getAuthTag();

            // The browser's Web Crypto API expects the AuthTag appended to the very end of the file
            const webCryptoFileFormat = Buffer.concat([encryptedFile, fileAuthTag]);

            console.log("☁️ 4. Uploading encrypted file directly to S3 Vault...");
            const s3Response = await fetch(result.uploadUrl, {
                method: 'PUT',
                body: webCryptoFileFormat,
                headers: { 'Content-Type': 'application/octet-stream' }
            });

            if (!s3Response.ok) throw new Error("Failed to upload file to S3.");
        }
        
        console.log("\n✅ SUCCESS! Your Zero-Knowledge link has been generated.");
        console.log(`🔗 Open in browser: http://localhost:3000/?id=${result.id}\n`);

    } catch (error) {
        console.error("\n❌ ERROR:", error.message, "\n");
    }
}

encryptAndSend();