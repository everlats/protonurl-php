// Compatibilité avec le SDK JavaScript (../../sdk) : appelé par tests/run.php
//   node interop.mjs decrypt <blob base64> <clé base64url> [mot de passe]  → en-tête JSON + taille du fichier
//   node interop.mjs encrypt <texte> [mot de passe]                       → {"blob": base64, "key": base64url}
import { encryptPayload, decryptPayload, fromBase64Url, bytesToBase64, base64ToBytes } from '../../sdk/src/crypto.js'

const [mode, a, b, c] = process.argv.slice(2)
if (mode === 'decrypt') {
    const out = await decryptPayload(base64ToBytes(a), fromBase64Url(b), c || '')
    console.log(JSON.stringify({ header: out.header, fileBase64: bytesToBase64(out.fileBytes) }))
} else {
    const fileBytes = new TextEncoder().encode('contenu du fichier JS ✓')
    const { blob, keyText } = await encryptPayload({ text: a, fileBytes, fileName: 'js.txt', fileType: 'text/plain', password: b || '' })
    console.log(JSON.stringify({ blob: bytesToBase64(blob), key: keyText }))
}
