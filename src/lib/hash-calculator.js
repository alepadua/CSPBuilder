/**
 * Hash Calculator — Generate SHA hashes for inline scripts/styles.
 */

/**
 * Calculate a CSP-compatible hash for inline content.
 * @param {string} content - The inline script or style content.
 * @param {'sha256'|'sha384'|'sha512'} algorithm - Hash algorithm.
 * @returns {Promise<string>} Hash in CSP format: 'sha256-<base64>'
 */
export async function calculateHash(content, algorithm = 'sha256') {
  const algoMap = {
    'sha256': 'SHA-256',
    'sha384': 'SHA-384',
    'sha512': 'SHA-512',
  };

  const webCryptoAlgo = algoMap[algorithm];
  if (!webCryptoAlgo) throw new Error(`Unsupported algorithm: ${algorithm}`);

  const encoder = new TextEncoder();
  const data = encoder.encode(content);
  const hashBuffer = await crypto.subtle.digest(webCryptoAlgo, data);
  const hashArray = new Uint8Array(hashBuffer);
  const base64 = btoa(String.fromCharCode(...hashArray));

  return `'${algorithm}-${base64}'`;
}

/**
 * Calculate all three hash variants for content.
 * @param {string} content
 * @returns {Promise<{sha256: string, sha384: string, sha512: string}>}
 */
export async function calculateAllHashes(content) {
  const [sha256, sha384, sha512] = await Promise.all([
    calculateHash(content, 'sha256'),
    calculateHash(content, 'sha384'),
    calculateHash(content, 'sha512'),
  ]);
  return { sha256, sha384, sha512 };
}

/**
 * Generate SRI integrity attribute value.
 * @param {string} content - The resource content.
 * @param {'sha256'|'sha384'|'sha512'} algorithm
 * @returns {Promise<string>} SRI integrity value (without quotes).
 */
export async function calculateSRI(content, algorithm = 'sha384') {
  const hash = await calculateHash(content, algorithm);
  // Remove the surrounding quotes from CSP format
  return hash.slice(1, -1);
}
