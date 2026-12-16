import * as pkijs from 'pkijs';
import * as asn1js from 'asn1js';
import { Buffer } from 'buffer';
import { isSameCertificate, pemToArrayBuffer, verifyParsedCertificate } from './verifyCertificate';

// RFC 7515 section 4.1.6: each x5c entry is base64 (not base64url) DER, with no line breaks or PEM armour
const STRICT_BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;

/**
 * Strictly decode a single x5c entry into exactly one DER certificate.
 * Returns null for anything else (non-base64 characters, PEM markers, whitespace, trailing bytes).
 */
function decodeX5CEntry(entry: unknown): pkijs.Certificate | null {
	if (typeof entry !== 'string' || entry.length % 4 !== 0 || !STRICT_BASE64.test(entry)) {
		return null;
	}
	const der = new Uint8Array(Buffer.from(entry, 'base64'));
	if (der.byteLength === 0) {
		return null;
	}
	const asn1 = asn1js.fromBER(der);
	// offset is -1 on parse error, otherwise the end of the first object: it must cover the whole buffer
	if (asn1.offset === -1 || asn1.offset !== der.byteLength) {
		return null;
	}
	try {
		return new pkijs.Certificate({ schema: asn1.result });
	} catch {
		return null;
	}
}

/**
 * Parse one trusted certificate (PEM). Returns null if it cannot be parsed.
 */
function parseTrustedCertificate(pem: unknown): pkijs.Certificate | null {
	if (typeof pem !== 'string') {
		return null;
	}
	try {
		const asn1 = asn1js.fromBER(pemToArrayBuffer(pem));
		if (asn1.offset === -1) {
			return null;
		}
		return new pkijs.Certificate({ schema: asn1.result });
	} catch {
		return null;
	}
}

/**
 * Validate an x5c chain and return the SubjectPublicKeyInfo (DER) of its leaf certificate, x5c[0].
 *
 * Every entry is decoded once and the chain is validated on those certificates;
 * the returned key is taken from the same parsed leaf certificate.
 * Returns null if the chain is empty, malformed or not trusted.
 */
export async function verifyX5CChain(
	x5c: string[],
	trustedCertificates: string[],
): Promise<Uint8Array | null> {
	if (!Array.isArray(x5c) || x5c.length === 0) {
		return null;
	}

	const chain: pkijs.Certificate[] = [];
	for (const entry of x5c) {
		const parsed = decodeX5CEntry(entry);
		if (!parsed) {
			return null;
		}
		chain.push(parsed);
	}

	// An unparseable trusted certificate is skipped, so it cannot make every other anchor unusable
	const trusted: pkijs.Certificate[] = [];
	trustedCertificates.forEach((pem, i) => {
		const cert = parseTrustedCertificate(pem);
		if (cert) {
			trusted.push(cert);
		} else {
			console.warn(`verifyX5CChain: ignoring unparseable trusted certificate at index ${i}`);
		}
	});
	if (trusted.length === 0) {
		return null;
	}

	try {
		const last = chain.length - 1;
		// A trusted certificate at the end of the chain is its trust anchor: it is validated as the
		// issuer of the certificate before it. Otherwise the last certificate must be listed as
		// trusted or be issued by a trusted certificate.
		const endsOnAnchor = last > 0 && trusted.some((c) => isSameCertificate(c, chain[last]));
		if (!endsOnAnchor && !(await verifyParsedCertificate(chain[last], trusted))) {
			return null;
		}

		// Every other certificate must be issued by the one after it
		for (let i = last - 1; i >= 0; i--) {
			if (!(await verifyParsedCertificate(chain[i], [chain[i + 1]]))) {
				return null;
			}
		}
	} catch {
		return null;
	}

	return new Uint8Array(chain[0].subjectPublicKeyInfo.toSchema().toBER(false));
}

/**
 * Validate an x5c chain against the trusted certificates.
 * Use verifyX5CChain when the leaf's public key is needed, so it comes from the validated certificate.
 */
export async function verifyX5C(x5c: string[], trustedCertificates: string[]): Promise<boolean> {
	if (x5c.length === 0) {
		// Kept for backwards compatibility with the previous behaviour of this function
		return true;
	}
	return (await verifyX5CChain(x5c, trustedCertificates)) !== null;
}
