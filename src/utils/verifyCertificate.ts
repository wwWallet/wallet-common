import * as pkijs from 'pkijs';
import * as asn1js from 'asn1js';
import { Buffer } from 'buffer';

const webcrypto = globalThis.crypto;
pkijs.setEngine(
	'webcrypto',
	webcrypto,
	new pkijs.CryptoEngine({ name: '', crypto: webcrypto, subtle: webcrypto.subtle }),
);

/**
 * Convert a PEM certificate to an ArrayBuffer
 * @param {string} pem
 * @returns {ArrayBuffer}
 */
export function pemToArrayBuffer(pem: string) {
	const base64 = pem.replace(/(-----(BEGIN|END) CERTIFICATE-----|\s)/g, '');
	const binaryString = Buffer.from(base64, 'base64').toString('binary');
	const byteArray = new Uint8Array(binaryString.length);
	for (let i = 0; i < binaryString.length; i++) {
		byteArray[i] = binaryString.charCodeAt(i);
	}
	return byteArray.buffer;
}

/**
 * Load a certificate from a PEM string
 * @param {string} pem
 * @returns {pkijs.Certificate}
 */
function parseCertificate(pem: any) {
	const certBuffer = pemToArrayBuffer(pem);
	const asn1 = asn1js.fromBER(certBuffer);
	return new pkijs.Certificate({ schema: asn1.result });
}

/**
 * Verify a certificate using another certificate (CA)
 * @param {string} leafCertPem - The certificate to verify (PEM format)
 * @param {string} caCertPem - The CA certificate (PEM format)
 * @returns {Promise<boolean>}
 */
export async function verifyCertificate(leafCertPem: string, trustedCerts: string[]) {
	// Parse the certificates
	const leafCert = parseCertificate(leafCertPem);
	const caCerts = trustedCerts.map((caCertPem) => parseCertificate(caCertPem));
	return verifyParsedCertificate(leafCert, caCerts);
}

/**
 * Verify an already parsed certificate against already parsed CA certificates
 * @param {pkijs.Certificate} leafCert - The certificate to verify
 * @param {pkijs.Certificate[]} caCerts - The trusted anchors
 * @returns {Promise<boolean>}
 */
export async function verifyParsedCertificate(
	leafCert: pkijs.Certificate,
	caCerts: pkijs.Certificate[],
) {
	if (leafCert.subject.isEqual(leafCert.issuer)) {
		return (
			caCerts.some((c) => isSameCertificate(c, leafCert)) && runChainEngine(leafCert, [leafCert])
		);
	}

	const issuers = caCerts.filter((c) => c.subject.isEqual(leafCert.issuer));
	return issuers.length > 0 && runChainEngine(leafCert, issuers);
}

/**
 * Whether two parsed certificates are the same certificate
 */
export function isSameCertificate(a: pkijs.Certificate, b: pkijs.Certificate) {
	return Buffer.from(a.tbsView).equals(Buffer.from(b.tbsView));
}

/**
 * Run pkijs chain validation of a single certificate against the given trust anchors
 */
async function runChainEngine(leafCert: pkijs.Certificate, trustedCerts: pkijs.Certificate[]) {
	const certChainEngine = new pkijs.CertificateChainValidationEngine({
		trustedCerts,
		certs: [leafCert],
	});
	const verificationResult = await certChainEngine.verify();
	return verificationResult.result;
}
