import { afterEach, assert, beforeAll, beforeEach, describe, it, vi } from 'vitest';
import { X509Certificate } from 'node:crypto';
import * as x509 from '@peculiar/x509';
import { verifyX5C, verifyX5CChain } from './verifyX5C';

// this x5c is signed by the first element in the trustedCertificates array
const x5c = [
	'MIICyzCCAnGgAwIBAgIULnrxux9sI34oqbby3M4lSKOs8owwCgYIKoZIzj0EAwIwPzELMAkGA1UEBhMCRVUxFTATBgNVBAoMDHd3V2FsbGV0Lm9yZzEZMBcGA1UEAwwQd3dXYWxsZXQgUm9vdCBDQTAeFw0yNTA0MjkxMDI5NTNaFw0yNjA0MjkxMDI5NTNaMEExCzAJBgNVBAYTAkVVMRUwEwYDVQQKDAx3d1dhbGxldC5vcmcxGzAZBgNVBAMMEmxvY2FsLnd3d2FsbGV0Lm9yZzBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABFVivGt53M4qEP06QT20BSlGiMIdzLLvG+b9fq/fHKM+NGT+a3snXiPwU7X7jrOFWxwyjZeean40+vx6Gy06VfqjggFHMIIBQzAdBgNVHQ4EFgQUM/A3FTQLjww5/9u01MX/SRyVqaUwHwYDVR0jBBgwFoAU0HGu3T+/Wqh3yNifz9sNd+HPBS4wDgYDVR0PAQH/BAQDAgeAMDIGA1UdEgQrMCmBEWluZm9Ad3d3YWxsZXQub3JnhhRodHRwczovL3d3d2FsbGV0Lm9yZzASBgNVHSUECzAJBgcogYxdBQECMAwGA1UdEwEB/wQCMAAwRAYDVR0fBD0wOzA5oDegNYYzaHR0cHM6Ly93d3dhbGxldC5vcmcvaWFjYS9jcmwvd3d3YWxsZXRfb3JnX2lhY2EuY3JsMFUGA1UdEQROMEyCEmxvY2FsLnd3d2FsbGV0Lm9yZ4IZbG9jYWwtaXNzdWVyLnd3d2FsbGV0Lm9yZ4IbbG9jYWwtdmVyaWZpZXIud3d3YWxsZXQub3JnMAoGCCqGSM49BAMCA0gAMEUCIQCQ8h+5krhO+f4woReDY1D7CaM6qCda3m814e6DLvOphAIgHQL+Wm7WFRwxgjzMLN37RojJGrZbF4OFChIkmm0uu5o=',
];

const trustedCertificates = [
	`-----BEGIN CERTIFICATE-----
MIICQDCCAeegAwIBAgIUa5v+g+yHrVdDFEfRy8GyoGtcT4YwCgYIKoZIzj0EAwIw
PzELMAkGA1UEBhMCRVUxFTATBgNVBAoMDHd3V2FsbGV0Lm9yZzEZMBcGA1UEAwwQ
d3dXYWxsZXQgUm9vdCBDQTAeFw0yNTA0MjIxMDM5NDZaFw00MDA0MTgxMDM5NDZa
MD8xCzAJBgNVBAYTAkVVMRUwEwYDVQQKDAx3d1dhbGxldC5vcmcxGTAXBgNVBAMM
EHd3V2FsbGV0IFJvb3QgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASkZIoc
6df1R0mEWz3qHQxgRjKDtVTZvDzhPCEqVTePw4zSzy8T0VCdOH77ItRP1w3Rwjeg
vHrY1CzmMNtQDWoMo4HAMIG9MB0GA1UdDgQWBBTQca7dP79aqHfI2J/P2w134c8F
LjAOBgNVHQ8BAf8EBAMCAQYwMgYDVR0SBCswKYERaW5mb0B3d3dhbGxldC5vcmeG
FGh0dHBzOi8vd3d3YWxsZXQub3JnMBIGA1UdEwEB/wQIMAYBAf8CAQAwRAYDVR0f
BD0wOzA5oDegNYYzaHR0cHM6Ly93d3dhbGxldC5vcmcvaWFjYS9jcmwvd3d3YWxs
ZXRfb3JnX2lhY2EuY3JsMAoGCCqGSM49BAMCA0cAMEQCIF+qqe7urRAop2jQJ6B9
fYvvp4c4HYxsWLNa9aYpCWxxAiAGgtVdZWW19dDU1G0AGy8FTWlcKiczWyVIQtvA
L3rT4w==
-----END CERTIFICATE-----
`,
	`-----BEGIN CERTIFICATE-----
MIICMzCCAdqgAwIBAgIUdgESbTG9nxSXVImFdFHHAHGJ9RwwCgYIKoZIzj0EAwIw
IDERMA8GA1UEAwwId3dXYWxsZXQxCzAJBgNVBAYTAkdSMB4XDTI1MDMwNjE1Mzcz
M1oXDTM1MDMwNDE1MzczM1owIDERMA8GA1UEAwwId3dXYWxsZXQxCzAJBgNVBAYT
AkdSMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE0Fm2MNVdwcARMDwXVaNJwcy1
G182BhnFhv7pDmqs4EFGlPvkG9oA02gBKeddJd7wcngcIH1cbpS64iG4r9d5R6OB
8TCB7jASBgNVHRMBAf8ECDAGAQH/AgEAMA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4E
FgQUfHj4bzyvo4unHysGt+pNa0XsBaIwHwYDVR0jBBgwFoAUfHj4bzyvo4unHysG
t+pNa0XsBaIwOgYDVR0fBDMwMTAvoC2gK4YpaHR0cDovL3VzZXJzLnVvYS5nci9+
cHN0YW1hdG9wL2NhLWNybC5wZW0wIAYDVR0RBBkwF4YVaHR0cDovL3d3dy53YWxs
ZXQub3JnMCoGA1UdEgQjMCGGFWh0dHA6Ly93d3cud2FsbGV0LmNvbYIId3dXYWxs
ZXQwCgYIKoZIzj0EAwIDRwAwRAIgGMfgLwOXvEk0sD3nEtCuwkZRzX9vyYZ/hfg6
VPrJszACIHBsYf7toXfUFjr6y1nAJ/oXP9l/fWBDydcQIq+Vnfem
-----END CERTIFICATE-----`,
];

describe('verifyX5C function', () => {
	beforeEach(() => {
		// Keep cert validity checks deterministic regardless of current date
		vi.useFakeTimers();
		vi.setSystemTime(new Date('2025-10-01T00:00:00.000Z'));
	});

	afterEach(() => {
		vi.useRealTimers();
	});

	it('should verify successfully the chain', async () => {
		const result = await verifyX5C(x5c, trustedCertificates);
		assert(result === true);
	});

	it('should result in invalid chain', async () => {
		const result = await verifyX5C(x5c, [trustedCertificates[1]]); // include only the second
		assert(result === false);
	});

	// Trusted certificates as single-line PEM, the format OpenID4VPClientAPI uses for IACA
	// certificates: a previous version skipped validation when such a PEM matched the x5c entry
	describe('chain semantics', () => {
		const toPem = (b64: string) =>
			`-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;
		const leaf = x5c[0];
		const root = trustedCertificates[0].replace(/(-----(BEGIN|END) CERTIFICATE-----|\s)/g, '');

		it('accepts the trusted root used directly while it is valid', async () => {
			assert((await verifyX5C([root], [toPem(root)])) === true);
		});

		it('rejects a non-CA certificate that is itself listed as trusted', async () => {
			assert((await verifyX5C([leaf], [toPem(leaf)])) === false);
		});

		it('rejects the trusted root used directly after it has expired', async () => {
			vi.setSystemTime(new Date('2045-01-01T00:00:00.000Z'));
			assert((await verifyX5C([root], [toPem(root)])) === false);
		});

		// A certificate used directly is only accepted when it is valid by itself as a trust anchor,
		// or when it is issued by another trusted certificate
		describe('with several trusted certificates', () => {
			// Valid until 2035-03-04, whereas root is valid until 2040-04-18
			const otherRoot = trustedCertificates[1].replace(
				/(-----(BEGIN|END) CERTIFICATE-----|\s)/g,
				'',
			);

			it('accepts a certificate listed as trusted along with its issuer', async () => {
				assert((await verifyX5C([leaf], [toPem(root), toPem(leaf)])) === true);
			});

			it('rejects a non-CA certificate listed as trusted next to an unrelated root', async () => {
				assert((await verifyX5C([leaf], [toPem(leaf), toPem(otherRoot)])) === false);
			});

			it('rejects an expired trusted root used directly while another root is valid', async () => {
				vi.setSystemTime(new Date('2036-01-01T00:00:00.000Z'));
				assert((await verifyX5C([otherRoot], [toPem(otherRoot), toPem(root)])) === false);
			});

			it('accepts a valid trusted root used directly while other roots are trusted', async () => {
				assert((await verifyX5C([root], [toPem(otherRoot), toPem(root)])) === true);
			});
		});
	});

	describe('only accepts entries that are plain base64 of exactly one DER certificate', () => {
		const leaf = x5c[0];
		const leafDer = Buffer.from(leaf, 'base64');

		it.each([
			['base64url', leafDer.toString('base64url')],
			['unpadded base64', leaf.replace(/=+$/, '')],
			['line-wrapped base64', leaf.match(/.{1,64}/g)!.join('\n')],
			['PEM armour', `-----BEGIN CERTIFICATE-----\n${leaf}\n-----END CERTIFICATE-----`],
			[
				'trailing bytes after the certificate',
				Buffer.concat([leafDer, Buffer.from([0])]).toString('base64'),
			],
			[
				'a smuggled PEM public key after the certificate',
				`${leaf}\n-----END CERTIFICATE-----\n-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END PUBLIC KEY-----`,
			],
		])('rejects %s', async (_, entry) => {
			assert(entry !== leaf);
			assert((await verifyX5C([entry], trustedCertificates)) === false);
		});
	});

	describe('verifyX5CChain', () => {
		it("returns the validated leaf certificate's public key", async () => {
			const spki = await verifyX5CChain(x5c, trustedCertificates);
			const expected = new X509Certificate(Buffer.from(x5c[0], 'base64')).publicKey.export({
				type: 'spki',
				format: 'der',
			});
			assert(spki !== null && Buffer.from(spki).equals(expected));
		});
	});

	describe('with unparseable trusted certificates', () => {
		const garbage = [
			['empty string', ''],
			['non-certificate text', 'not a certificate'],
			[
				'PEM armour around non-certificate bytes',
				`-----BEGIN CERTIFICATE-----\n${Buffer.from('garbage').toString('base64')}\n-----END CERTIFICATE-----`,
			],
		] as const;

		let warn: ReturnType<typeof vi.spyOn>;
		beforeEach(() => {
			warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
		});
		afterEach(() => {
			warn.mockRestore();
		});

		it.each(garbage)('skips %s and still accepts a chain from a valid root', async (_, bad) => {
			assert((await verifyX5C(x5c, [bad, trustedCertificates[0]])) === true);
			assert((await verifyX5C(x5c, [trustedCertificates[0], bad])) === true);
			assert(warn.mock.calls.length === 2);
		});

		it('still rejects an untrusted chain when an unparseable certificate is listed', async () => {
			const [, bad] = garbage[2];
			assert((await verifyX5C(x5c, [bad, trustedCertificates[1]])) === false);
		});

		it('rejects when no trusted certificate can be parsed', async () => {
			assert(
				(await verifyX5C(
					x5c,
					garbage.map(([, bad]) => bad),
				)) === false,
			);
			assert(warn.mock.calls.length === garbage.length);
		});
	});

	// Root CA -> Issuing CA (intermediate) -> Issuer DS cert, valid around the fixed test date.
	// Trust lists often hold the intermediate or the issuer cert next to the root: a chain that is
	// valid up to the root must not be rejected because one of its certificates is also trusted.
	describe('with intermediates and issuer certificates in the trust list', () => {
		const alg = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' };
		const notBefore = new Date('2025-01-01T00:00:00.000Z');
		const notAfter = new Date('2030-01-01T00:00:00.000Z');
		const pki = {} as Record<
			'root' | 'oldRoot' | 'otherRoot' | 'ica' | 'expiredIca' | 'ds' | 'forged',
			{ b64: string; pem: string }
		>;

		const issue = async (
			subject: string,
			keys: CryptoKeyPair,
			issuer: { name: string; keys: CryptoKeyPair } | null,
			ca: { pathLength?: number } | null,
			validity = { notBefore, notAfter },
		) => {
			const extensions = ca
				? [
						new x509.BasicConstraintsExtension(true, ca.pathLength, true),
						new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign, true),
					]
				: [
						new x509.BasicConstraintsExtension(false, undefined, true),
						new x509.KeyUsagesExtension(x509.KeyUsageFlags.digitalSignature, true),
					];
			const cert = await x509.X509CertificateGenerator.create({
				serialNumber: '01',
				subject,
				issuer: issuer?.name ?? subject,
				...validity,
				signingAlgorithm: alg,
				publicKey: keys.publicKey,
				signingKey: (issuer?.keys ?? keys).privateKey,
				extensions,
			});
			return { b64: Buffer.from(cert.rawData).toString('base64'), pem: cert.toString('pem') };
		};

		beforeAll(async () => {
			x509.cryptoProvider.set(crypto);
			const gen = () =>
				crypto.subtle.generateKey(alg, true, ['sign', 'verify']) as Promise<CryptoKeyPair>;
			const [rootKeys, oldRootKeys, otherRootKeys, icaKeys, dsKeys, forgedKeys] = await Promise.all(
				[gen(), gen(), gen(), gen(), gen(), gen()],
			);
			pki.root = await issue('CN=Test Root CA', rootKeys, null, {});
			// The previous root, with the same name but another key, expired before the test date
			pki.oldRoot = await issue(
				'CN=Test Root CA',
				oldRootKeys,
				null,
				{},
				{
					notBefore: new Date('2020-01-01T00:00:00.000Z'),
					notAfter: new Date('2025-01-01T00:00:00.000Z'),
				},
			);
			pki.otherRoot = await issue('CN=Other Root CA', otherRootKeys, null, {});
			pki.ica = await issue(
				'CN=Test Issuing CA',
				icaKeys,
				{ name: 'CN=Test Root CA', keys: rootKeys },
				{ pathLength: 0 },
			);
			// The same issuing CA and key, in a certificate that expired before the test date
			pki.expiredIca = await issue(
				'CN=Test Issuing CA',
				icaKeys,
				{ name: 'CN=Test Root CA', keys: rootKeys },
				{ pathLength: 0 },
				{
					notBefore: new Date('2020-01-01T00:00:00.000Z'),
					notAfter: new Date('2025-01-01T00:00:00.000Z'),
				},
			);
			pki.ds = await issue(
				'CN=Test Issuer',
				dsKeys,
				{ name: 'CN=Test Issuing CA', keys: icaKeys },
				null,
			);
			// Signed by the non-CA issuer cert, which must not be able to act as an issuer
			pki.forged = await issue(
				'CN=Forged',
				forgedKeys,
				{ name: 'CN=Test Issuer', keys: dsKeys },
				null,
			);
		});

		const b64 = (...names: (keyof typeof pki)[]) => names.map((n) => pki[n].b64);
		const pem = (...names: (keyof typeof pki)[]) => names.map((n) => pki[n].pem);

		it.each([
			['the root', ['root']],
			['the root, then the intermediate', ['root', 'ica']],
			['the intermediate, then the root', ['ica', 'root']],
			['the issuer cert, the intermediate and the root', ['ds', 'ica', 'root']],
		] as const)(
			'accepts a chain sent with its intermediate when trusting %s',
			async (_, trusted) => {
				assert((await verifyX5C(b64('ds', 'ica'), pem(...trusted))) === true);
			},
		);

		it('accepts the issuer cert alone when it is trusted along with its chain', async () => {
			assert((await verifyX5C(b64('ds'), pem('ds', 'ica', 'root'))) === true);
		});

		it('rejects a leaf signed by a non-CA cert, even when that cert is trusted', async () => {
			const trusted = pem('ds', 'root');
			assert((await verifyX5C(b64('forged', 'ds', 'ica'), trusted)) === false);
			assert((await verifyX5C(b64('forged', 'ds'), trusted)) === false);
			assert((await verifyX5C(b64('forged'), trusted)) === false);
		});

		describe('when a renewed root is trusted along with its expired predecessor', () => {
			it('accepts a chain issued by the renewed root', async () => {
				assert((await verifyX5C(b64('ds', 'ica'), pem('oldRoot', 'root'))) === true);
			});

			it('rejects the expired root used directly', async () => {
				assert((await verifyX5C(b64('oldRoot'), pem('oldRoot', 'root'))) === false);
			});
		});

		// A trusted intermediate at the end of x5c is the trust anchor of the chain: its own issuer
		// does not have to be trusted
		describe('when the chain ends on a trusted intermediate', () => {
			// The format OpenID4VPClientAPI uses for IACA certificates
			const singleLinePem = (...names: (keyof typeof pki)[]) =>
				names.map((n) => `-----BEGIN CERTIFICATE-----\n${pki[n].b64}\n-----END CERTIFICATE-----\n`);

			it.each([
				['PEM', pem],
				['single-line PEM', singleLinePem],
			] as const)('accepts it when only the intermediate is trusted, as %s', async (_, fmt) => {
				assert((await verifyX5C(b64('ds', 'ica'), fmt('ica'))) === true);
			});

			it('accepts it when an unrelated root is also trusted', async () => {
				assert((await verifyX5C(b64('ds', 'ica'), pem('ica', 'otherRoot'))) === true);
			});

			it('rejects it when the intermediate has expired', async () => {
				assert((await verifyX5C(b64('ds', 'expiredIca'), pem('expiredIca'))) === false);
				assert((await verifyX5C(b64('ds', 'expiredIca'), pem('expiredIca', 'root'))) === false);
			});

			it('rejects a leaf that the intermediate did not issue', async () => {
				assert((await verifyX5C(b64('forged', 'ica'), pem('ica'))) === false);
			});
		});
	});
});
