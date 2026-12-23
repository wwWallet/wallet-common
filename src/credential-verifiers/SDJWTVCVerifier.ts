import { SDJwt } from '@sd-jwt/core';
import type { HasherAndAlg } from '@sd-jwt/types';
import { Context, CredentialVerifier, PublicKeyResolverEngineI, HttpClient } from '../interfaces';
import { CredentialVerificationError } from '../error';
import { CustomResult, HashAlgorithm } from '../types';
import { exportJWK, importJWK, importSPKI, JWK, jwtVerify, KeyLike } from 'jose';
import { fromBase64Url, toBase64Url } from '../utils/util';
import { verifyX5CChain } from '../utils/verifyX5C';
import { Buffer } from 'buffer';

export function SDJWTVCVerifier(args: {
	context: Context;
	pkResolverEngine: PublicKeyResolverEngineI;
	httpClient: HttpClient;
}): CredentialVerifier {
	let errors: { error: CredentialVerificationError; message: string }[] = [];
	const logError = (error: CredentialVerificationError, message: string): void => {
		errors.push({ error, message });
	};

	const encoder = new TextEncoder();
	const decoder = new TextDecoder();

	// Encoding the string into a Uint8Array
	const hasherAndAlgorithm: HasherAndAlg = {
		hasher: (data: string | ArrayBuffer, alg: string) => {
			const encoded = typeof data === 'string' ? encoder.encode(data) : new Uint8Array(data);

			return args.context.subtle.digest(alg, encoded).then((v) => new Uint8Array(v));
		},
		alg: HashAlgorithm.sha_256,
	};

	const parse = async (rawCredential: string) => {
		try {
			const credential = await SDJwt.fromEncode(rawCredential, hasherAndAlgorithm.hasher);
			const parsedSdJwtWithPrettyClaims = await (
				await SDJwt.fromEncode(rawCredential, hasherAndAlgorithm.hasher)
			).getClaims(hasherAndAlgorithm.hasher);
			return { credential, parsedSdJwtWithPrettyClaims };
		} catch (err) {
			if (err instanceof Error) {
				logError(
					CredentialVerificationError.InvalidFormat,
					'Invalid format. Error: ' + err.name + ': ' + err.message,
				);
			}
			return CredentialVerificationError.InvalidFormat;
		}
	};

	const getHolderPublicKey = async (
		rawCredential: string,
	): Promise<CustomResult<Uint8Array | KeyLike, CredentialVerificationError>> => {
		const parseResult = await parse(rawCredential);
		if (parseResult === CredentialVerificationError.InvalidFormat) {
			return {
				success: false,
				error: CredentialVerificationError.InvalidFormat,
			};
		}
		const cnf = (parseResult.parsedSdJwtWithPrettyClaims as any).cnf as Record<string, unknown>;

		if (
			cnf.jwk &&
			parseResult.credential.jwt &&
			parseResult.credential.jwt.header &&
			typeof parseResult.credential.jwt.header['alg'] === 'string'
		) {
			try {
				const holderPublicKey = await importJWK(
					cnf.jwk as JWK,
					parseResult.credential.jwt.header['alg'],
				);
				return {
					success: true,
					value: holderPublicKey,
				};
			} catch (err: any) {
				logError(
					CredentialVerificationError.CannotImportHolderPublicKey,
					`Error on getHolderPublicKey(): Could not import holder's public key. Cause: ${err.message}`,
				);
				return {
					success: false,
					error: CredentialVerificationError.CannotImportHolderPublicKey,
				};
			}
		}
		return {
			success: false,
			error: CredentialVerificationError.CannotExtractHolderPublicKey,
		};
	};

	const verifyIssuerSignature = async (
		rawCredential: string,
	): Promise<CustomResult<{ sdAlg: unknown }, CredentialVerificationError>> => {
		const parsedSdJwt = await (async () => {
			try {
				return (await SDJwt.fromEncode(rawCredential, hasherAndAlgorithm.hasher)).jwt;
			} catch (err) {
				if (err instanceof Error) {
					logError(
						CredentialVerificationError.InvalidFormat,
						'Invalid format. Error: ' + err.name + ': ' + err.message,
					);
				}
				return CredentialVerificationError.InvalidFormat;
			}
		})();

		if (parsedSdJwt === CredentialVerificationError.InvalidFormat) {
			logError(CredentialVerificationError.InvalidFormat, 'Invalid format');
			return {
				success: false,
				error: CredentialVerificationError.InvalidFormat,
			};
		}

		const getIssuerPublicKey = async (): Promise<
			CustomResult<Uint8Array | KeyLike, CredentialVerificationError>
		> => {
			const x5c = (parsedSdJwt?.header?.x5c as string[]) ?? '';
			const alg = (parsedSdJwt?.header?.alg as string) ?? '';
			if (x5c && x5c instanceof Array && x5c.length > 0 && typeof alg === 'string') {
				const leafSpki = await verifyX5CChain(x5c, args.context.trustedCertificates);
				if (!leafSpki) {
					logError(
						CredentialVerificationError.NotTrustedIssuer,
						'Error on getIssuerPublicKey(): Issuer is not trusted',
					);
					return {
						success: false,
						error: CredentialVerificationError.NotTrustedIssuer,
					};
				}

				try {
					// Built from the validated leaf certificate's key
					const issuerSpkiPem = `-----BEGIN PUBLIC KEY-----\n${Buffer.from(leafSpki).toString('base64')}\n-----END PUBLIC KEY-----`;
					const issuerPublicKey = await importSPKI(issuerSpkiPem, alg);
					return {
						success: true,
						value: issuerPublicKey,
					};
				} catch (err) {
					logError(
						CredentialVerificationError.CannotImportIssuerPublicKey,
						`Error on getIssuerPublicKey(): Importing key failed because: ${err}`,
					);
					return {
						success: false,
						error: CredentialVerificationError.CannotImportIssuerPublicKey,
					};
				}
			}
			if (
				parsedSdJwt &&
				parsedSdJwt.payload &&
				typeof parsedSdJwt.payload.iss === 'string' &&
				typeof alg === 'string'
			) {
				const publicKeyResolutionResult = await args.pkResolverEngine.resolve({
					identifier: parsedSdJwt.payload.iss,
				});
				if (!publicKeyResolutionResult.success) {
					logError(
						CredentialVerificationError.CannotResolveIssuerPublicKey,
						'CannotResolveIssuerPublicKey',
					);
					return {
						success: false,
						error: CredentialVerificationError.CannotResolveIssuerPublicKey,
					};
				}
				try {
					const publicKey = await importJWK(publicKeyResolutionResult.value.jwk, alg);
					return {
						success: true,
						value: publicKey,
					};
				} catch (err: any) {
					logError(
						CredentialVerificationError.CannotImportIssuerPublicKey,
						`Error on getIssuerPublicKey(): Cannot import issuer's public key after resolved from the resolver. Cause ${err.message}`,
					);
					return {
						success: false,
						error: CredentialVerificationError.CannotImportIssuerPublicKey,
					};
				}
			}
			logError(
				CredentialVerificationError.CannotResolveIssuerPublicKey,
				'CannotResolveIssuerPublicKey',
			);
			return {
				success: false,
				error: CredentialVerificationError.CannotResolveIssuerPublicKey,
			};
		};

		const issuerPublicKeyResult = await getIssuerPublicKey();

		if (!issuerPublicKeyResult.success) {
			logError(
				CredentialVerificationError.CannotResolveIssuerPublicKey,
				'CannotResolveIssuerPublicKey',
			);
			return {
				success: false,
				error: issuerPublicKeyResult.error,
			};
		}
		const publicKey = issuerPublicKeyResult.value;

		try {
			const { payload } = await jwtVerify(rawCredential.split('~')[0], publicKey, {
				clockTolerance: args.context.clockTolerance,
			});
			return {
				success: true,
				value: { sdAlg: payload._sd_alg },
			};
		} catch (err: unknown) {
			if (err instanceof Error && err.name == 'JWTExpired') {
				logError(
					CredentialVerificationError.ExpiredCredential,
					`Error on verifyIssuerSignature(): Credential is expired. Cause: ${err}`,
				);
				return {
					success: false,
					error: CredentialVerificationError.ExpiredCredential,
				};
			}

			logError(
				CredentialVerificationError.InvalidSignature,
				`Error on verifyIssuerSignature(): Issuer signature verification failed. Cause: ${err}`,
			);
			return {
				success: false,
				error: CredentialVerificationError.InvalidSignature,
			};
		}
	};

	const verifyKbJwt = async (
		rawPresentation: string,
		issuerSdAlg: unknown,
		opts: {
			expectedNonce?: string;
			expectedAudience?: string;
		},
	): Promise<CustomResult<{}, CredentialVerificationError>> => {
		const sdAlg = issuerSdAlg === undefined ? HashAlgorithm.sha_256 : issuerSdAlg;
		if (
			sdAlg !== HashAlgorithm.sha_256 &&
			sdAlg !== HashAlgorithm.sha_384 &&
			sdAlg !== HashAlgorithm.sha_512
		) {
			logError(
				CredentialVerificationError.InvalidFormat,
				'Error on verifyKbJwt(): Unsupported issuer _sd_alg',
			);
			return {
				success: false,
				error: CredentialVerificationError.InvalidFormat,
			};
		}

		const kbJwt = rawPresentation.split('~')[rawPresentation.split('~').length - 1];
		let temp = rawPresentation.split('~');
		temp = temp.slice(0, temp.length - 1);
		const rawCredentialWithoutKbJwt = temp.join('~') + '~';

		const publicKeyResult = await getHolderPublicKey(rawCredentialWithoutKbJwt);
		if (!publicKeyResult.success) {
			logError(
				CredentialVerificationError.CannotExtractHolderPublicKey,
				'CannotExtractHolderPublicKey',
			);
			return {
				success: false,
				error: publicKeyResult.error,
			};
		}
		const holderPublicKey = publicKeyResult.value;
		const kbJwtDecodedPayload: Record<string, unknown> = JSON.parse(
			decoder.decode(fromBase64Url(kbJwt.split('.')[1])),
		);
		if (!kbJwtDecodedPayload.sd_hash || !kbJwtDecodedPayload.nonce || !kbJwtDecodedPayload.aud) {
			logError(
				CredentialVerificationError.KbJwtVerificationFailedMissingParameters,
				'Error on verifyKbJwt(): Once of sd_hash, nonce and aud are missing from the kbjwt payload',
			);
			return {
				success: false,
				error: CredentialVerificationError.KbJwtVerificationFailedMissingParameters,
			};
		}
		const { sd_hash, nonce, aud } = kbJwtDecodedPayload as {
			sd_hash: string;
			nonce: string;
			aud: string;
		};

		const data = encoder.encode(rawCredentialWithoutKbJwt);
		const hashBuffer = await args.context.subtle.digest(sdAlg, data);
		const calculatedSdHash = toBase64Url(hashBuffer);
		if (calculatedSdHash !== sd_hash) {
			logError(
				CredentialVerificationError.KbJwtVerificationFailedWrongSdHash,
				'Error on verifyKbJwt(): Invalid sd_hash',
			);
			return {
				success: false,
				error: CredentialVerificationError.KbJwtVerificationFailedWrongSdHash,
			};
		}

		if (opts.expectedAudience && opts.expectedAudience !== aud) {
			logError(
				CredentialVerificationError.KbJwtVerificationFailedUnexpectedAudience,
				'Error on verifyKbJwt(): Invalid aud',
			);
			return {
				success: false,
				error: CredentialVerificationError.KbJwtVerificationFailedUnexpectedAudience,
			};
		}

		if (opts.expectedNonce && opts.expectedNonce !== nonce) {
			logError(
				CredentialVerificationError.KbJwtVerificationFailedUnexpectedNonce,
				'Error on verifyKbJwt(): Invalid nonce',
			);
			return {
				success: false,
				error: CredentialVerificationError.KbJwtVerificationFailedUnexpectedNonce,
			};
		}

		try {
			await jwtVerify(kbJwt, holderPublicKey, { clockTolerance: args.context.clockTolerance });
		} catch (err: any) {
			logError(
				CredentialVerificationError.KbJwtVerificationFailedSignatureValidation,
				'Error on verifyKbJwt(): Invalid KB-JWT signature',
			);
			return {
				success: false,
				error: CredentialVerificationError.KbJwtVerificationFailedSignatureValidation,
			};
		}
		return {
			success: true,
			value: {},
		};
	};

	return {
		async verify({ rawCredential, opts }) {
			errors = []; // re-initialize error array
			if (typeof rawCredential !== 'string') {
				return {
					success: false,
					error: CredentialVerificationError.InvalidDatatype,
				};
			}

			// Issuer Signature validation
			const issuerSignatureVerificationResult = await verifyIssuerSignature(rawCredential);
			if (!issuerSignatureVerificationResult.success) {
				return {
					success: false,
					error: errors.length > 0 ? errors[0].error : CredentialVerificationError.UnknownProblem,
				};
			}

			// KB-JWT validation
			if (!rawCredential.endsWith('~')) {
				// contains kbjwt
				const verifyKbJwtResult = await verifyKbJwt(
					rawCredential,
					issuerSignatureVerificationResult.value.sdAlg,
					opts,
				);
				if (!verifyKbJwtResult.success) {
					return {
						success: false,
						error: errors.length > 0 ? errors[0].error : CredentialVerificationError.UnknownProblem,
					};
				}
			}

			const publicKeyResult = await getHolderPublicKey(rawCredential);
			if (publicKeyResult.success === false) {
				logError(
					CredentialVerificationError.CannotExtractHolderPublicKey,
					'Could not extract holder public key',
				);
				return {
					success: false,
					error: errors.length > 0 ? errors[0].error : CredentialVerificationError.UnknownProblem,
				};
			}

			return {
				success: true,
				value: {
					valid: true,
					holderPublicKey: await exportJWK(publicKeyResult.value),
					holderBindingVerified: !rawCredential.endsWith('~'),
				},
			};
		},
	};
}
