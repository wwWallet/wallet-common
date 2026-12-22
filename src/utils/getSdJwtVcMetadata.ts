import { HttpClient } from '../interfaces';
import { verifySRIFromObject } from './sri';
import { MetadataError, MetadataWarning } from '../types';
import { CredentialParsingError, isCredentialParsingWarnings } from '../error';
import {
	type ClaimMetadataEntry,
	sanitizeClaimSvgIds,
	TypeMetadata as TypeMetadataSchema,
} from '../schemas/SdJwtVcTypeMetadataSchema';
import { VctDocumentProvider } from '../core';
import { prependToPath } from './urlPathUtils';

function validateTypeMetadataShape(
	metadata: unknown,
): { ok: true; data: TypeMetadataSchema } | { ok: false; code: CredentialParsingError } {
	const res = TypeMetadataSchema.safeParse(metadata);
	if (!res.success) {
		console.error('Type Metadata shape validation failed:', res.error.issues);
		return { ok: false, code: CredentialParsingError.SchemaShapeFail };
	}
	return { ok: true, data: res.data };
}

function handleMetadataCode(
	code: CredentialParsingError,
	warnings: MetadataWarning[],
): MetadataError | undefined {
	if (isCredentialParsingWarnings(code)) {
		warnings.push({ code });
		return undefined; // continue flow
	} else {
		return { error: code }; // now error
	}
}

const claimPathKey = (claim: ClaimMetadataEntry) => JSON.stringify(claim.path);

const indexClaims = (claims: ClaimMetadataEntry[]) =>
	new Map(claims.map((claim) => [claimPathKey(claim), claim]));

const omitUndefined = <T extends object>(value: T): T =>
	Object.fromEntries(Object.entries(value).filter(([, entry]) => entry !== undefined)) as T;

const conflict = (a?: string, b?: string) => a !== undefined && b !== undefined && a !== b;

// Within a document, combine restrictions regardless of entry order.
function consolidateClaims(claims: ClaimMetadataEntry[]) {
	const byPath = new Map<string, ClaimMetadataEntry>();
	for (const entry of claims) {
		const claim = omitUndefined(entry);
		const key = claimPathKey(claim);
		const previous = byPath.get(key);
		if (!previous) {
			byPath.set(key, claim);
			continue;
		}

		const merged = { ...previous, ...claim };
		if (previous.sd && previous.sd !== 'allowed') {
			if (claim.sd !== 'allowed' && conflict(previous.sd, claim.sd)) return undefined;
			merged.sd = previous.sd;
		}
		if (previous.mandatory) merged.mandatory = true;

		if (previous.display && claim.display) {
			const display = new Map(previous.display.map((entry) => [entry.locale, entry]));
			for (const entry of claim.display) {
				// Later descriptions take precedence within the same document.
				display.set(entry.locale, { ...display.get(entry.locale), ...omitUndefined(entry) });
			}
			merged.display = [...display.values()];
		}
		byPath.set(key, merged);
	}
	return [...byPath.values()];
}

function hasInvalidClaimMetadataOverride(
	parentClaims: TypeMetadataSchema['claims'],
	childClaims: TypeMetadataSchema['claims'],
): boolean {
	// Group array indices with wildcards, then exclude distinct concrete indices.
	const key = ({ path }: ClaimMetadataEntry) =>
		JSON.stringify(path.map((part) => (typeof part === 'number' ? null : part)));
	const parentClaimsByPath = Map.groupBy(parentClaims ?? [], key);

	function conflicts(parentClaim: ClaimMetadataEntry, childClaim: ClaimMetadataEntry) {
		const overlaps = parentClaim.path.every(
			(part, i) => part === null || childClaim.path[i] === null || part === childClaim.path[i],
		);
		if (!overlaps) return false;

		const changesFixedSd =
			(parentClaim.sd === 'always' || parentClaim.sd === 'never') &&
			childClaim.sd !== undefined &&
			childClaim.sd !== parentClaim.sd;
		const weakensMandatory = parentClaim.mandatory === true && childClaim.mandatory === false;

		return changesFixedSd || weakensMandatory;
	}

	return (childClaims ?? []).some((child) =>
		parentClaimsByPath.get(key(child))?.some((parent) => conflicts(parent, child)),
	);
}

function deepMerge(parent: any, child: any): any {
	if (Array.isArray(parent) && Array.isArray(child)) {
		// An empty child claims array does not override inherited claim rules.
		if (parent[0]?.path && child.length === 0) {
			return parent;
		}

		// Merge display[] by locale
		if (parent[0]?.locale && child[0]?.locale) {
			const map = new Map<string, any>();

			for (const item of parent) {
				map.set(item.locale, item);
			}
			for (const item of child) {
				if (map.has(item.locale)) {
					// Recursively merge item with same locale
					const merged = deepMerge(map.get(item.locale), item);
					map.set(item.locale, merged);
				} else {
					map.set(item.locale, item);
				}
			}
			return Array.from(map.values());
		}

		// Merge claims[] by path
		if (parent[0]?.path && child[0]?.path) {
			const map = indexClaims(parent);
			for (const claim of child) {
				const key = claimPathKey(claim);
				map.set(key, { ...map.get(key), ...claim });
			}
			return Array.from(map.values());
		}

		// If they're not arrays of objects (i.e., primitives), override with child
		if (
			typeof parent[0] !== 'object' ||
			typeof child[0] !== 'object' ||
			parent[0] === null ||
			child[0] === null
		) {
			return child;
		}

		// Otherwise, merge arrays of objects (default behavior)
		return [...parent, ...child];
	}

	if (
		typeof parent === 'object' &&
		typeof child === 'object' &&
		parent !== null &&
		child !== null
	) {
		const result: Record<string, any> = { ...parent };
		for (const key of Object.keys(child)) {
			if (key in parent) {
				result[key] = deepMerge(parent[key], child[key]); // RECURSIVE
			} else {
				result[key] = child[key];
			}
		}
		return result;
	}

	// Primitives: child overrides
	return child;
}

async function fetchAndMergeMetadata(
	vctResolutionEngine: VctDocumentProvider | undefined,
	subtle: SubtleCrypto,
	httpClient: HttpClient,
	metadataId: string,
	visited = new Set<string>(),
	integrity?: string,
	warnings: MetadataWarning[] = [],
): Promise<TypeMetadataSchema | MetadataError | undefined> {
	if (visited.has(metadataId)) {
		const resultCode = handleMetadataCode(CredentialParsingError.InfiniteRecursion, warnings);
		if (resultCode) return resultCode;
	}
	visited.add(metadataId);

	let original: Record<string, unknown> | undefined;

	// HTTP (only if valid URL)
	if (isValidHttpUrl(metadataId)) {
		const res = await httpClient.get(metadataId, {}, { useCache: true });

		if (
			res &&
			res.status === 200 &&
			typeof res.data === 'object' &&
			res.data !== null &&
			'vct' in (res.data as any)
		) {
			original = res.data as Record<string, unknown>;
		}
	}

	// Registry
	if (!original && vctResolutionEngine) {
		const maybe = await vctResolutionEngine.getVctMetadataDocument(metadataId);
		if (maybe?.ok) {
			original = maybe.value;
		} else if (maybe?.error === 'invalid_schema') {
			const resultCode = handleMetadataCode(CredentialParsingError.SchemaShapeFail, warnings);
			if (resultCode) return resultCode;
		}
	}

	if (!original) return undefined;

	if (integrity) {
		const isValid = await verifySRIFromObject(subtle, original, integrity);
		if (!isValid) {
			const resultCode = handleMetadataCode(CredentialParsingError.IntegrityFail, warnings);
			if (resultCode) return resultCode;
		}
	}

	const validated = validateTypeMetadataShape(original);

	if (!validated.ok) {
		return handleMetadataCode(validated.code, warnings);
	}

	if (validated.data.vct !== metadataId) {
		return { error: CredentialParsingError.TypeMetadataVctMismatch };
	}

	// Keep every explicit child override for validation, even if consolidation strengthens it.
	let metadata = omitUndefined(validated.data);
	const originalClaims = metadata.claims;
	if (originalClaims) {
		const claims = consolidateClaims(originalClaims);
		if (!claims) return { error: CredentialParsingError.SchemaShapeFail };
		metadata = { ...metadata, claims };
	}

	let merged;

	if (typeof metadata.extends === 'string') {
		const childIntegrity = metadata['extends#integrity'] as string | undefined;
		const parent = await fetchAndMergeMetadata(
			vctResolutionEngine,
			subtle,
			httpClient,
			metadata.extends,
			visited,
			childIntegrity,
			warnings,
		);
		if (parent === undefined) {
			const resultCode = handleMetadataCode(CredentialParsingError.NotFoundExtends, warnings);
			if (resultCode) return resultCode;
			return metadata;
		}
		if ('error' in parent) return parent;
		if (hasInvalidClaimMetadataOverride(parent.claims, originalClaims)) {
			return { error: CredentialParsingError.InvalidTypeMetadataInheritance };
		}
		merged = deepMerge(parent, metadata);
		if (merged.claims) merged.claims = sanitizeClaimSvgIds(merged.claims);
	} else {
		merged = metadata;
	}
	return merged;
}

export async function resolveIssuerMetadata(
	httpClient: any,
	issuerUrl: string,
): Promise<{ code: CredentialParsingError } | undefined> {
	try {
		const result = (await httpClient.get(
			prependToPath(issuerUrl, '.well-known/jwt-vc-issuer'),
			{},
			{ useCache: true },
		)) as {
			data: { issuer: string };
		};

		if (
			result &&
			typeof result === 'object' &&
			'data' in result &&
			typeof (result as any).data === 'object' &&
			typeof (result as any).data.issuer === 'string'
		) {
			if (result.data.issuer !== new URL(issuerUrl).origin) {
				return { code: CredentialParsingError.JwtVcIssuerMismatch };
			}
		}

		return undefined;
	} catch (err) {
		return { code: CredentialParsingError.JwtVcIssuerFail };
	}
}

function isValidHttpUrl(value: string): boolean {
	try {
		const url = new URL(value);
		return url.protocol.startsWith('http');
	} catch {
		return false;
	}
}

export async function getSdJwtVcMetadata(
	vctResolutionEngine: VctDocumentProvider | undefined,
	subtle: SubtleCrypto,
	httpClient: HttpClient,
	vct: string,
	vctIntegrity: string | undefined,
	warnings: MetadataWarning[] = [],
): Promise<
	| { credentialMetadata: TypeMetadataSchema | undefined; warnings: MetadataWarning[] }
	| MetadataError
> {
	try {
		if (vct && typeof vct === 'string') {
			// TODO: Move to SDJWTVCVerifier
			// Check jwt-vc-issuer by iss
			// if (isValidHttpUrl(vct)) {
			// 	const checkIssuer = await resolveIssuerMetadata(httpClient, credentialPayload.iss);
			// 	if (checkIssuer) {
			// 		const resultCode = handleMetadataCode(checkIssuer.code, warnings);
			// 		if (resultCode) return resultCode;
			// 	}
			// }

			try {
				const mergedMetadata = await fetchAndMergeMetadata(
					vctResolutionEngine,
					subtle,
					httpClient,
					vct,
					new Set(),
					vctIntegrity,
					warnings,
				);
				if (mergedMetadata) {
					if ('error' in mergedMetadata) {
						return { error: mergedMetadata.error };
					} else {
						return { credentialMetadata: mergedMetadata, warnings };
					}
				}
			} catch (e) {
				console.warn('Invalid vct URL:', vct, e);
			}
		}

		// if no metafata found return NotFound
		warnings.push({ code: CredentialParsingError.NotFound });

		return { credentialMetadata: undefined, warnings };
	} catch (err) {
		console.error('Could not resolve SD-JWT VC type metadata:', err);
		return { error: CredentialParsingError.UnknownError };
	}
}
